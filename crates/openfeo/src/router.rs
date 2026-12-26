// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The router child (SPEC §6): a tokio runtime that checks the kernel (§4.2), names the ports
//! (§7.1), loads the configuration (§8.2), publishes the World (§6.2) and runs the appliers that
//! make the kernel match it, heartbeating to PID 1 only while healthy (§5.3). Every line it logs
//! for the console is a contract with the harness scenarios.

use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use openfeo_apply::ApplyError;
use openfeo_apply::links::LinksApplier;
use openfeo_apply::nft::NftApplier;
use openfeo_apply::routing::RoutingApplier;
use openfeo_apply::sysctl::SysctlApplier;
use openfeo_apply::traffic::TrafficApplier;
use openfeo_config::admin::ConfigState;
use openfeo_config::load::{self, Source};
use openfeo_config::{Config, PortMap, file};
use openfeo_init::cmdline::{Cmdline, Mode};
use openfeo_init::ctl::CtlPipe;
use openfeo_netlink::{Cache, Netlink};
use openfeo_nft::Nft;
use openfeo_platform::{atomic, kconfig, ports};
use openfeo_reconcile::nft::DesiredNft;
use openfeo_runtime::log::{DEFAULT_RING_BYTES, Ring};
use openfeo_runtime::supervise::TaskError;
use openfeo_runtime::world::WorldRx;
use openfeo_runtime::{HealthTracker, Publisher, Supervisor};
use openfeo_world::health::{HealthView, Status, Subsystem};
use openfeo_world::portmap::{PresentPort, assign};
use openfeo_world::{
    AddrFact, EventDraft, KernelRoute, LinkFact, MacAddr, TrafficApplied, World, rename,
};
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use crate::boot::{
    ConfigDecision, KernelDecision, config_decision, config_to_run, kernel_decision,
};
use crate::chaos::{self, Chaos};
use crate::heartbeat;
use crate::holds::{self, HOLDS_PATH};

/// The persistent configuration (SPEC §5.2).
pub const CONFIG_PATH: &str = "/state/config.toml";
/// The sticky port map (SPEC §7.1).
pub const PORTMAP_PATH: &str = "/state/identity/portmap";
const SYSFS_CLASS_NET: &str = "/sys/class/net";
const KMSG: &str = "/dev/kmsg";
/// How long to wait for renamed ports to show their new names in the cache.
const RENAME_SETTLE: Duration = Duration::from_secs(2);
/// Backoff between failed apply passes: 1 s doubling to this.
const MAX_APPLY_BACKOFF: Duration = Duration::from_secs(30);
/// The appliers of one pass, in order: links (bridges), routing (addresses, routes), nft (the
/// ruleset), sysctl (forwarding, which [`may_run`] gates on the ruleset), traffic (the per-device
/// counters and caps, SPEC §7.5). The traffic tables come last and gate nothing: a router whose
/// traffic tables are refused forwards, says it is degraded and counts nothing.
const APPLY_ORDER: [Subsystem; 5] = [
    Subsystem::Links,
    Subsystem::Routing,
    Subsystem::Nft,
    Subsystem::Sysctl,
    Subsystem::Traffic,
];

/// Whether `subsystem` runs in a pass where the nft applier has (`nft_ok_this_pass`) or has not
/// succeeded: forwarding is never switched on without the ruleset (SPEC §5.6, §7.9).
fn may_run(subsystem: Subsystem, nft_ok_this_pass: bool) -> bool {
    subsystem != Subsystem::Sysctl || nft_ok_this_pass
}

/// Whether a failure of `subsystem` has the whole loop wait before its next pass, unless the
/// World changes first. The traffic tables' does not (SPEC §7.5: a fault in the counting never
/// costs a packet): what the kernel says of its links and routes is followed as it comes, and a
/// refused traffic batch is tried again on [`TrafficRetry`]'s clock.
fn holds_the_loop(subsystem: Subsystem) -> bool {
    subsystem != Subsystem::Traffic
}

/// When a refused traffic batch is next tried: a second after the first refusal, each wait
/// twice the last up to [`MAX_APPLY_BACKOFF`], and from a second again once one is applied.
#[derive(Debug)]
struct TrafficRetry {
    wait: Duration,
    due: Option<Instant>,
}

impl Default for TrafficRetry {
    fn default() -> Self {
        TrafficRetry {
            wait: Duration::from_secs(1),
            due: None,
        }
    }
}

impl TrafficRetry {
    /// Whether a pass at `now` tries the traffic tables: not while a refused batch waits.
    fn may_run(&self, now: Instant) -> bool {
        self.due.is_none_or(|due| now >= due)
    }

    /// A batch was refused at `now`: how long until the next is tried.
    fn refused(&mut self, now: Instant) -> Duration {
        let wait = self.wait;
        self.due = Some(now + wait);
        self.wait = (wait * 2).min(MAX_APPLY_BACKOFF);
        wait
    }

    /// A batch was applied: nothing waits.
    fn applied(&mut self) {
        *self = TrafficRetry::default();
    }

    /// When the loop should wake for the traffic tables alone.
    fn due(&self) -> Option<Instant> {
        self.due
    }
}

/// Sleep until `due`; for ever when there is none.
pub(crate) async fn until(due: Option<Instant>) {
    match due {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// What to write to the World's `traffic_applied` after a pass in which the traffic applier
/// succeeded or failed (`now`), given what the World says (`last`, which only this loop
/// writes): the outcome when it differs, so that a page hears of a refusal as it happens and
/// an unchanged outcome makes no new generation.
fn outcome_to_publish(last: TrafficApplied, now: Result<(), ()>) -> Option<TrafficApplied> {
    let outcome = match now {
        Ok(()) => TrafficApplied::Applied,
        Err(()) => TrafficApplied::Refused,
    };
    (outcome != last).then_some(outcome)
}

/// Whether a pass ends with `ready generation=N` on the console. `converging_ops` are the links
/// and routing operations of the pass: the cache has yet to show them, so a later pass decides.
/// `total_ops` includes the nft, sysctl and traffic ones, which are complete when they return (a
/// restarted child applies its ruleset once and is converged right there). `announced` is
/// whether the last converged pass already said so.
fn announce_ready(converging_ops: usize, total_ops: usize, announced: bool) -> bool {
    converging_ops == 0 && (total_ops > 0 || !announced)
}

/// Run until PID 1 goes away (or a chaos knob fires). Never returns `Ok` in practice.
///
/// # Errors
///
/// When the runtime cannot start or a boot step fails outright (netlink unavailable, no sysfs).
pub fn run(mode: Mode, cmdline: &Cmdline, version: &str) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("tokio runtime")?;
    runtime.block_on(main_async(mode, cmdline, version))
}

async fn main_async(mode: Mode, cmdline: &Cmdline, version: &str) -> anyhow::Result<()> {
    let log = init_logging();
    info!("router mode={mode} version={version}");

    let hung = Arc::new(AtomicBool::new(false));
    if let Some(knob) = chaos::from_cmdline(cmdline) {
        info!("chaos {knob}");
        spawn_chaos(knob, hung.clone());
    }

    let health = HealthTracker::new();
    let supervisor = Supervisor::new(health.clone());
    let (health_view_rx, restarts, restart) = spawn_heartbeat(&health, hung);

    match kernel_decision(kconfig::read_running(), mode) {
        KernelDecision::Proceed(n) => info!("kernel: all {n} required options present"),
        KernelDecision::SkipContainer(reason) => {
            warn!("kernel: {reason}; check skipped in container mode");
        }
        KernelDecision::Refuse(reason) => {
            error!("kernel: {reason}; refusing to start router services");
            return std::future::pending().await;
        }
    }

    let (nl, monitor) = Netlink::connect().await.context("netlink")?;
    let cache_rx = monitor.subscribe();
    {
        let health = health.clone();
        tokio::spawn(async move {
            if let Err(err) = monitor.run().await {
                error!("netlink monitor stopped: {err}");
                health.task_dead("netlink-monitor");
            }
        });
    }

    let portmap = name_ports(&nl, &cache_rx).await?;
    let (config, config_state) = load_config(&portmap);
    let Identity { ipv6_secret, ula } = load_identity();

    let (publisher, world_rx) = Publisher::with_derive(
        World::new(config, portmap),
        Box::new(openfeo_reconcile::derive::derive),
    );
    let publisher = Arc::new(publisher);
    publisher.update(|world| {
        let cache = cache_rx.borrow();
        world.links = Arc::new(link_facts(&cache, &|name| port_speed(&world.ports, name)));
        world.addresses = Arc::new(addr_facts(&cache, openfeo_runtime::clock::uptime_ms()));
        world.routes = Arc::new(kernel_routes(&cache));
        world.ula = ula;
    });

    {
        let publisher = publisher.clone();
        let cache_rx = cache_rx.clone();
        supervisor.spawn("netlink-facts", move || {
            netlink_facts_task(publisher.clone(), cache_rx.clone())
        });
    }
    spawn_health_events(&supervisor, &publisher, &health_view_rx);
    let goodbyes = spawn_families(&supervisor, &publisher, &world_rx, ipv6_secret);
    tokio::spawn(crate::restart::run(
        restart.asked,
        move || goodbyes.say(),
        restart.pid1,
    ));
    crate::dns::spawn(&supervisor, &publisher, &world_rx);
    crate::ra::spawn(&supervisor, &publisher, &world_rx);
    crate::dhcp6_server::spawn(&supervisor, &publisher, &world_rx);
    crate::time::spawn(&supervisor, &publisher, &world_rx);
    crate::api::spawn(
        &supervisor,
        &publisher,
        &world_rx,
        &health_view_rx,
        &nl,
        crate::api::Boot {
            config_state: config_state.clone(),
            version: version.to_owned(),
            extra_host: crate::panel_host::from_cmdline(cmdline),
            confirm_secs: crate::confirm_secs::from_cmdline(cmdline),
            log,
            cache: cache_rx.clone(),
            // Started before the apply task, so that its first pass has the throttles kept
            // from before the restart (SPEC §7.5); the API asks through the handle.
            holds: holds::spawn(&supervisor, &publisher, &world_rx, HOLDS_PATH.into()),
        },
        restarts,
    );
    {
        let health = health.clone();
        supervisor.spawn("apply", move || {
            apply_task(
                world_rx.clone(),
                cache_rx.clone(),
                nl.clone(),
                health.clone(),
                ipv6_secret,
                publisher.clone(),
            )
        });
    }

    std::future::pending().await
}

/// What the restart task is started with once the families are up.
struct RestartEnds {
    /// Where the API's asks arrive.
    asked: crate::restart::Asked,
    /// Tells the heartbeat task, which owns the control pipe, to ask PID 1.
    pid1: watch::Sender<bool>,
}

/// The heartbeat to PID 1 (SPEC §5.3), started before anything else can hang, and with it the
/// ends of a restart asked through the API (SPEC §6.3): the API asks, the restart task says
/// the goodbyes, and the heartbeat task, which owns the pipe, asks PID 1. Returns the
/// heartbeat's view of health, what the API asks a restart with, and the restart task's ends.
fn spawn_heartbeat(
    health: &HealthTracker,
    hung: Arc<AtomicBool>,
) -> (
    watch::Receiver<HealthView>,
    crate::restart::Restarts,
    RestartEnds,
) {
    let ctl = CtlPipe::from_env();
    if ctl.is_none() {
        warn!("no control pipe (not supervised by PID 1); heartbeats go nowhere");
    }
    // Healthy until the first beat says otherwise; the API and the health events read this.
    let (health_view_tx, health_view_rx) = watch::channel(HealthView {
        healthy: true,
        unhealthy: Vec::new(),
    });
    let (restarts, asked) = crate::restart::channel();
    let (pid1, restart_due) = watch::channel(false);
    tokio::spawn(heartbeat::run(
        ctl,
        health.clone(),
        hung,
        health_view_tx,
        restart_due,
    ));
    (health_view_rx, restarts, RestartEnds { asked, pid1 })
}

/// The tasks that exist once per WAN or LAN (SPEC §6.3): the DHCPv4 client, PPPoE, the two
/// IPv6 clients of a WAN, and the DHCPv4 server of a LAN. The two families with a goodbye to
/// say before a restart can be halted; the others are never stopped for one, the DHCPv4 client
/// above all, which would give its lease back.
fn spawn_families(
    supervisor: &Supervisor,
    publisher: &Arc<Publisher>,
    world_rx: &openfeo_runtime::world::WorldRx,
    ipv6_secret: Option<[u8; 16]>,
) -> crate::restart::Goodbyes {
    crate::family::spawn(crate::dhcp4::Dhcp4Clients, supervisor, publisher, world_rx);
    let secret = ipv6_secret.unwrap_or([0; 16]);
    let pppoe = crate::family::spawn_haltable(
        crate::pppoe::PppoeClients { secret },
        supervisor,
        publisher,
        world_rx,
    );
    crate::family::spawn(
        crate::ipv6::RaClients { secret },
        supervisor,
        publisher,
        world_rx,
    );
    crate::family::spawn(crate::dhcp6::Dhcp6Clients, supervisor, publisher, world_rx);
    let dhcp4_servers = crate::family::spawn_haltable(
        crate::dhcp4_server::Dhcp4Servers,
        supervisor,
        publisher,
        world_rx,
    );
    crate::restart::Goodbyes {
        pppoe,
        dhcp4_servers,
    }
}

/// What `/state/identity/` holds for IPv6, loaded before the World exists.
struct Identity {
    /// The stable-privacy secret the links applier writes to a WAN port before it comes up.
    ipv6_secret: Option<[u8; 16]>,
    /// The ULA /48 every LAN takes a /64 from once a WAN carries IPv6.
    ula: Option<ipnet::Ipv6Net>,
}

fn load_identity() -> Identity {
    // The IPv6 stable-privacy secret (SPEC §5.2, §7.3): the links applier writes it to a WAN
    // port before the port comes up, so it is settled before the World exists.
    let ipv6_secret: Option<[u8; 16]> = match crate::ipv6::load_or_create_ipv6_secret(
        std::path::Path::new(crate::ipv6::IPV6_SECRET_PATH),
    ) {
        Ok((secret, created)) => {
            info!(
                "identity: ipv6 secret {}",
                if created { "created" } else { "loaded" }
            );
            Some(secret)
        }
        Err(err) => {
            warn!("identity: ipv6 secret: {err}; stable-privacy addressing is off");
            None
        }
    };
    // The ULA /48 (SPEC §5.2, §7.3): every LAN takes a /64 from it once a WAN carries IPv6.
    let ula = match crate::identity::load_or_create_ula(std::path::Path::new(
        crate::identity::ULA_PATH,
    )) {
        Ok((ula, created)) => {
            info!("{}", crate::identity::ula_line(ula, created));
            Some(ula)
        }
        Err(err) => {
            warn!("identity: ula: {err}; no unique local addresses this boot");
            None
        }
    };
    Identity { ipv6_secret, ula }
}

/// `tracing` into the 8 MiB ring and `/dev/kmsg` (stderr when that is not openable). The
/// ring, for the API to read (SPEC §8.3).
fn init_logging() -> Arc<Ring> {
    let ring = Arc::new(Ring::new(DEFAULT_RING_BYTES));
    let kmsg = std::fs::OpenOptions::new()
        .write(true)
        .open(KMSG)
        .ok()
        .map(|file| Box::new(file) as Box<dyn std::io::Write + Send>);
    if let Err(err) = openfeo_runtime::log::init("openfeo", ring.clone(), kmsg) {
        let _ = writeln!(std::io::stderr(), "openfeo: logging: {err}");
    }
    ring
}

fn spawn_chaos(knob: Chaos, hung: Arc<AtomicBool>) {
    tokio::spawn(async move {
        tokio::time::sleep(knob.after()).await;
        match knob {
            Chaos::ChildExit { .. } => {
                info!("chaos child-exit: exiting with status 3");
                std::process::exit(3)
            }
            Chaos::ChildHang { .. } => {
                info!("chaos child-hang: heartbeats stopped");
                hung.store(true, Ordering::Relaxed);
            }
        }
    });
}

/// Enumerate the ports, give them sticky names, rename the kernel interfaces, persist the map.
async fn name_ports(
    nl: &Netlink,
    cache_rx: &watch::Receiver<Arc<Cache>>,
) -> anyhow::Result<PortMap> {
    let inventory = ports::enumerate(Path::new(SYSFS_CLASS_NET))
        .with_context(|| format!("ports: cannot read {SYSFS_CLASS_NET}"))?;
    for skipped in &inventory.skipped {
        debug!("port skipped {}: {}", skipped.ifname, skipped.reason);
    }
    let known = known_portmap();
    let present: Vec<PresentPort> = inventory
        .ports
        .iter()
        .map(|port| PresentPort {
            id: port.id.clone(),
            ifname: port.ifname.clone(),
            mac: port.mac.parse().unwrap_or(MacAddr([0; 6])),
        })
        .collect();
    let assignment = assign(&known, &present);
    for port in &inventory.ports {
        let name = assignment
            .names
            .get(&port.ifname)
            .map_or("?", String::as_str);
        let tag = if assignment.added.iter().any(|e| e.id == port.id) {
            "new"
        } else {
            "known"
        };
        info!(
            "port {name} {} id={} mac={} ({tag})",
            port.ifname, port.id, port.mac
        );
    }
    for missing in &assignment.missing {
        warn!("port missing {} id={}", missing.name, missing.id);
    }
    info!("ports total={}", inventory.ports.len());

    rename_ports(nl, cache_rx, &assignment.names).await?;

    if assignment.added.is_empty() {
        info!("portmap: unchanged ({} ports)", assignment.map.ports.len());
    } else {
        match persist_portmap(&assignment.map) {
            Ok(()) => info!(
                "portmap: recorded {} new ports in {PORTMAP_PATH}",
                assignment.added.len()
            ),
            Err(err) => warn!("portmap: cannot write {PORTMAP_PATH}: {err:#}"),
        }
    }
    Ok(assignment.map)
}

/// The persisted port map, or an empty one when there is none (first boot) or it is unreadable.
fn known_portmap() -> PortMap {
    match std::fs::read_to_string(PORTMAP_PATH) {
        Ok(text) => file::parse_portmap(&text).unwrap_or_else(|err| {
            warn!("portmap: {PORTMAP_PATH}: {err}; starting empty");
            PortMap::default()
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => PortMap::default(),
        Err(err) => {
            warn!("portmap: cannot read {PORTMAP_PATH}: {err}; starting empty");
            PortMap::default()
        }
    }
}

/// Rename the kernel interfaces to their `pN` names (down first, SPEC §7.1) and wait for the
/// cache to show the new names, so the first World carries facts under the right keys.
async fn rename_ports(
    nl: &Netlink,
    cache_rx: &watch::Receiver<Arc<Cache>>,
    names: &std::collections::BTreeMap<String, String>,
) -> anyhow::Result<()> {
    let cache = cache_rx.borrow().clone();
    let current: Vec<(u32, String)> = cache
        .links
        .values()
        .map(|link| (link.index, link.name.clone()))
        .collect();
    let plan = rename::plan(&current, names);
    for step in &plan {
        if cache.links.get(&step.index).is_some_and(|link| link.up) {
            nl.link_set_up(step.index, false)
                .await
                .with_context(|| format!("set link {} down before renaming", step.index))?;
        }
        nl.link_set_name(step.index, &step.to)
            .await
            .with_context(|| format!("rename link {} to {}", step.index, step.to))?;
        if !step.to.starts_with("rn") {
            let from = current
                .iter()
                .find(|(index, _)| *index == step.index)
                .map_or("?", |(_, name)| name.as_str());
            info!("renamed {from} -> {}", step.to);
        }
    }
    if plan.is_empty() {
        return Ok(());
    }
    let wanted: Vec<&String> = names.values().collect();
    let mut rx = cache_rx.clone();
    let settled = tokio::time::timeout(RENAME_SETTLE, async {
        loop {
            if wanted
                .iter()
                .all(|name| rx.borrow_and_update().link_by_name(name).is_some())
            {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    })
    .await;
    if settled.is_err() {
        warn!("ports: renamed interfaces did not all appear in the cache within 2s");
    }
    Ok(())
}

fn persist_portmap(map: &PortMap) -> anyhow::Result<()> {
    let path = Path::new(PORTMAP_PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    atomic::write(
        path,
        file::render_portmap(map)?.as_bytes(),
        load::STATE_FILE_MODE,
    )?;
    Ok(())
}

/// Load `config.toml` against the live port map, falling back to first-boot defaults (which
/// keep a refused file's admin password), and say on the console which it was.
fn load_config(portmap: &PortMap) -> (Config, ConfigState) {
    let path = Path::new(CONFIG_PATH);
    let result = load::load(path, portmap);
    // Only a refused file is read again, for what it still says about the admin password.
    let text = if result.is_err() {
        std::fs::read_to_string(path).ok()
    } else {
        None
    };
    let decision = config_decision(result, text.as_deref());
    match &decision {
        ConfigDecision::Use(loaded) => match loaded.source {
            Source::File => {
                if let Some(from) = loaded.migrated_from {
                    info!("config: migrated from version {from}");
                }
                info!(
                    "config: loaded {CONFIG_PATH} version={}",
                    loaded.config.config_version
                );
            }
            Source::FirstBootDefaults => info!(
                "config: none at {CONFIG_PATH}; first-boot defaults (all ports in lan0 192.168.1.1/24)"
            ),
        },
        ConfigDecision::Defaults {
            reason, violations, ..
        } => {
            error!("config: {reason}; using first-boot defaults");
            for violation in violations {
                error!(
                    "config: error path={} code={} {}",
                    violation.path, violation.code, violation.message
                );
            }
        }
    }
    config_to_run(decision, portmap)
}

/// Link facts from the cache, keyed by name.
fn link_facts(
    cache: &Cache,
    speed_of: &dyn Fn(&str) -> Option<u32>,
) -> std::collections::BTreeMap<String, LinkFact> {
    cache
        .links
        .values()
        .map(|link| {
            (
                link.name.clone(),
                LinkFact {
                    index: link.index,
                    name: link.name.clone(),
                    up: link.up,
                    carrier: link.carrier,
                    mac: link.mac.map(MacAddr),
                    mtu: link.mtu,
                    link_local6: cache.addrs.iter().find_map(|addr| match addr.net {
                        ipnet::IpNet::V6(net)
                            if addr.ifindex == link.index
                                && net.addr().segments()[0] & 0xffc0 == 0xfe80 =>
                        {
                            Some(net.addr())
                        }
                        _ => None,
                    }),
                    speed_mbps: if link.carrier {
                        speed_of(&link.name)
                    } else {
                        None
                    },
                },
            )
        })
        .collect()
}

/// Every address the kernel holds on a link the cache knows (SPEC §6.2), deprecated when its
/// preferred lifetime has run out at `now_ms` on the process clock.
fn addr_facts(cache: &Cache, now_ms: u64) -> std::collections::BTreeSet<AddrFact> {
    cache
        .addrs
        .iter()
        .filter_map(|addr| {
            let link = cache.links.get(&addr.ifindex)?;
            Some(AddrFact {
                ifname: link.name.clone(),
                net: addr.net,
                peer: addr.peer,
                deprecated: addr.preferred_until_ms.is_some_and(|until| until <= now_ms),
            })
        })
        .collect()
}

/// A physical port's negotiated speed from sysfs; nothing for any other interface.
fn port_speed(ports: &PortMap, name: &str) -> Option<u32> {
    if ports.names().any(|port| port == name) {
        openfeo_platform::ports::speed_mbps_at(Path::new("/sys/class/net"), name)
    } else {
        None
    }
}

/// The unicast routes the kernel holds in the main table through an interface, by family,
/// whoever installed them (ADR-0019): the default routes and, for a resolver a classless-only
/// lease reaches without one, the routes that cover it (#32). A blackhole has no interface.
fn kernel_routes(cache: &Cache) -> std::collections::BTreeSet<KernelRoute> {
    cache
        .routes
        .iter()
        .filter(|route| {
            route.table == openfeo_netlink::TABLE_MAIN
                && route.kind == openfeo_netlink::RouteKind::Unicast
        })
        .filter_map(|route| {
            let link = cache.links.get(&route.oif?)?;
            Some(KernelRoute {
                v6: route.v6,
                ifname: link.name.clone(),
                dst: route.dst,
            })
        })
        .collect()
}

/// Publish a new World whenever the link facts or the kernel's default routes change; log
/// carrier transitions of our ports.
async fn netlink_facts_task(
    publisher: Arc<Publisher>,
    mut cache_rx: watch::Receiver<Arc<Cache>>,
) -> Result<(), TaskError> {
    loop {
        cache_rx.changed().await.map_err(|_| "netlink cache gone")?;
        let current = publisher.current();
        let (facts, routes, addresses) = {
            let cache = cache_rx.borrow_and_update();
            (
                link_facts(&cache, &|name| port_speed(&current.ports, name)),
                kernel_routes(&cache),
                addr_facts(&cache, openfeo_runtime::clock::uptime_ms()),
            )
        };
        if *current.links == facts && *current.routes == routes && *current.addresses == addresses {
            continue;
        }
        drop(current);
        publisher.update(|world| {
            if *world.routes != routes {
                world.routes = Arc::new(routes);
            }
            if *world.addresses != addresses {
                world.addresses = Arc::new(addresses);
            }
            if *world.links == facts {
                return;
            }
            for (name, fact) in &facts {
                if !world.ports.names().any(|port| port == name) {
                    continue;
                }
                let before = world.links.get(name).map(|old| old.carrier);
                if before != Some(fact.carrier) && (before.is_some() || fact.carrier) {
                    info!("link {name} {}", if fact.carrier { "up" } else { "down" });
                }
            }
            world.links = Arc::new(facts);
        });
    }
}

/// The event for a change of health (SPEC §10), or none when `healthy` did not change.
fn health_event(was_healthy: bool, view: &HealthView) -> Option<EventDraft> {
    if view.healthy == was_healthy {
        None
    } else if view.healthy {
        Some(EventDraft::new("health.ok"))
    } else {
        Some(EventDraft::new("health.degraded").with("unhealthy", view.unhealthy.join(", ")))
    }
}

fn spawn_health_events(
    supervisor: &Supervisor,
    publisher: &Arc<Publisher>,
    view: &watch::Receiver<HealthView>,
) {
    let (publisher, view) = (publisher.clone(), view.clone());
    supervisor.spawn("health-events", move || {
        health_events_task(publisher.clone(), view.clone())
    });
}

/// Emit `health.degraded` and `health.ok` on the edges of the heartbeat's view. The heartbeat
/// starts before the publisher exists, so it only sends the view; this task turns it into
/// events.
async fn health_events_task(
    publisher: Arc<Publisher>,
    mut view: watch::Receiver<HealthView>,
) -> Result<(), TaskError> {
    let mut was_healthy = true;
    loop {
        let latest = view.borrow_and_update().clone();
        if let Some(event) = health_event(was_healthy, &latest) {
            publisher.emit(event);
        }
        was_healthy = latest.healthy;
        view.changed().await.map_err(|_| "the heartbeat is gone")?;
    }
}

/// The appliers of one child; a restarted child builds fresh ones (and fresh libnftables
/// contexts, one for the firewall and one for the traffic tables), so its first pass applies
/// the ruleset and the traffic tables once and adopts everything else.
struct Appliers {
    nl: Netlink,
    links: LinksApplier,
    routing: RoutingApplier,
    nft: NftApplier,
    sysctl: SysctlApplier,
    traffic: TrafficApplier,
}

/// What the apply loop runs: the router's appliers, or in a test ones that fail when told to.
trait Apply {
    /// One subsystem's pass; the operation count on success.
    fn run(
        &mut self,
        subsystem: Subsystem,
        world: &World,
        cache: &Cache,
        desired_nft: &DesiredNft,
    ) -> impl Future<Output = Result<usize, ApplyError>> + Send;
}

impl Appliers {
    fn new(nl: Netlink, ipv6_secret: Option<[u8; 16]>) -> Result<Self, TaskError> {
        let context =
            || Nft::new().map_err(|err| TaskError::from(format!("libnftables context: {err}")));
        Ok(Appliers {
            nl,
            links: ipv6_secret.map_or_else(LinksApplier::new, LinksApplier::with_ipv6_secret),
            routing: RoutingApplier::new(),
            nft: NftApplier::new(context()?),
            sysctl: SysctlApplier::new(),
            traffic: TrafficApplier::new(context()?),
        })
    }
}

impl Apply for Appliers {
    async fn run(
        &mut self,
        subsystem: Subsystem,
        world: &World,
        cache: &Cache,
        desired_nft: &DesiredNft,
    ) -> Result<usize, ApplyError> {
        let nl = &self.nl;
        let report = match subsystem {
            Subsystem::Links => {
                self.links
                    .apply(&openfeo_reconcile::links::links(world), cache, nl)
                    .await?
            }
            Subsystem::Routing => {
                self.routing
                    .apply(&openfeo_reconcile::routing::routing(world), cache, nl)
                    .await?
            }
            Subsystem::Nft => self.nft.apply(desired_nft)?,
            Subsystem::Sysctl => self.sysctl.apply(&openfeo_reconcile::sysctl::sysctl(
                world,
                desired_nft.forwarding,
            ))?,
            Subsystem::Traffic => self
                .traffic
                .apply(&openfeo_reconcile::traffic::traffic(world, desired_nft))?,
            Subsystem::Netlink | Subsystem::Config | Subsystem::Supervisor => {
                openfeo_apply::Report::default()
            }
        };
        Ok(report.ops)
    }
}

/// [`apply_loop`] with the router's own appliers.
async fn apply_task(
    world_rx: WorldRx,
    cache_rx: watch::Receiver<Arc<Cache>>,
    nl: Netlink,
    health: HealthTracker,
    ipv6_secret: Option<[u8; 16]>,
    publisher: Arc<Publisher>,
) -> Result<(), TaskError> {
    let appliers = Appliers::new(nl, ipv6_secret)?;
    apply_loop(appliers, world_rx, cache_rx, health, publisher).await
}

/// The reconcile/apply loop (SPEC §6.2): on every World or cache change, one pass over
/// [`APPLY_ORDER`]; sysctl only after the ruleset applied in the same pass. Whether the kernel
/// has the traffic tables and caps is written back to the World when it changes
/// ([`outcome_to_publish`]), which is the one fact this loop publishes.
///
/// A pass that failed is tried again after a wait, twice the last up to [`MAX_APPLY_BACKOFF`],
/// and at once when the World changes: what changed may be what it failed for, and is owed to
/// every other applier either way. Only a wait that ran its length lengthens the next.
async fn apply_loop(
    mut appliers: impl Apply,
    mut world_rx: WorldRx,
    mut cache_rx: watch::Receiver<Arc<Cache>>,
    health: HealthTracker,
    publisher: Arc<Publisher>,
) -> Result<(), TaskError> {
    let mut backoff = Duration::from_secs(1);
    let mut traffic_retry = TrafficRetry::default();
    let mut announced = false;
    loop {
        let world = world_rx.borrow_and_update().clone();
        let cache = cache_rx.borrow_and_update().clone();
        let generation = world.generation;
        let desired_nft = openfeo_reconcile::nft::nft(&world);
        let mut total_ops = 0;
        let mut converging_ops = 0;
        let mut failed = false;
        let mut nft_ok = false;
        let mut traffic = None;
        for subsystem in APPLY_ORDER {
            if !may_run(subsystem, nft_ok) {
                debug!("apply {subsystem} skipped: ruleset not applied this pass");
                continue;
            }
            if subsystem == Subsystem::Traffic && !traffic_retry.may_run(Instant::now()) {
                debug!("apply {subsystem} skipped: a refused batch waits its turn");
                continue;
            }
            let result = {
                let _in_flight = health.begin(subsystem);
                appliers.run(subsystem, &world, &cache, &desired_nft).await
            };
            if subsystem == Subsystem::Traffic {
                traffic = Some(result.as_ref().map(drop).map_err(drop));
            }
            match result {
                Ok(ops) => {
                    health.set(subsystem, Status::Ok);
                    nft_ok |= subsystem == Subsystem::Nft;
                    if ops > 0 {
                        info!("apply {subsystem} generation={generation} ops={ops}");
                    } else {
                        debug!("apply {subsystem} generation={generation} ops=0");
                    }
                    total_ops += ops;
                    if matches!(subsystem, Subsystem::Links | Subsystem::Routing) {
                        converging_ops += ops;
                    }
                    if subsystem == Subsystem::Traffic {
                        traffic_retry.applied();
                    }
                }
                Err(err) => {
                    health.set(subsystem, Status::Degraded(err.to_string()));
                    let wait = if holds_the_loop(subsystem) {
                        failed = true;
                        backoff
                    } else {
                        traffic_retry.refused(Instant::now())
                    };
                    warn!(
                        "apply {subsystem} failed: {err}; retry in {}s",
                        wait.as_secs()
                    );
                }
            }
        }
        if let Some(outcome) =
            traffic.and_then(|now| outcome_to_publish(world.traffic_applied, now))
        {
            publisher.update(|world| world.traffic_applied = outcome);
        }
        if failed {
            tokio::select! {
                () = tokio::time::sleep(backoff) => {
                    backoff = (backoff * 2).min(MAX_APPLY_BACKOFF);
                }
                changed = world_rx.changed() => changed.map_err(|_| "world publisher gone")?,
            }
            continue;
        }
        backoff = Duration::from_secs(1);
        if announce_ready(converging_ops, total_ops, announced) {
            info!("ready generation={generation}");
            announced = true;
        } else if converging_ops > 0 {
            announced = false;
        }
        tokio::select! {
            changed = world_rx.changed() => changed.map_err(|_| "world publisher gone")?,
            changed = cache_rx.changed() => changed.map_err(|_| "netlink cache gone")?,
            () = until(traffic_retry.due()) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_events_fire_on_the_edges_only() {
        let bad = HealthView {
            healthy: false,
            unhealthy: vec!["dns".to_owned(), "nft".to_owned()],
        };
        let good = HealthView {
            healthy: true,
            unhealthy: Vec::new(),
        };
        let degraded = health_event(true, &bad).unwrap();
        assert_eq!(degraded.topic, "health.degraded");
        assert_eq!(degraded.fields["unhealthy"], "dns, nft");
        assert_eq!(health_event(false, &bad), None);
        assert_eq!(health_event(false, &good).unwrap().topic, "health.ok");
        assert_eq!(health_event(true, &good), None);
    }

    /// The appliers take what they want from each World they are handed, so a config swapped
    /// into the World reaches the kernel with no restart: here a second LAN.
    #[test]
    fn the_appliers_follow_a_changed_config() {
        const VM_STATIC: &str = include_str!("../../../harness/fixtures/vm-static.toml");
        let ports = openfeo_config::PortMap {
            ports: (0..4)
                .map(|i| openfeo_config::PortMapEntry {
                    id: format!("pci-0000:00:0{}.0", i + 3),
                    name: format!("p{i}"),
                })
                .collect(),
        };
        let mut world = World::new(openfeo_config::file::parse(VM_STATIC).unwrap(), ports);
        let bridges = |world: &World| -> Vec<String> {
            openfeo_reconcile::links::links(world)
                .bridges
                .keys()
                .cloned()
                .collect()
        };
        assert_eq!(bridges(&world), ["br-lan0"]);
        let before_nft = format!("{:?}", openfeo_reconcile::nft::nft(&world));
        assert!(!before_nft.contains("br-lan1"));
        let mut config = (*world.config).clone();
        config.lans.push(openfeo_config::Lan {
            name: "lan1".to_owned(),
            ports: vec!["p3".to_owned()],
            ipv4: "192.168.2.1/24".to_owned(),
            ..openfeo_config::Lan::default()
        });
        world.config = Arc::new(config);
        assert_eq!(bridges(&world), ["br-lan0", "br-lan1"]);
        let routing = format!("{:?}", openfeo_reconcile::routing::routing(&world));
        assert!(routing.contains("192.168.2.1/24"), "{routing}");
        let nft = format!("{:?}", openfeo_reconcile::nft::nft(&world));
        assert!(nft.contains("br-lan1"), "{nft}");
    }

    #[test]
    fn every_kernel_address_becomes_a_fact_with_its_interface() {
        use openfeo_netlink::{Addr, Link};
        let mut cache = Cache::default();
        cache.links.insert(
            2,
            Link {
                index: 2,
                name: "br-lan0".to_owned(),
                kind: None,
                master: None,
                parent: None,
                vlan_id: None,
                up: true,
                carrier: true,
                mac: None,
                mtu: 1500,
            },
        );
        for (ifindex, net, preferred_until_ms) in [
            (2, "192.168.1.1/24", None),
            (2, "2001:db8:1:1::1/64", Some(500)),
            (9, "203.0.113.9/24", None),
        ] {
            cache.addrs.insert(Addr {
                ifindex,
                net: net.parse().unwrap(),
                scope: 0,
                peer: None,
                preferred_until_ms,
                valid_until_ms: None,
            });
        }
        let facts = addr_facts(&cache, 1_000);
        assert_eq!(
            facts.len(),
            2,
            "an address on a link the cache does not know is left out"
        );
        assert!(facts.iter().any(|a| a.ifname == "br-lan0"
            && a.net.to_string() == "192.168.1.1/24"
            && !a.deprecated));
        assert!(
            facts
                .iter()
                .any(|a| a.net.to_string() == "2001:db8:1:1::1/64" && a.deprecated),
            "preferred until 500 ms, and it is 1000 ms"
        );
    }

    #[test]
    fn kernel_routes_from_the_cache_name_their_interface_and_skip_other_tables() {
        use openfeo_netlink::{Link, Route, RouteKind, TABLE_MAIN};
        let mut cache = Cache::default();
        for (index, name) in [(2, "p0"), (3, "p1")] {
            cache.links.insert(
                index,
                Link {
                    index,
                    name: name.to_owned(),
                    kind: None,
                    master: None,
                    parent: None,
                    vlan_id: None,
                    up: true,
                    carrier: true,
                    mac: None,
                    mtu: 1500,
                },
            );
        }
        let route = |v6: bool, table: u32, oif: Option<u32>, kind: RouteKind| Route {
            v6,
            table,
            dst: None,
            gateway: None,
            oif,
            protocol: 3,
            priority: 10,
            kind,
            pref_src: None,
        };
        cache
            .routes
            .insert(route(false, TABLE_MAIN, Some(2), RouteKind::Unicast));
        cache
            .routes
            .insert(route(true, TABLE_MAIN, Some(2), RouteKind::Unicast));
        cache
            .routes
            .insert(route(true, 100, Some(3), RouteKind::Unicast));
        cache
            .routes
            .insert(route(true, TABLE_MAIN, None, RouteKind::Blackhole));
        cache
            .routes
            .insert(route(false, TABLE_MAIN, Some(9), RouteKind::Unicast));
        let mut prefixed = route(false, TABLE_MAIN, Some(2), RouteKind::Unicast);
        prefixed.dst = Some("198.51.100.0/24".parse().unwrap());
        cache.routes.insert(prefixed);
        let facts = kernel_routes(&cache);
        assert_eq!(
            facts,
            std::collections::BTreeSet::from([
                KernelRoute {
                    v6: false,
                    ifname: "p0".to_owned(),
                    dst: None
                },
                KernelRoute {
                    v6: true,
                    ifname: "p0".to_owned(),
                    dst: None
                },
                KernelRoute {
                    v6: false,
                    ifname: "p0".to_owned(),
                    dst: Some("198.51.100.0/24".parse().unwrap()),
                },
            ])
        );
    }

    #[test]
    fn sysctl_waits_for_nft() {
        assert!(!may_run(Subsystem::Sysctl, false));
        assert!(may_run(Subsystem::Sysctl, true));
        for subsystem in [Subsystem::Links, Subsystem::Routing, Subsystem::Nft] {
            assert!(may_run(subsystem, false), "{subsystem}");
            assert!(may_run(subsystem, true), "{subsystem}");
        }
    }

    #[test]
    fn ready_follows_converged_passes() {
        // Nothing happened and ready was already said: silence.
        assert!(!announce_ready(0, 0, true));
        // Nothing happened after work in an earlier pass: ready.
        assert!(announce_ready(0, 0, false));
        // Only nft/sysctl work (a restarted child applying its ruleset once): the kernel is
        // converged, nothing more will arrive on the cache, say ready now.
        assert!(announce_ready(0, 1, true));
        assert!(announce_ready(0, 3, false));
        // Links or routing changed: the cache has yet to show it, a later pass decides.
        assert!(!announce_ready(2, 2, false));
        assert!(!announce_ready(1, 2, true));
    }

    #[test]
    fn apply_order_ends_with_the_traffic_tables() {
        assert_eq!(
            APPLY_ORDER,
            [
                Subsystem::Links,
                Subsystem::Routing,
                Subsystem::Nft,
                Subsystem::Sysctl,
                Subsystem::Traffic
            ]
        );
    }

    /// A router whose traffic tables are refused still forwards (SPEC §7.5): the lever that
    /// switches forwarding on waits for the firewall alone and is pulled before the traffic
    /// tables are tried, and the traffic tables wait for nothing.
    #[test]
    fn forwarding_waits_for_the_firewall_and_not_for_the_traffic_tables() {
        assert!(may_run(Subsystem::Sysctl, true));
        assert!(!may_run(Subsystem::Sysctl, false));
        assert!(may_run(Subsystem::Traffic, false));
        assert!(may_run(Subsystem::Traffic, true));
        let place = |subsystem| APPLY_ORDER.iter().position(|each| *each == subsystem);
        assert!(place(Subsystem::Sysctl) < place(Subsystem::Traffic));
        assert!(place(Subsystem::Nft) < place(Subsystem::Sysctl));
    }

    /// A refused traffic batch is tried again on a clock of its own: a second after the first
    /// refusal, each wait twice the last up to the loop's longest, and from a second again once
    /// a batch is applied. Nothing else in the loop sleeps for it (SPEC §7.5: a fault in the
    /// counting never costs a packet, and a route or a firewall change is a packet's business).
    #[test]
    fn a_refused_traffic_batch_waits_a_turn_of_its_own() {
        let start = Instant::now();
        let mut retry = TrafficRetry::default();
        assert!(retry.may_run(start));
        assert_eq!(retry.due(), None);

        assert_eq!(retry.refused(start), Duration::from_secs(1));
        assert_eq!(retry.due(), Some(start + Duration::from_secs(1)));
        assert!(!retry.may_run(start));
        assert!(!retry.may_run(start + Duration::from_millis(999)));
        assert!(retry.may_run(start + Duration::from_secs(1)));

        let mut now = start + Duration::from_secs(1);
        let mut waits = Vec::new();
        for _ in 0..6 {
            let wait = retry.refused(now);
            assert!(!retry.may_run(now));
            now += wait;
            assert!(retry.may_run(now));
            waits.push(wait.as_secs());
        }
        assert_eq!(waits, [2, 4, 8, 16, 30, 30]);
        assert_eq!(MAX_APPLY_BACKOFF, Duration::from_secs(30));

        retry.applied();
        assert!(retry.may_run(now));
        assert_eq!(retry.due(), None);
        assert_eq!(retry.refused(now), Duration::from_secs(1));
    }

    /// The other appliers' failures put the whole loop to sleep; the traffic tables' do not.
    #[test]
    fn only_what_forwarding_needs_holds_the_loop_back() {
        for subsystem in APPLY_ORDER {
            assert_eq!(
                holds_the_loop(subsystem),
                subsystem != Subsystem::Traffic,
                "{subsystem}"
            );
        }
    }

    #[test]
    fn the_outcome_is_published_when_it_changes_and_only_then() {
        use TrafficApplied::{Applied, NotYet, Refused};
        assert_eq!(outcome_to_publish(NotYet, Ok(())), Some(Applied));
        assert_eq!(outcome_to_publish(NotYet, Err(())), Some(Refused));
        assert_eq!(outcome_to_publish(Applied, Ok(())), None);
        assert_eq!(outcome_to_publish(Applied, Err(())), Some(Refused));
        assert_eq!(outcome_to_publish(Refused, Err(())), None);
        assert_eq!(outcome_to_publish(Refused, Ok(())), Some(Applied));
    }

    // --- the loop itself --------------------------------------------------------------------

    /// One applier's pass: when, which, and how many devices the World it was given held.
    type Pass = (Duration, Subsystem, usize);

    /// Appliers that do nothing, one of which always fails.
    struct Scripted {
        began: Instant,
        failing: Subsystem,
        passes: Arc<std::sync::Mutex<Vec<Pass>>>,
    }

    impl Apply for Scripted {
        fn run(
            &mut self,
            subsystem: Subsystem,
            world: &World,
            _cache: &Cache,
            _desired_nft: &DesiredNft,
        ) -> impl Future<Output = Result<usize, ApplyError>> + Send {
            let pass = (self.began.elapsed(), subsystem, world.holds.len());
            self.passes.lock().unwrap().push(pass);
            std::future::ready(if self.failing == subsystem {
                Err(ApplyError::Unresolvable("scripted".to_owned()))
            } else {
                Ok(0)
            })
        }
    }

    /// The loop over [`Scripted`] appliers, on tokio's paused clock.
    struct Loop {
        publisher: Arc<Publisher>,
        passes: Arc<std::sync::Mutex<Vec<Pass>>>,
        _cache: watch::Sender<Arc<Cache>>,
    }

    impl Loop {
        fn start(failing: Subsystem) -> Loop {
            let world = World::new(Config::default(), PortMap::default());
            let (publisher, world_rx) = Publisher::new(world);
            let publisher = Arc::new(publisher);
            let (cache, cache_rx) = watch::channel(Arc::new(Cache::default()));
            let passes = Arc::new(std::sync::Mutex::new(Vec::new()));
            let appliers = Scripted {
                began: Instant::now(),
                failing,
                passes: passes.clone(),
            };
            tokio::spawn(apply_loop(
                appliers,
                world_rx,
                cache_rx,
                HealthTracker::new(),
                publisher.clone(),
            ));
            Loop {
                publisher,
                passes,
                _cache: cache,
            }
        }

        fn hold(&self, devices: u8) {
            let holds = (0..devices)
                .map(|n| {
                    let hold = openfeo_world::HoldFact {
                        percent: 25,
                        ends_boot_ms: None,
                    };
                    (MacAddr([0x02, 0, 0, 0, 0, n]), hold)
                })
                .collect();
            self.publisher.update(|world| world.holds = Arc::new(holds));
        }

        /// The passes of `subsystem` so far: the second each began in, and the devices held.
        fn passes(&self, of: Subsystem) -> Vec<(u64, usize)> {
            let passes = self.passes.lock().unwrap();
            passes
                .iter()
                .filter(|(_, subsystem, _)| *subsystem == of)
                .map(|(at, _, held)| (at.as_secs(), *held))
                .collect()
        }
    }

    /// A failed pass is tried again after 1, 2, 4 and 8 seconds, and at once when the World
    /// changes (SPEC §6.2). A throttle asked for in the middle of such a wait is said to be in
    /// force from its publication, and one lifted is said to be gone: the kernel has to hear of
    /// both then and not when the wait is over.
    #[tokio::test(start_paused = true)]
    async fn a_changed_world_does_not_wait_out_another_appliers_failure() {
        let router = Loop::start(Subsystem::Links);
        tokio::time::sleep(Duration::from_millis(8_500)).await;
        // The first pass says in the World that the traffic tables are there, which is a change.
        let waits = [(0, 0), (0, 0), (1, 0), (3, 0), (7, 0)];
        assert_eq!(router.passes(Subsystem::Links), waits);
        let quiet = router.passes(Subsystem::Traffic).len();

        router.hold(2);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(router.passes(Subsystem::Traffic)[quiet..], [(8, 2)], "held");
        router.hold(1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            router.passes(Subsystem::Traffic)[quiet..],
            [(8, 2), (8, 1)],
            "and let go"
        );
        // Being woken early makes no wait longer: 8 seconds from the last pass, and then 16.
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(
            router.passes(Subsystem::Links)[waits.len()..],
            [(8, 2), (8, 1), (16, 1), (32, 1)]
        );
    }
}
