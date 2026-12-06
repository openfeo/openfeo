// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The DHCPv4 client tasks (SPEC §7.2): one supervised task per `[wans.dhcp]` WAN, each driving
//! `openfeo_net::dhcp4::Driver` on the WAN's port, publishing the lease as a World fact for the
//! reconcilers, keeping the last lease under `/state/leases` for INIT-REBOOT after a reboot, and
//! the box's DUID under `/state/identity` (SPEC §5.2). Every line logged here is a contract with
//! the harness scenarios.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::Ipv4Net;
use openfeo_config::load::STATE_FILE_MODE;
use openfeo_config::{Dhcp4Lease, Dhcp4Route, file};
use openfeo_net::dhcp4::{Driver, DriverConfig, Event};
use openfeo_platform::atomic;
use openfeo_proto_dhcp4::identity::{client_id, duid_ll, from_hex, hex, iaid};
use openfeo_proto_dhcp4::wire::ClasslessRoute;
use openfeo_proto_dhcp4::{ClientConfig, Lease, Unbound};
use openfeo_reconcile::slices::{Dhcp4ClientSlice, dhcp4_clients};
use openfeo_runtime::Publisher;
use openfeo_runtime::supervise::{BoxedTask, Stop, TaskError};
use openfeo_runtime::world::WorldRx;
use openfeo_world::{Dhcp4Fact, LinkFact, World};
use tracing::{debug, info, warn};

use crate::family::Family;
use crate::state;

/// The box's DUID (DUID-LL, RFC 8415 §11.4) as lowercase hex (SPEC §5.2 `identity/`).
pub const DUID_PATH: &str = "/state/identity/duid";
/// Where each WAN's last DHCPv4 lease is kept (SPEC §5.2 `leases/`).
pub const LEASES_DIR: &str = "/state/leases";

/// `/state/leases/dhcp4-<wan>.toml`.
#[must_use]
pub fn lease_path(wan: &str) -> PathBuf {
    Path::new(LEASES_DIR).join(format!("dhcp4-{wan}.toml"))
}

/// The DUID at `path`, or a DUID-LL made from `lowest_mac` and written there (mode 0600);
/// `true` when it was just made. A file that is not hex is replaced.
///
/// # Errors
///
/// When the file cannot be read for a reason other than its absence, or cannot be written.
pub fn load_or_create_duid(path: &Path, lowest_mac: [u8; 6]) -> io::Result<(Vec<u8>, bool)> {
    match fs::read_to_string(path) {
        Ok(text) => {
            if let Some(duid) = from_hex(text.trim()).filter(|duid| !duid.is_empty()) {
                return Ok((duid, false));
            }
            warn!("identity: {}: not a DUID; replacing it", path.display());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let duid = duid_ll(lowest_mac);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic::write(
        path,
        format!("{}\n", hex(&duid)).as_bytes(),
        STATE_FILE_MODE,
    )?;
    Ok((duid, true))
}

/// The lease as the reconcilers see it.
#[must_use]
pub fn fact_from(lease: &Lease) -> Dhcp4Fact {
    Dhcp4Fact {
        address: net(lease.address, lease.prefix),
        server: lease.server,
        gateway: lease.gateway,
        routes: lease
            .routes
            .iter()
            .map(|route| (net(route.dst, route.prefix).trunc(), route.via))
            .collect(),
        dns: lease.dns.clone(),
        ntp: lease.ntp.clone(),
        domain: lease.domain.clone(),
        mtu: lease.mtu.map(u32::from),
    }
}

fn net(address: Ipv4Addr, prefix: u8) -> Ipv4Net {
    Ipv4Net::new(address, prefix).unwrap_or_else(|_| Ipv4Net::from(address))
}

/// The lease as its file keeps it.
#[must_use]
pub fn lease_file(wan: &str, mac: [u8; 6], lease: &Lease, obtained_unix: u64) -> Dhcp4Lease {
    Dhcp4Lease {
        wan: wan.to_owned(),
        mac: mac_text(mac),
        address: format!("{}/{}", lease.address, lease.prefix),
        server: lease.server.to_string(),
        gateway: lease.gateway.map_or_default(|g| g.to_string()),
        dns: lease.dns.iter().map(ToString::to_string).collect(),
        domain: lease.domain.clone().unwrap_or_default(),
        mtu: lease.mtu.map_or(0, u32::from),
        routes: lease
            .routes
            .iter()
            .map(|route| Dhcp4Route {
                dst: format!("{}/{}", route.dst, route.prefix),
                via: route.via.to_string(),
            })
            .collect(),
        lease_secs: lease.lease_secs,
        t1_secs: lease.t1_secs,
        t2_secs: lease.t2_secs,
        obtained_unix,
        ntp: lease.ntp.iter().map(ToString::to_string).collect(),
        broadcast: lease.broadcast.map_or_default(|b| b.to_string()),
    }
}

/// The lease a file holds, if it is this WAN's and this port's and parses.
#[must_use]
pub fn lease_from_file(file: &Dhcp4Lease, wan: &str, mac: [u8; 6]) -> Option<Lease> {
    if file.wan != wan || file.mac != mac_text(mac) {
        return None;
    }
    let address: Ipv4Net = file.address.parse().ok()?;
    let routes = file
        .routes
        .iter()
        .map(|route| {
            let dst: Ipv4Net = route.dst.parse().ok()?;
            Some(ClasslessRoute {
                dst: dst.addr(),
                prefix: dst.prefix_len(),
                via: route.via.parse().ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Lease {
        address: address.addr(),
        prefix: address.prefix_len(),
        server: file.server.parse().ok()?,
        gateway: optional_addr(&file.gateway).ok()?,
        routes,
        dns: addrs(&file.dns)?,
        domain: (!file.domain.is_empty()).then(|| file.domain.clone()),
        mtu: u16::try_from(file.mtu).ok().filter(|mtu| *mtu != 0),
        ntp: addrs(&file.ntp)?,
        broadcast: optional_addr(&file.broadcast).ok()?,
        lease_secs: file.lease_secs,
        t1_secs: file.t1_secs,
        t2_secs: file.t2_secs,
    })
}

/// `Ok(None)` for an empty field, an error for text that is not an address.
fn optional_addr(text: &str) -> Result<Option<Ipv4Addr>, std::net::AddrParseError> {
    if text.is_empty() {
        Ok(None)
    } else {
        text.parse().map(Some)
    }
}

fn addrs(texts: &[String]) -> Option<Vec<Ipv4Addr>> {
    texts.iter().map(|text| text.parse().ok()).collect()
}

pub(crate) fn mac_text(mac: [u8; 6]) -> String {
    let mut out = String::with_capacity(17);
    for (i, byte) in mac.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `wan wan0 dhcp bound 203.0.113.100/24 via 203.0.113.1 lease=60s t1=20s t2=40s server=203.0.113.1`.
fn bound_line(wan: &str, lease: &Lease) -> String {
    format!(
        "wan {wan} dhcp bound {}/{} via {} lease={}s t1={}s t2={}s server={}",
        lease.address,
        lease.prefix,
        lease
            .default_gateway()
            .map_or_else(|| "none".to_owned(), |gateway| gateway.to_string()),
        lease.lease_secs,
        lease.t1_secs,
        lease.t2_secs,
        lease.server
    )
}

/// `wan wan0 dhcp options dns=203.0.113.1 domain=isp.example mtu=1400 routes=2`.
fn options_line(wan: &str, lease: &Lease) -> String {
    let dns = if lease.dns.is_empty() {
        "none".to_owned()
    } else {
        lease
            .dns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "wan {wan} dhcp options dns={dns} domain={} mtu={} routes={}",
        lease.domain.as_deref().unwrap_or("none"),
        lease
            .mtu
            .map_or_else(|| "none".to_owned(), |mtu| mtu.to_string()),
        lease.routes.len()
    )
}

/// The DHCPv4 client of every WAN of kind DHCP (SPEC §7.2), kept in step with the config by
/// its manager ([`crate::family`]).
#[derive(Debug, Clone, Copy)]
pub struct Dhcp4Clients;

impl Family for Dhcp4Clients {
    type Slice = Dhcp4ClientSlice;
    const PREFIX: &'static str = "dhcp4";

    fn wanted(&self, world: &World) -> BTreeMap<String, Dhcp4ClientSlice> {
        dhcp4_clients(&world.config)
    }

    fn run(
        &self,
        key: &str,
        slice: &Dhcp4ClientSlice,
        publisher: Arc<Publisher>,
        world_rx: WorldRx,
        stop: Stop,
    ) -> BoxedTask {
        let (wan, slice) = (key.to_owned(), slice.clone());
        Box::pin(async move { run(&wan, &slice, &publisher, world_rx, stop).await })
    }

    /// The lease goes, and with it the address and routes the appliers made of it; the lease
    /// file stays, for a WAN that is given this kind again.
    fn withdraw(&self, key: &str, world: &mut World) {
        Arc::make_mut(&mut world.dhcp4).remove(key);
        clear_wan_cause(world, key);
    }
}

/// Forget the cause a WAN's stopped task last gave: whatever runs the WAN next says its own.
pub(crate) fn clear_wan_cause(world: &mut World, wan: &str) {
    if world
        .wan_status
        .get(wan)
        .is_some_and(|status| status.cause.is_some())
        && let Some(status) = Arc::make_mut(&mut world.wan_status).get_mut(wan)
    {
        status.cause = None;
    }
}

fn stopped_line(wan: &str) -> String {
    format!("wan {wan} dhcp stopped")
}

/// The task: wait for the port, settle the identity, run the driver, publish what it says, and
/// tell it about carrier changes.
async fn run(
    wan: &str,
    slice: &Dhcp4ClientSlice,
    publisher: &Publisher,
    mut world_rx: WorldRx,
    mut stop: Stop,
) -> Result<(), TaskError> {
    let (ifindex, mac) = tokio::select! {
        link = wait_for_link(&mut world_rx, &slice.port) => link?,
        () = stop.requested() => {
            info!("{}", stopped_line(wan));
            return Ok(());
        }
    };
    let lowest = lowest_port_mac(&world_rx.borrow()).unwrap_or(mac);
    let duid = match load_or_create_duid(Path::new(DUID_PATH), lowest) {
        Ok((duid, new)) => {
            info!(
                "identity: duid {} ({})",
                hex(&duid),
                if new { "new" } else { "known" }
            );
            duid
        }
        Err(err) => {
            warn!("identity: cannot keep {DUID_PATH}: {err}; using an unsaved DUID");
            duid_ll(lowest)
        }
    };
    let path = lease_path(wan);
    let initial_lease = read_lease(&path, wan, mac);
    let mut client = ClientConfig::new(mac, client_id(iaid(mac), &duid));
    client.hostname = slice.hostname.clone();
    client.vendor_class = slice.vendor_class.clone();
    let failed =
        |err: openfeo_net::dhcp4::DriverError| TaskError::from(format!("dhcp4 {wan}: {err}"));
    let mut driver = Driver::new(DriverConfig {
        ifname: slice.port.clone(),
        ifindex,
        mac,
        client,
        initial_lease,
        seed: seed(u64::from(ifindex)),
    })
    .map_err(failed)?;
    let mut carrier = true;
    loop {
        let events = tokio::select! {
            events = driver.step() => events.map_err(failed)?,
            changed = world_rx.changed() => {
                changed.map_err(|_| "world publisher gone")?;
                let (up, index) = {
                    let world = world_rx.borrow_and_update();
                    let link = world.links.get(&slice.port);
                    (
                        link.is_some_and(|link| link.up && link.carrier),
                        link.map(|link| link.index),
                    )
                };
                if let Some(index) = index
                    && index != ifindex
                {
                    // The device was replaced (a USB NIC re-plugged, say): the sockets are bound
                    // to the old index, so start over.
                    return Err(format!(
                        "dhcp4 {wan}: {} changed index {ifindex} -> {index}; restarting",
                        slice.port
                    )
                    .into());
                }
                if up == carrier {
                    continue;
                }
                carrier = up;
                driver.link(carrier).map_err(failed)?
            }
            () = stop.requested() => {
                // The lease goes back while its address is still on the port: the manager
                // takes the fact out, and with it the appliers the address, once this returns.
                // (A WAN moved to another port or tag is the exception: SPEC §6.3.)
                if let Err(err) = driver.release() {
                    warn!("wan {wan} dhcp release: {err}");
                }
                // A client stopped on purpose leaves nothing to start from: the lease was
                // given back, or belongs to a port, a tag or a network the WAN is leaving. A
                // successor that asked for it again would wait out a server with no record of
                // it (RFC 2131 §4.3.2) before it began again with a DISCOVER.
                forget_lease(&path, wan);
                info!("{}", stopped_line(wan));
                return Ok(());
            }
        };
        for event in events {
            publish(wan, mac, &path, publisher, event).await;
        }
    }
}

/// Remove the stored lease, so that whatever runs this WAN next starts with a DISCOVER. A
/// file that is not there is no trouble.
fn forget_lease(path: &Path, wan: &str) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        warn!("wan {wan} dhcp cannot remove {}: {err}", path.display());
    }
}

/// The port's index and MAC once it is up with carrier.
pub(crate) async fn wait_for_link(
    world_rx: &mut WorldRx,
    port: &str,
) -> Result<(u32, [u8; 6]), TaskError> {
    loop {
        let ready = world_rx
            .borrow_and_update()
            .links
            .get(port)
            .filter(|link| link.up && link.carrier)
            .and_then(|link| link.mac.map(|mac| (link.index, mac.0)));
        if let Some(found) = ready {
            return Ok(found);
        }
        world_rx
            .changed()
            .await
            .map_err(|_| "world publisher gone")?;
    }
}

/// A netdev's index once it is up with carrier: the PPP netdev of a PPPoE WAN, which has no MAC
/// of its own (ADR-0023).
pub(crate) async fn wait_for_netdev(world_rx: &mut WorldRx, name: &str) -> Result<u32, TaskError> {
    loop {
        let ready = world_rx
            .borrow_and_update()
            .links
            .get(name)
            .filter(|link| link.up && link.carrier)
            .map(|link| link.index);
        if let Some(index) = ready {
            return Ok(index);
        }
        world_rx
            .changed()
            .await
            .map_err(|_| "world publisher gone")?;
    }
}

/// What a World change means for a task bound to a netdev.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkChange {
    /// Nothing the task cares about.
    None,
    /// Carrier went (or the netdev itself did).
    Down,
    /// Carrier came back on the same netdev.
    Up,
    /// A new netdev under the same name is up with carrier (a PPP session's new unit,
    /// ADR-0023; a NIC re-plugged): the task reopens its socket on this index, as a flap in
    /// place, never as a failure that spends the supervisor's restart budget.
    Reopen(u32),
}

/// What the World now says about the netdev a task runs on at `index`, having last seen
/// `carrier`.
pub(crate) fn link_change((index, carrier): (u32, bool), now: Option<&LinkFact>) -> LinkChange {
    let Some(link) = now else {
        return if carrier {
            LinkChange::Down
        } else {
            LinkChange::None
        };
    };
    let ready = link.up && link.carrier;
    if link.index != index {
        return if ready {
            LinkChange::Reopen(link.index)
        } else if carrier {
            LinkChange::Down
        } else {
            LinkChange::None
        };
    }
    match (carrier, ready) {
        (true, false) => LinkChange::Down,
        (false, true) => LinkChange::Up,
        _ => LinkChange::None,
    }
}

/// The MAC of the lowest-numbered port that has one: what the DUID is made from.
pub(crate) fn lowest_port_mac(world: &World) -> Option<[u8; 6]> {
    world
        .ports
        .names()
        .find_map(|name| world.links.get(name).and_then(|link| link.mac))
        .map(|mac| mac.0)
}

/// The lease file's lease for this WAN and port, if any.
fn read_lease(path: &Path, wan: &str, mac: [u8; 6]) -> Option<Lease> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!("wan {wan} dhcp cannot read {}: {err}", path.display());
            return None;
        }
    };
    let file = match file::parse_dhcp4_lease(&text) {
        Ok(file) => file,
        Err(err) => {
            warn!("wan {wan} dhcp {}: {err}; ignoring it", path.display());
            return None;
        }
    };
    let lease = lease_from_file(&file, wan, mac);
    if lease.is_none() {
        warn!(
            "wan {wan} dhcp {}: for another WAN or port; ignoring it",
            path.display()
        );
    }
    lease
}

async fn save_lease(path: &Path, wan: &str, mac: [u8; 6], lease: &Lease) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let result = match file::render_dhcp4_lease(&lease_file(wan, mac, lease, now)) {
        Ok(text) => state::write(path, text).await,
        Err(err) => Err(io::Error::other(err.to_string())),
    };
    match result {
        Ok(()) => debug!("wan {wan} dhcp lease saved {}", path.display()),
        Err(err) => warn!(
            "wan {wan} dhcp cannot save lease to {}: {err}",
            path.display()
        ),
    }
}

/// Keep the file, log the contract line, publish the fact: `bound` promises the lease is on disk
/// for INIT-REBOOT (SPEC §5.2), so the save comes first, and a reset the moment the line shows
/// finds the lease.
async fn publish(wan: &str, mac: [u8; 6], path: &Path, publisher: &Publisher, event: Event) {
    match event {
        Event::Discover => info!("wan {wan} dhcp discover"),
        Event::Offer { address, server } => info!("wan {wan} dhcp offer {address} from {server}"),
        Event::Request(address) => info!("wan {wan} dhcp request {address}"),
        Event::Rebooting(address) => info!("wan {wan} dhcp init-reboot {address}"),
        Event::Bound { lease, renewed } => {
            save_lease(path, wan, mac, &lease).await;
            if renewed {
                info!(
                    "wan {wan} dhcp renewed {}/{} lease={}s",
                    lease.address, lease.prefix, lease.lease_secs
                );
            } else {
                info!("{}", bound_line(wan, &lease));
                info!("{}", options_line(wan, &lease));
            }
            let fact = fact_from(&lease);
            publisher.update(|world| {
                Arc::make_mut(&mut world.dhcp4).insert(wan.to_owned(), fact);
            });
        }
        Event::Unbound(why) => {
            match &why {
                Unbound::Nak(text) => {
                    info!("wan {wan} dhcp nak {}", text.as_deref().unwrap_or("-"));
                    forget_lease(path, wan);
                }
                Unbound::Expired => info!("wan {wan} dhcp expired"),
                Unbound::RebootTimedOut => info!("wan {wan} dhcp reboot timed out"),
            }
            let cause = unbound_cause(&why);
            publisher.update(|world| {
                Arc::make_mut(&mut world.dhcp4).remove(wan);
                world.set_wan_cause(wan, cause);
            });
        }
    }
}

/// Why the lease is gone, as the WAN's status fact says it (SPEC §6.2): the API's words for
/// what the console lines above report.
fn unbound_cause(why: &Unbound) -> &'static str {
    match why {
        Unbound::Nak(_) => "nak",
        Unbound::Expired => "lease expired",
        Unbound::RebootTimedOut => "reboot timed out",
    }
}

/// Eight random bytes for a protocol core's transaction ids and jitter; `salt` tells the
/// clock fallback's callers apart.
pub(crate) fn seed(salt: u64) -> u64 {
    let mut bytes = [0u8; 8];
    match fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes)) {
        Ok(()) => u64::from_ne_bytes(bytes),
        Err(err) => {
            warn!("/dev/urandom: {err}; seeding from the clock");
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| u64::from(since.subsec_nanos()));
            nanos ^ salt.rotate_left(32)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openfeo_config::file::{parse_dhcp4_lease, render_dhcp4_lease};

    #[test]
    fn the_cause_of_an_unbound_is_the_contract() {
        assert_eq!(unbound_cause(&Unbound::Nak(Some("no".to_owned()))), "nak");
        assert_eq!(unbound_cause(&Unbound::Nak(None)), "nak");
        assert_eq!(unbound_cause(&Unbound::Expired), "lease expired");
        assert_eq!(unbound_cause(&Unbound::RebootTimedOut), "reboot timed out");
    }

    use std::os::unix::fs::PermissionsExt;

    const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xfe, 0x00, 0x00];
    const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

    fn sample_lease() -> Lease {
        Lease {
            address: Ipv4Addr::new(203, 0, 113, 100),
            prefix: 24,
            server: SERVER,
            gateway: None,
            routes: vec![
                ClasslessRoute {
                    dst: Ipv4Addr::UNSPECIFIED,
                    prefix: 0,
                    via: SERVER,
                },
                ClasslessRoute {
                    dst: Ipv4Addr::new(198, 51, 100, 0),
                    prefix: 24,
                    via: SERVER,
                },
            ],
            dns: vec![SERVER],
            domain: Some("isp.example".to_owned()),
            mtu: Some(1400),
            ntp: vec![SERVER],
            broadcast: Some(Ipv4Addr::new(203, 0, 113, 255)),
            lease_secs: 60,
            t1_secs: 20,
            t2_secs: 40,
        }
    }

    #[test]
    fn duid_is_created_once_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity").join("duid");
        let (duid, new) = load_or_create_duid(&path, MAC).unwrap();
        assert!(new);
        assert_eq!(hex(&duid), "00030001525400fe0000");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().trim(),
            "00030001525400fe0000"
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let (again, new) = load_or_create_duid(&path, [1; 6]).unwrap();
        assert!(!new, "a known DUID is not regenerated for another MAC");
        assert_eq!(again, duid);

        std::fs::write(&path, "not hex at all\n").unwrap();
        let (replaced, new) = load_or_create_duid(&path, [1; 6]).unwrap();
        assert!(new, "a corrupt file is replaced");
        assert_eq!(replaced, duid_ll([1; 6]));
    }

    #[test]
    fn lease_file_round_trips_through_the_fact_and_back() {
        let lease = sample_lease();
        let file = lease_file("wan0", MAC, &lease, 1_793_491_200);
        assert_eq!(file.mac, "52:54:00:fe:00:00");
        assert_eq!(file.address, "203.0.113.100/24");
        assert_eq!(file.obtained_unix, 1_793_491_200);
        let parsed = parse_dhcp4_lease(&render_dhcp4_lease(&file).unwrap()).unwrap();
        assert_eq!(parsed, file);
        assert_eq!(lease_from_file(&parsed, "wan0", MAC), Some(lease));
        assert_eq!(
            lease_from_file(&parsed, "wan0", [1; 6]),
            None,
            "another port's MAC"
        );
        assert_eq!(lease_from_file(&parsed, "wan1", MAC), None, "another WAN");
        let mut broken = parsed;
        broken.address = "not an address".to_owned();
        assert_eq!(lease_from_file(&broken, "wan0", MAC), None);
    }

    #[test]
    fn fact_from_lease_maps_routes_and_mtu() {
        let fact = fact_from(&sample_lease());
        assert_eq!(fact.address.to_string(), "203.0.113.100/24");
        assert_eq!(fact.server, SERVER);
        assert_eq!(fact.gateway, None, "classless routes win");
        assert_eq!(
            fact.routes,
            vec![
                ("0.0.0.0/0".parse().unwrap(), SERVER),
                ("198.51.100.0/24".parse().unwrap(), SERVER),
            ]
        );
        assert_eq!(fact.dns, vec![SERVER]);
        assert_eq!(fact.domain.as_deref(), Some("isp.example"));
        assert_eq!(fact.mtu, Some(1400));
        assert_eq!(
            lease_path("wan0").to_str(),
            Some("/state/leases/dhcp4-wan0.toml")
        );
    }

    /// A netdev replaced under the same name (a PPP session's new unit, ADR-0023; a NIC
    /// re-plugged) is a flap in place for the task bound to it, never an error: the supervisor's
    /// restart budget is for faults, not for a line that retrains.
    #[test]
    fn a_new_index_is_a_reopen_not_an_error() {
        let link = |index, up, carrier| openfeo_world::LinkFact {
            index,
            name: "ppp-wan0".to_owned(),
            up,
            carrier,
            mac: None,
            mtu: 1492,
            link_local6: None,
            speed_mbps: None,
        };
        assert_eq!(
            link_change((7, true), Some(&link(7, true, true))),
            LinkChange::None
        );
        assert_eq!(
            link_change((7, true), Some(&link(7, true, false))),
            LinkChange::Down
        );
        assert_eq!(
            link_change((7, false), Some(&link(7, true, true))),
            LinkChange::Up
        );
        assert_eq!(
            link_change((7, false), Some(&link(7, false, false))),
            LinkChange::None
        );
        assert_eq!(
            link_change((7, true), None),
            LinkChange::Down,
            "the netdev went: carrier went with it"
        );
        assert_eq!(link_change((7, false), None), LinkChange::None);
        assert_eq!(
            link_change((7, true), Some(&link(9, true, true))),
            LinkChange::Reopen(9)
        );
        assert_eq!(
            link_change((7, false), Some(&link(9, true, true))),
            LinkChange::Reopen(9)
        );
        assert_eq!(
            link_change((7, true), Some(&link(9, false, false))),
            LinkChange::Down,
            "a new netdev still down is a loss until it comes up"
        );
        assert_eq!(
            link_change((7, false), Some(&link(9, false, false))),
            LinkChange::None
        );
    }

    #[test]
    fn console_lines_follow_the_contract() {
        let lease = sample_lease();
        assert_eq!(
            bound_line("wan0", &lease),
            "wan wan0 dhcp bound 203.0.113.100/24 via 203.0.113.1 lease=60s t1=20s t2=40s server=203.0.113.1"
        );
        assert_eq!(
            options_line("wan0", &lease),
            "wan wan0 dhcp options dns=203.0.113.1 domain=isp.example mtu=1400 routes=2"
        );
        let mut bare = lease;
        bare.routes.clear();
        bare.dns.clear();
        bare.domain = None;
        bare.mtu = None;
        assert_eq!(
            bound_line("wan0", &bare),
            "wan wan0 dhcp bound 203.0.113.100/24 via none lease=60s t1=20s t2=40s server=203.0.113.1"
        );
        assert_eq!(
            options_line("wan0", &bare),
            "wan wan0 dhcp options dns=none domain=none mtu=none routes=0"
        );
    }

    #[test]
    fn the_stopped_line_is_the_contract() {
        assert_eq!(stopped_line("wan0"), "wan wan0 dhcp stopped");
    }

    fn world_with(config: openfeo_config::Config) -> World {
        World::new(config, openfeo_config::PortMap::default())
    }

    fn dhcp_wan(name: &str, port: &str) -> openfeo_config::Wan {
        openfeo_config::Wan {
            name: name.to_owned(),
            port: port.to_owned(),
            kind: Some(openfeo_config::wan::Kind::Dhcp(
                openfeo_config::DhcpWan::default(),
            )),
            ..openfeo_config::Wan::default()
        }
    }

    #[test]
    fn the_family_wants_one_client_per_dhcp_wan() {
        let config = openfeo_config::Config {
            wans: vec![
                dhcp_wan("wan0", "p0"),
                openfeo_config::Wan {
                    name: "wan1".to_owned(),
                    port: "p1".to_owned(),
                    kind: Some(openfeo_config::wan::Kind::Static(
                        openfeo_config::StaticWan::default(),
                    )),
                    ..openfeo_config::Wan::default()
                },
                dhcp_wan("wan2", "p4"),
            ],
            ..openfeo_config::Config::default()
        };
        let wanted = Dhcp4Clients.wanted(&world_with(config));
        assert_eq!(wanted.keys().collect::<Vec<_>>(), ["wan0", "wan2"]);
        assert_eq!(wanted["wan2"].port, "p4");
    }

    /// What a client stopped on purpose does to its stored lease, and a NAK before it.
    #[test]
    fn a_forgotten_lease_is_gone_and_a_missing_one_is_no_trouble() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dhcp4-wan0.toml");
        std::fs::write(&path, "lease").unwrap();
        forget_lease(&path, "wan0");
        assert!(!path.exists());
        forget_lease(&path, "wan0");
    }

    #[test]
    fn withdrawing_takes_the_lease_and_the_cause() {
        let mut world = world_with(openfeo_config::Config::default());
        for wan in ["wan0", "wan1"] {
            Arc::make_mut(&mut world.dhcp4).insert(wan.to_owned(), fact_from(&sample_lease()));
            world.set_wan_cause(wan, "nak");
        }
        Dhcp4Clients.withdraw("wan0", &mut world);
        assert!(!world.dhcp4.contains_key("wan0"));
        assert_eq!(world.wan_status["wan0"].cause, None);
        // The other WAN's are its own.
        assert!(world.dhcp4.contains_key("wan1"));
        assert_eq!(world.wan_status["wan1"].cause.as_deref(), Some("nak"));
        // A WAN with nothing published is no trouble.
        Dhcp4Clients.withdraw("wan9", &mut world);
    }

    /// A WAN whose port never gets a link must still be stoppable: its task is waiting for the
    /// World, not for the driver.
    #[tokio::test(start_paused = true)]
    async fn a_task_waiting_for_its_port_stops_at_once() {
        let config = openfeo_config::Config {
            wans: vec![dhcp_wan("wan0", "p0")],
            ..openfeo_config::Config::default()
        };
        let (publisher, world_rx) = Publisher::new(world_with(config));
        let publisher = Arc::new(publisher);
        let slice = Dhcp4Clients.wanted(&publisher.current())["wan0"].clone();
        let supervisor = openfeo_runtime::Supervisor::new(openfeo_runtime::HealthTracker::new());
        let task = supervisor.spawn_stoppable("dhcp4-wan0", move |stop| {
            Dhcp4Clients.run("wan0", &slice, publisher.clone(), world_rx.clone(), stop)
        });
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let asked = tokio::time::Instant::now();
        task.stop().await;
        assert!(
            asked.elapsed() < std::time::Duration::from_millis(1),
            "took {:?}: the task did not hear the stop",
            asked.elapsed()
        );
    }

    /// `bound` is the contract that the lease is kept for INIT-REBOOT (SPEC §5.2): the file is
    /// on disk before the line is logged, so a reset the moment the line appears finds it.
    #[tokio::test]
    async fn the_bound_line_follows_the_saved_lease() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dhcp4-wan0.toml");
        let ring = Arc::new(openfeo_runtime::log::Ring::new(64 * 1024));
        let _guard = tracing::subscriber::set_default(openfeo_runtime::log::subscriber(
            "openfeo",
            ring.clone(),
            Some(Box::new(std::io::sink())),
        ));
        let (publisher, _rx) = Publisher::new(World::new(
            openfeo_config::Config::default(),
            openfeo_config::PortMap::default(),
        ));
        // Once through first, into a file of its own. `tracing` decides whether a log line's
        // call site is on the first time any thread reaches it, by that thread's subscriber
        // when this one is the only one there is: a call site that another test's thread
        // reached first is off for this test too. After this every call site on the way has
        // been reached, and the cache is rebuilt from here, where the subscriber is.
        publish(
            "wan0",
            MAC,
            &dir.path().join("first.toml"),
            &publisher,
            Event::Bound {
                lease: sample_lease(),
                renewed: false,
            },
        )
        .await;
        tracing::callsite::rebuild_interest_cache();
        let before = ring.newest();
        publish(
            "wan0",
            MAC,
            &path,
            &publisher,
            Event::Bound {
                lease: sample_lease(),
                renewed: false,
            },
        )
        .await;
        // What was said from here on: the lines of the lease this test looks at.
        let lines: Vec<String> = ring
            .after(before, 16, usize::MAX)
            .iter()
            .map(|line| line.text.to_string())
            .collect();
        let position = |needle: &str| {
            lines
                .iter()
                .position(|line| line.contains(needle))
                .unwrap_or_else(|| panic!("no line with {needle:?}: {lines:?}"))
        };
        assert!(path.exists(), "the lease was not saved");
        assert!(
            position("dhcp lease saved") < position("dhcp bound "),
            "the bound line came before the lease was saved: {lines:?}"
        );
    }
}
