// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The API's snapshot of the router (SPEC §8.3): a pure view of the World plus the few facts
//! about the system the World does not hold. Like the reconcilers it is a function of a
//! `&World` and is tested against fixtures without a kernel.

use std::net::IpAddr;

use ipnet::IpNet;
use openfeo_config::load::{DEFAULT_DOMAIN, DEFAULT_HOSTNAME};
use openfeo_config::portname::parse_port_ref;
use openfeo_config::state::{
    AddressOrigin, AddressState, ConfigEffect, ConfigEffectKind, ConfigProblem, DnsResolver,
    DnsState, LanState, PendingConfig, PortState, PortUse, PortUseKind, State, SystemState,
    Throttle, ThrottleIdle, WanKind, WanState,
};
use openfeo_config::{Lan, Wan, wan::Kind};
use openfeo_world::health::HealthView;
use openfeo_world::{
    AddrFact, Effect, EffectKind, HoldFact, MacAddr, TrafficApplied, WanPhase, World,
};

use crate::traffic::{cap_of, line, line_speeds};
use crate::wan::{phase, reason};
use crate::{bridge_name, wan_netdev};

/// What the snapshot needs that the World does not hold, read when it is built.
#[derive(Debug, Clone)]
pub struct SystemFacts {
    /// The binary's version.
    pub version: String,
    /// Seconds since the kernel booted.
    pub uptime_secs: u64,
    /// Now, in milliseconds since the kernel booted (the clock the WAN statuses are stamped on).
    pub boot_ms: u64,
    /// Now, on the wall clock, in Unix milliseconds.
    pub now_unix_ms: u64,
    /// The heartbeat's latest view.
    pub health: HealthView,
    /// SHA-256 of the certificate the listener presents.
    pub tls_fingerprint: String,
    /// Why `config.toml` was refused, when it was.
    pub config_problem: Option<ConfigProblem>,
}

/// The snapshot of `world`.
#[must_use]
pub fn state(world: &World, system: &SystemFacts) -> State {
    State {
        generation: world.generation,
        system: Some(system_state(world, system)),
        ports: ports(world),
        wans: world
            .config
            .wans
            .iter()
            .map(|wan| wan_state(world, wan, system))
            .collect(),
        lans: world
            .config
            .lans
            .iter()
            .map(|lan| lan_state(world, lan, system))
            .collect(),
        addresses: world
            .addresses
            .iter()
            .map(|addr| address_state(world, addr))
            .collect(),
        dns: Some(dns_state(world)),
        throttles: world
            .holds
            .iter()
            .map(|(mac, hold)| throttle(world, *mac, hold))
            .collect(),
    }
}

/// What `State` says of `mac`'s hold; `None` when it has none.
#[must_use]
pub fn throttle_pb(world: &World, mac: MacAddr) -> Option<Throttle> {
    world.holds.get(&mac).map(|hold| throttle(world, mac, hold))
}

/// One hold as the wire says it: in force with the caps the kernel holds, or idle and why. The
/// line's speed comes first: without it there is no cap to apply, whatever the kernel has.
fn throttle(world: &World, mac: MacAddr, hold: &HoldFact) -> Throttle {
    let (idle, cap) = match line_speeds(world) {
        None => (ThrottleIdle::NoLineSpeed, None),
        Some(_) if world.traffic_applied != TrafficApplied::Applied => {
            (ThrottleIdle::NotApplied, None)
        }
        Some(speeds) => (
            ThrottleIdle::Unspecified,
            Some(cap_of(hold.percent, speeds)),
        ),
    };
    Throttle {
        mac: mac.to_string(),
        percent: u32::from(hold.percent),
        ends_uptime_ms: hold.ends_boot_ms,
        down_bps: cap.map_or(0, |cap| cap.down * 8),
        up_bps: cap.map_or(0, |cap| cap.up * 8),
        idle: idle.into(),
    }
}

/// The resolvers the forwarder is asking: the forwarder's own list (`reconcile::dns`), with
/// where each came from.
fn dns_state(world: &World) -> DnsState {
    DnsState {
        resolvers: crate::dns::resolvers(world)
            .into_iter()
            .map(|resolver| DnsResolver {
                address: resolver.address.to_string(),
                wan: resolver.wan.unwrap_or_default(),
            })
            .collect(),
    }
}

fn system_state(world: &World, system: &SystemFacts) -> SystemState {
    let config = world.config.system.as_ref();
    let or_default = |value: Option<&str>, default: &str| {
        value
            .filter(|value| !value.is_empty())
            .unwrap_or(default)
            .to_owned()
    };
    SystemState {
        hostname: or_default(config.map(|s| s.hostname.as_str()), DEFAULT_HOSTNAME),
        domain: or_default(config.map(|s| s.domain.as_str()), DEFAULT_DOMAIN),
        version: system.version.clone(),
        uptime_secs: system.uptime_secs,
        time_synced: world.time.synced,
        healthy: system.health.healthy,
        unhealthy: system.health.unhealthy.clone(),
        tls_fingerprint: system.tls_fingerprint.clone(),
        config_problem: system.config_problem.clone(),
        pending_config: world.pending.as_ref().map(|fact| PendingConfig {
            applied_uptime_ms: fact.applied_boot_ms,
            reverts_uptime_ms: fact.reverts_boot_ms,
            window_secs: fact.window_secs,
            effects: fact.effects.iter().map(effect_pb).collect(),
        }),
    }
}

/// One effect of a change of config as the API says it (SPEC §8.3).
#[must_use]
pub fn effect_pb(effect: &Effect) -> ConfigEffect {
    let kind = match effect.kind {
        EffectKind::WanAdded => ConfigEffectKind::WanAdded,
        EffectKind::WanRemoved => ConfigEffectKind::WanRemoved,
        EffectKind::WanReconnects => ConfigEffectKind::WanReconnects,
        EffectKind::LanAdded => ConfigEffectKind::LanAdded,
        EffectKind::LanRemoved => ConfigEffectKind::LanRemoved,
        EffectKind::LanAddressMoves => ConfigEffectKind::LanAddressMoves,
        EffectKind::LanDhcpStarts => ConfigEffectKind::LanDhcpStarts,
        EffectKind::LanDhcpStops => ConfigEffectKind::LanDhcpStops,
        EffectKind::LanDhcpRestarts => ConfigEffectKind::LanDhcpRestarts,
        EffectKind::RouterRenamed => ConfigEffectKind::RouterRenamed,
    };
    ConfigEffect {
        subject: effect.subject.clone(),
        kind: kind.into(),
    }
}

fn ports(world: &World) -> Vec<PortState> {
    world
        .ports
        .ports
        .iter()
        .map(|port| {
            let link = world.links.get(&port.name);
            let mut uses = Vec::new();
            for wan in world.config.wans.iter().filter(|wan| wan.port == port.name) {
                uses.push(PortUse {
                    kind: PortUseKind::Wan.into(),
                    name: wan.name.clone(),
                    vlan: wan.vlan,
                });
            }
            for lan in &world.config.lans {
                for member in lan.ports.iter().filter_map(|member| parse_port_ref(member)) {
                    if member.port == port.name {
                        uses.push(PortUse {
                            kind: PortUseKind::Lan.into(),
                            name: lan.name.clone(),
                            vlan: member.vlan.map_or(0, u32::from),
                        });
                    }
                }
            }
            PortState {
                name: port.name.clone(),
                id: port.id.clone(),
                mac: link
                    .and_then(|link| link.mac)
                    .map_or_default(|mac| mac.to_string()),
                carrier: link.is_some_and(|link| link.carrier),
                speed_mbps: link.and_then(|link| link.speed_mbps),
                uses,
            }
        })
        .collect()
}

fn wan_state(world: &World, wan: &Wan, system: &SystemFacts) -> WanState {
    let netdev = wan_netdev(wan);
    let lease = world.dhcp4.get(&wan.name);
    let session = world
        .pppoe
        .get(&wan.name)
        .and_then(|session| session.ipv4.as_ref());
    let (kind, ipv4, ipv4_peer, gateway4) = match &wan.kind {
        Some(Kind::Static(config)) => (
            WanKind::Static,
            config.address.clone(),
            String::new(),
            config.gateway.clone(),
        ),
        Some(Kind::Dhcp(_)) => (
            WanKind::Dhcp,
            lease.map_or_default(|lease| lease.address.to_string()),
            String::new(),
            lease
                .and_then(|lease| {
                    lease.gateway.or_else(|| {
                        lease
                            .routes
                            .iter()
                            .find(|(dst, _)| dst.prefix_len() == 0)
                            .map(|(_, via)| *via)
                    })
                })
                .map_or_default(|gateway| gateway.to_string()),
        ),
        Some(Kind::Pppoe(_)) => (
            WanKind::Pppoe,
            session.map_or_default(|ipv4| ipv4.local.to_string()),
            session
                .and_then(|ipv4| ipv4.peer)
                .map_or_default(|peer| peer.to_string()),
            String::new(),
        ),
        None => (
            WanKind::Unspecified,
            String::new(),
            String::new(),
            String::new(),
        ),
    };
    let ipv6 = world
        .ipv6
        .get(&wan.name)
        .and_then(|fact| fact.addresses.first())
        .or_else(|| {
            world
                .dhcp6
                .get(&wan.name)
                .and_then(|fact| fact.addresses.first())
        })
        .map_or_default(|address| address.net.to_string());
    let mut ipv6_prefixes: Vec<String> = wan
        .ipv6
        .iter()
        .filter(|ipv6| !ipv6.prefix.is_empty())
        .map(|ipv6| ipv6.prefix.clone())
        .collect();
    if let Some(fact) = world.dhcp6.get(&wan.name) {
        ipv6_prefixes.extend(fact.prefixes.iter().map(|prefix| prefix.net.to_string()));
    }
    let status = world.wan_status.get(&wan.name);
    let shaping = wan.shaping.as_ref();
    WanState {
        line_download_kbit: shaping.and_then(|shaping| shaping.download_kbit),
        line_upload_kbit: shaping.and_then(|shaping| shaping.upload_kbit),
        line: line(world).is_some_and(|line| line.name == wan.name),
        name: wan.name.clone(),
        kind: kind.into(),
        port: wan.port.clone(),
        vlan: wan.vlan,
        mtu: world.links.get(&netdev).map_or(0, |link| link.mtu),
        default4: world.has_default(false, &netdev),
        default6: world.has_default(true, &netdev),
        interface: netdev,
        phase: pb_phase(phase(world, wan)).into(),
        reason: reason(world, wan),
        phase_since_unix_ms: status.map(|status| {
            system
                .now_unix_ms
                .saturating_sub(system.boot_ms.saturating_sub(status.since_boot_ms))
        }),
        ipv4,
        ipv4_peer,
        gateway4,
        ipv6,
        ipv6_prefixes,
    }
}

fn pb_phase(phase: WanPhase) -> openfeo_config::state::WanPhase {
    match phase {
        WanPhase::Down => openfeo_config::state::WanPhase::Down,
        WanPhase::Connecting => openfeo_config::state::WanPhase::Connecting,
        WanPhase::Up => openfeo_config::state::WanPhase::Up,
    }
}

fn lan_state(world: &World, lan: &Lan, system: &SystemFacts) -> LanState {
    let interface = bridge_name(&lan.name);
    let tags: Vec<Option<u16>> = lan
        .ports
        .iter()
        .map(|member| parse_port_ref(member).and_then(|member| member.vlan))
        .collect();
    let vlan = match tags.first() {
        Some(Some(first)) if tags.iter().all(|tag| *tag == Some(*first)) => Some(u32::from(*first)),
        _ => None,
    };
    let pool_size = lan
        .dhcp
        .as_ref()
        .and_then(|dhcp| {
            let start: std::net::Ipv4Addr = dhcp.range.first()?.parse().ok()?;
            let end: std::net::Ipv4Addr = dhcp.range.get(1)?.parse().ok()?;
            u32::from(end).checked_sub(u32::from(start))?.checked_add(1)
        })
        .unwrap_or(0);
    let leases = world.leases.get(&lan.name).map_or(0, |leases| {
        leases
            .iter()
            .filter(|lease| lease.expires_unix.saturating_mul(1000) > system.now_unix_ms)
            .count()
    });
    LanState {
        name: lan.name.clone(),
        members: lan.ports.clone(),
        ipv4: lan.ipv4.clone(),
        ipv6: world
            .addresses
            .iter()
            .filter(|addr| addr.ifname == interface && is_global_v6(addr.net))
            .map(|addr| addr.net.to_string())
            .collect(),
        interface,
        vlan,
        dhcp: lan.dhcp.is_some(),
        pool_size,
        leases: u32::try_from(leases).unwrap_or(u32::MAX),
        reaches: if lan.reaches.is_empty() {
            vec!["wan".to_owned()]
        } else {
            lan.reaches.clone()
        },
    }
}

fn is_link_local(net: IpNet) -> bool {
    matches!(net.addr(), IpAddr::V6(addr) if addr.segments()[0] & 0xffc0 == 0xfe80)
}

fn is_global_v6(net: IpNet) -> bool {
    matches!(net, IpNet::V6(_)) && !is_link_local(net)
}

fn address_state(world: &World, addr: &AddrFact) -> AddressState {
    AddressState {
        interface: addr.ifname.clone(),
        address: addr.net.to_string(),
        peer: addr.peer.map_or_default(|peer| peer.to_string()),
        origin: origin(world, addr).into(),
        deprecated: addr.deprecated,
    }
}

/// Where an address came from, by the fact that explains it; the first that does wins.
fn origin(world: &World, addr: &AddrFact) -> AddressOrigin {
    if is_link_local(addr.net) {
        return AddressOrigin::LinkLocal;
    }
    let ip = addr.net.addr();
    for wan in &world.config.wans {
        if wan_netdev(wan) != addr.ifname {
            continue;
        }
        if world
            .dhcp4
            .get(&wan.name)
            .is_some_and(|lease| IpAddr::V4(lease.address.addr()) == ip)
        {
            return AddressOrigin::Dhcp;
        }
        if world
            .pppoe
            .get(&wan.name)
            .and_then(|session| session.ipv4.as_ref())
            .is_some_and(|ipv4| IpAddr::V4(ipv4.local) == ip)
        {
            return AddressOrigin::Ppp;
        }
        if world.ipv6.get(&wan.name).is_some_and(|fact| {
            fact.addresses
                .iter()
                .any(|learned| IpAddr::V6(learned.net.addr()) == ip)
        }) {
            return AddressOrigin::RouterAdvertisement;
        }
    }
    if let IpAddr::V6(v6) = ip {
        if world.ula.is_some_and(|ula| ula.contains(&v6)) {
            return AddressOrigin::Ula;
        }
        if world
            .dhcp6
            .values()
            .any(|fact| fact.prefixes.iter().any(|prefix| prefix.net.contains(&v6)))
        {
            return AddressOrigin::DelegatedPrefix;
        }
    }
    AddressOrigin::Config
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use openfeo_config::{Config, PortMap};

    use super::*;
    use crate::derive::derive;
    use crate::fixtures;
    use crate::traffic::tests::{DEVICE, default_through, held, two_wans, with_speeds};
    use crate::wan::tests::lit;

    fn system() -> SystemFacts {
        SystemFacts {
            version: "0.4.0".into(),
            uptime_secs: 3_600,
            boot_ms: 3_600_000,
            now_unix_ms: 1_794_300_000_000,
            health: HealthView {
                healthy: true,
                unhealthy: vec![],
            },
            tls_fingerprint: "AB:CD".into(),
            config_problem: None,
        }
    }

    #[test]
    fn a_pending_change_is_in_the_state() {
        use openfeo_config::state::{ConfigEffect, ConfigEffectKind, PendingConfig};
        use openfeo_world::{Effect, EffectKind, PendingFact};
        let mut world = fixtures::dhcp_world();
        assert_eq!(
            state(&world, &system()).system.unwrap().pending_config,
            None
        );
        world.pending = Some(Arc::new(PendingFact {
            confirmed: world.config.clone(),
            applied_boot_ms: 3_590_000,
            reverts_boot_ms: 3_710_000,
            window_secs: 120,
            effects: vec![
                Effect {
                    subject: "wan0".into(),
                    kind: EffectKind::WanReconnects,
                },
                Effect {
                    subject: "lan0".into(),
                    kind: EffectKind::LanAddressMoves,
                },
            ],
            lans: ["lan0".to_owned()].into(),
        }));
        assert_eq!(
            state(&world, &system()).system.unwrap().pending_config,
            Some(PendingConfig {
                applied_uptime_ms: 3_590_000,
                reverts_uptime_ms: 3_710_000,
                window_secs: 120,
                effects: vec![
                    ConfigEffect {
                        subject: "wan0".into(),
                        kind: ConfigEffectKind::WanReconnects.into(),
                    },
                    ConfigEffect {
                        subject: "lan0".into(),
                        kind: ConfigEffectKind::LanAddressMoves.into(),
                    },
                ],
            })
        );
    }

    #[test]
    fn every_effect_has_its_wire_kind() {
        use openfeo_config::state::ConfigEffectKind as Wire;
        use openfeo_world::{Effect, EffectKind as Kind};
        for (kind, wire) in [
            (Kind::WanAdded, Wire::WanAdded),
            (Kind::WanRemoved, Wire::WanRemoved),
            (Kind::WanReconnects, Wire::WanReconnects),
            (Kind::LanAdded, Wire::LanAdded),
            (Kind::LanRemoved, Wire::LanRemoved),
            (Kind::LanAddressMoves, Wire::LanAddressMoves),
            (Kind::LanDhcpStarts, Wire::LanDhcpStarts),
            (Kind::LanDhcpStops, Wire::LanDhcpStops),
            (Kind::LanDhcpRestarts, Wire::LanDhcpRestarts),
            (Kind::RouterRenamed, Wire::RouterRenamed),
        ] {
            let effect = Effect {
                subject: "x".into(),
                kind,
            };
            assert_eq!(effect_pb(&effect).kind(), wire, "{kind:?}");
            assert_eq!(effect_pb(&effect).subject, "x");
        }
    }

    /// `world` with these addresses in the kernel, and its statuses stamped at `boot_ms`.
    fn seen(mut world: World, addresses: &[(&str, &str)], boot_ms: u64) -> World {
        world.addresses = Arc::new(
            addresses
                .iter()
                .map(|(ifname, net)| AddrFact {
                    ifname: (*ifname).to_owned(),
                    net: net.parse().expect("a CIDR"),
                    peer: None,
                    deprecated: false,
                })
                .collect(),
        );
        derive(
            &World::new(Config::default(), PortMap::default()),
            &mut world,
            boot_ms,
        );
        world
    }

    #[test]
    fn the_dhcp_world_reports_wan0_up_with_its_lease_and_when() {
        let world = seen(
            lit(fixtures::dhcp_world(), "p0"),
            &[("p0", "203.0.113.100/24"), ("br-lan0", "192.168.1.1/24")],
            3_000_000,
        );
        let state = state(&world, &system());
        let wan = &state.wans[0];
        assert_eq!(
            (wan.name.as_str(), wan.phase()),
            ("wan0", openfeo_config::state::WanPhase::Up)
        );
        assert_eq!(wan.kind(), WanKind::Dhcp);
        assert_eq!(wan.ipv4, "203.0.113.100/24");
        assert_eq!(wan.gateway4, "203.0.113.1", "the classless default route's");
        assert_eq!(wan.reason, "");
        // Up for the last 600 s of the 3600 s the kernel has been up.
        assert_eq!(wan.phase_since_unix_ms, Some(1_794_300_000_000 - 600_000));
        assert!(wan.default4);
        assert!(!wan.default6);
        let system = state.system.as_ref().expect("system");
        assert_eq!(system.uptime_secs, 3_600);
        assert_eq!(
            (system.hostname.as_str(), system.domain.as_str()),
            ("openfeo", "home.arpa")
        );
        let lan = &state.lans[0];
        assert_eq!(
            (lan.name.as_str(), lan.interface.as_str(), lan.ipv4.as_str()),
            ("lan0", "br-lan0", "192.168.1.1/24")
        );
        assert_eq!(lan.pool_size, 101, "192.168.1.100 to .200");
        assert_eq!(lan.reaches, ["wan"]);
        let origin = |text: &str| {
            state
                .addresses
                .iter()
                .find(|a| a.address == text)
                .map(AddressState::origin)
        };
        assert_eq!(origin("203.0.113.100/24"), Some(AddressOrigin::Dhcp));
        assert_eq!(origin("192.168.1.1/24"), Some(AddressOrigin::Config));
    }

    #[test]
    fn a_wan_that_lost_its_lease_says_why() {
        let mut world = seen(lit(fixtures::dhcp_world_without_lease(), "p0"), &[], 100);
        world.set_wan_cause("wan0", "lease expired");
        let state = state(&world, &system());
        assert_eq!(
            state.wans[0].phase(),
            openfeo_config::state::WanPhase::Connecting
        );
        assert_eq!(state.wans[0].reason, "lease expired");
        assert_eq!(state.wans[0].ipv4, "");
    }

    #[test]
    fn a_port_carrying_a_lan_and_vlans_of_others_lists_them_all() {
        let state = state(&fixtures::vlans_world(), &system());
        let port = state.ports.iter().find(|p| p.name == "p2").expect("p2");
        let uses: Vec<(&str, u32)> = port
            .uses
            .iter()
            .map(|u| (u.name.as_str(), u.vlan))
            .collect();
        assert_eq!(uses, [("lan0", 0), ("guest", 223), ("trusted", 224)]);
        assert!(port.uses.iter().all(|u| u.kind() == PortUseKind::Lan));
        let wan_port = state.ports.iter().find(|p| p.name == "p0").expect("p0");
        assert_eq!(wan_port.uses[0].kind(), PortUseKind::Wan);
        let guest = state
            .lans
            .iter()
            .find(|l| l.name == "guest")
            .expect("guest");
        assert_eq!(guest.vlan, Some(223));
        let trusted = state
            .lans
            .iter()
            .find(|l| l.name == "trusted")
            .expect("trusted");
        assert_eq!(trusted.vlan, None, "a tagged member and an untagged one");
    }

    #[test]
    fn each_address_says_where_it_came_from() {
        let world = seen(
            fixtures::pd_world(),
            &[
                ("br-lan0", "192.168.1.1/24"),
                ("br-lan0", "2001:db8:100:1::1/64"),
                ("br-lan0", "fd12:3456:789a:1::1/64"),
                ("br-lan0", "fe80::1/64"),
            ],
            0,
        );
        let state = state(&world, &system());
        let origin = |text: &str| {
            state
                .addresses
                .iter()
                .find(|a| a.address.starts_with(text))
                .map(AddressState::origin)
        };
        assert_eq!(origin("192.168."), Some(AddressOrigin::Config));
        assert_eq!(
            origin("2001:db8:100:1:"),
            Some(AddressOrigin::DelegatedPrefix)
        );
        assert_eq!(origin("fd12:3456:789a:"), Some(AddressOrigin::Ula));
        assert_eq!(origin("fe80:"), Some(AddressOrigin::LinkLocal));
        let lan0 = state.lans.iter().find(|l| l.name == "lan0").expect("lan0");
        assert_eq!(
            lan0.ipv6,
            ["2001:db8:100:1::1/64", "fd12:3456:789a:1::1/64"],
            "global addresses on the bridge, no link-local"
        );
        assert!(
            state.wans[0]
                .ipv6_prefixes
                .contains(&"2001:db8:100::/56".to_owned())
        );
    }

    #[test]
    fn leases_in_use_are_those_not_yet_expired() {
        let world = fixtures::static_world_with_leases();
        assert_eq!(state(&world, &system()).lans[0].leases, 2);
        let mut later = system();
        later.now_unix_ms = 1_800_000_000_001;
        assert_eq!(state(&world, &later).lans[0].leases, 0);
    }

    #[test]
    fn snapshots_of_the_fixtures() {
        for (name, world) in [
            ("first_boot", fixtures::first_boot_world()),
            ("dhcp", lit(fixtures::dhcp_world(), "p0")),
            ("pppoe", fixtures::pppoe_world()),
            ("pd", fixtures::pd_world()),
            ("vlans", fixtures::vlans_world()),
        ] {
            let world = seen(world, &[("p0", "203.0.113.100/24")], 1_000);
            insta::assert_yaml_snapshot!(name, state(&world, &system()));
        }
    }

    fn line_flags(world: &World) -> Vec<(String, bool)> {
        state(world, &system())
            .wans
            .into_iter()
            .map(|wan| (wan.name, wan.line))
            .collect()
    }

    #[test]
    fn a_wan_says_what_its_line_carries_and_one_wan_is_the_line() {
        let mut world = with_speeds(two_wans(), Some(900_000), Some(110_000));
        world.routes = Arc::default();
        default_through(&mut world, false, "p1");
        let wans = state(&world, &system()).wans;
        assert_eq!(
            line_flags(&world),
            [("wan0".to_owned(), false), ("wan1".to_owned(), true)]
        );
        assert_eq!(
            (wans[0].line_download_kbit, wans[0].line_upload_kbit),
            (Some(900_000), Some(110_000))
        );
        assert_eq!(
            (wans[1].line_download_kbit, wans[1].line_upload_kbit),
            (None, None),
            "the line says nothing of its speed, and takes none from the other"
        );

        // One direction alone is said alone.
        let world = with_speeds(two_wans(), Some(900_000), None);
        let wans = state(&world, &system()).wans;
        assert_eq!(
            (wans[0].line_download_kbit, wans[0].line_upload_kbit),
            (Some(900_000), None)
        );
    }

    #[test]
    fn with_no_default_route_the_lowest_priority_wan_is_still_the_line() {
        let mut world = two_wans();
        world.routes = Arc::default();
        assert_eq!(
            line_flags(&world),
            [("wan0".to_owned(), true), ("wan1".to_owned(), false)]
        );
        Arc::make_mut(&mut world.config).wans[1].priority = 1;
        assert_eq!(
            line_flags(&world),
            [("wan0".to_owned(), false), ("wan1".to_owned(), true)]
        );
        // And a router with no WAN has no line.
        Arc::make_mut(&mut world.config).wans.clear();
        assert_eq!(line_flags(&world), []);
    }

    /// The static world, its line carrying 900 down and 110 up, one device held to `percent`
    /// until `ends_boot_ms`, and the kernel having the caps.
    fn held_world(percent: u8, ends_boot_ms: Option<u64>) -> World {
        let mut world = held(
            with_speeds(fixtures::static_world(), Some(900_000), Some(110_000)),
            percent,
        );
        world.holds = Arc::new(
            world
                .holds
                .keys()
                .map(|mac| {
                    (
                        *mac,
                        HoldFact {
                            percent,
                            ends_boot_ms,
                        },
                    )
                })
                .collect(),
        );
        world.traffic_applied = TrafficApplied::Applied;
        world
    }

    #[test]
    fn a_hold_in_force_says_its_caps_and_its_end() {
        let world = held_world(25, Some(7_200_000));
        let throttle = Throttle {
            mac: "02:00:00:00:00:c1".to_owned(),
            percent: 25,
            ends_uptime_ms: Some(7_200_000),
            down_bps: 225_000_000,
            up_bps: 27_500_000,
            idle: ThrottleIdle::Unspecified.into(),
        };
        assert_eq!(throttle_pb(&world, DEVICE), Some(throttle.clone()));
        assert_eq!(state(&world, &system()).throttles, [throttle]);
        assert_eq!(
            throttle_pb(&world, MacAddr([0x02, 0, 0, 0, 0, 0xd1])),
            None,
            "a device that is not held"
        );
        // Until it is lifted: no end.
        let world = held_world(50, None);
        let throttle = throttle_pb(&world, DEVICE).unwrap();
        assert_eq!(throttle.ends_uptime_ms, None);
        assert_eq!((throttle.percent, throttle.down_bps), (50, 450_000_000));
    }

    #[test]
    fn throttles_are_listed_in_the_order_of_their_addresses() {
        let mut world = held_world(25, None);
        let mut holds = (*world.holds).clone();
        let fact = holds[&DEVICE].clone();
        holds.insert(MacAddr([0x02, 0, 0, 0, 0, 0x0a]), fact.clone());
        holds.insert(MacAddr([0x52, 0x54, 0, 0, 0, 1]), fact);
        world.holds = Arc::new(holds);
        let listed: Vec<String> = state(&world, &system())
            .throttles
            .into_iter()
            .map(|throttle| throttle.mac)
            .collect();
        assert_eq!(
            listed,
            [
                "02:00:00:00:00:0a",
                "02:00:00:00:00:c1",
                "52:54:00:00:00:01"
            ]
        );
    }

    #[test]
    fn a_hold_with_no_line_speed_says_so() {
        for (down, up) in [(None, None), (Some(900_000), None), (None, Some(110_000))] {
            let mut world = held_world(25, Some(7_200_000));
            world = with_speeds(world, down, up);
            let throttle = throttle_pb(&world, DEVICE).unwrap();
            assert_eq!(
                throttle.idle(),
                ThrottleIdle::NoLineSpeed,
                "{down:?} {up:?}"
            );
            assert_eq!((throttle.down_bps, throttle.up_bps), (0, 0));
            assert_eq!(
                (throttle.percent, throttle.ends_uptime_ms),
                (25, Some(7_200_000))
            );
        }
        // No shaping table at all, and no WAN at all.
        let mut world = held_world(25, None);
        Arc::make_mut(&mut world.config).wans[0].shaping = None;
        assert_eq!(
            throttle_pb(&world, DEVICE).unwrap().idle(),
            ThrottleIdle::NoLineSpeed
        );
        Arc::make_mut(&mut world.config).wans.clear();
        assert_eq!(
            throttle_pb(&world, DEVICE).unwrap().idle(),
            ThrottleIdle::NoLineSpeed
        );
        // The line's speed is what is missing, whatever the kernel has.
        world.traffic_applied = TrafficApplied::Refused;
        assert_eq!(
            throttle_pb(&world, DEVICE).unwrap().idle(),
            ThrottleIdle::NoLineSpeed
        );
    }

    #[test]
    fn a_hold_not_yet_applied_says_so() {
        for applied in [TrafficApplied::NotYet, TrafficApplied::Refused] {
            let mut world = held_world(25, Some(7_200_000));
            world.traffic_applied = applied;
            let throttle = throttle_pb(&world, DEVICE).unwrap();
            assert_eq!(throttle.idle(), ThrottleIdle::NotApplied, "{applied:?}");
            assert_eq!((throttle.down_bps, throttle.up_bps), (0, 0));
            assert_eq!(state(&world, &system()).throttles, [throttle]);
        }
    }

    /// The World carries the config, and the config a PPPoE password: its `Debug` prints
    /// none (the repository's rule is about `Debug` output, not only what is logged today).
    #[test]
    fn the_debug_of_a_world_prints_no_secret() {
        let world = crate::fixtures::pppoe_world();
        let text = format!("{world:?}");
        assert!(text.contains("isp.example"), "the account is there: {text}");
        assert!(!text.contains("example-secret"), "{text}");
    }

    /// SPEC §8.3: which resolvers the forwarder is asking, and where each came from.
    #[test]
    fn the_state_says_which_resolvers_are_in_use() {
        let mut world = fixtures::dhcp_world();
        Arc::make_mut(&mut world.config).dns = Some(openfeo_config::Dns {
            upstreams: vec!["198.51.100.53".into()],
            ..Default::default()
        });
        let dns = state(&world, &system()).dns.unwrap();
        let said: Vec<(&str, &str)> = dns
            .resolvers
            .iter()
            .map(|resolver| (resolver.address.as_str(), resolver.wan.as_str()))
            .collect();
        assert_eq!(said, [("198.51.100.53", ""), ("203.0.113.1", "wan0")]);
        assert_eq!(
            state(&fixtures::dhcp_world_without_lease(), &system()).dns,
            Some(openfeo_config::state::DnsState::default()),
            "no resolver is an empty list, said"
        );
    }
}
