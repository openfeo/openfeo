// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! Kernel-backed tests for `openfeo-nft` (libnftables linked in-process, ADR-0012) inside the
//! rootless sandbox: no QEMU. `harness = false`: this binary is its own runner; an optional first
//! argument filters scenarios by substring. Every scenario uses a table of its own and deletes it
//! on the way out, because the sandbox's network namespace outlives the scenarios.
//!
//! The traffic scenarios (SPEC §7.5, ADR-0028) make the sandbox's namespace a router between a
//! bridge with two devices and an ISP ([`forwarding_lab`]) and run the two `openfeo_traffic`
//! tables alone, with no firewall beside them: what is counted, what a cap does and what the
//! applier touches, on whatever kernel the host has.

use std::process::ExitCode;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, ensure};
use openfeo_apply::traffic::TrafficApplier;
use openfeo_config::{PortMap, PortMapEntry};
use openfeo_harness::lab::Lab;
use openfeo_harness::lanclient::ping_sized;
use openfeo_harness::netns::{self, NetNs};
use openfeo_harness::scenario::{Scenario, run_all};
use openfeo_harness::{nftlist, nftprobe, sandbox};
use openfeo_nft::{Nft, NftError};
use openfeo_platform::sysctl;
use openfeo_reconcile::nft::nft;
use openfeo_reconcile::traffic::{
    Cap, Counted, DEVICES, DesiredTraffic, TRAFFIC_TABLE, counted, list_commands, sized_tables,
    traffic,
};
use openfeo_world::{MacAddr, World};
use serde_json::{Value, json};

const VM_STATIC: &str = include_str!("../fixtures/vm-static.toml");

const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "applies_and_lists_a_table",
        run: applies_and_lists_a_table,
    },
    Scenario {
        name: "replace_is_idempotent",
        run: replace_is_idempotent,
    },
    Scenario {
        name: "rejected_ruleset_reports_the_error",
        run: rejected_ruleset_reports_the_error,
    },
    Scenario {
        name: "init_works_without_capabilities_until_used",
        run: init_works_without_capabilities_until_used,
    },
    Scenario {
        name: "generated_ruleset_is_accepted_by_libnftables",
        run: generated_ruleset_is_accepted_by_libnftables,
    },
    Scenario {
        name: "the_ipv6_ruleset_applies_on_the_pinned_nftables",
        run: the_ipv6_ruleset_applies_on_the_pinned_nftables,
    },
    Scenario {
        name: "generated_public_ruleset_is_accepted_by_libnftables",
        run: generated_public_ruleset_is_accepted_by_libnftables,
    },
    Scenario {
        name: "ula_toward_the_wan_is_rejected_with_no_route",
        run: ula_toward_the_wan_is_rejected_with_no_route,
    },
    Scenario {
        name: "the_traffic_tables_are_accepted_by_libnftables",
        run: the_traffic_tables_are_accepted_by_libnftables,
    },
    Scenario {
        name: "tables_naming_a_bridge_made_later_count_on_it_or_are_refused_whole",
        run: tables_naming_a_bridge_made_later_count_on_it_or_are_refused_whole,
    },
    Scenario {
        name: "devices_are_counted_by_bridge_and_address_each_way",
        run: devices_are_counted_by_bridge_and_address_each_way,
    },
    Scenario {
        name: "a_cap_is_added_changed_and_lifted_and_nothing_else_moves",
        run: a_cap_is_added_changed_and_lifted_and_nothing_else_moves,
    },
    Scenario {
        name: "replaced_tables_have_every_cap_again",
        run: replaced_tables_have_every_cap_again,
    },
    Scenario {
        name: "over_a_cap_is_dropped_and_under_it_passes",
        run: over_a_cap_is_dropped_and_under_it_passes,
    },
    Scenario {
        name: "a_full_table_of_devices_still_forwards",
        run: a_full_table_of_devices_still_forwards,
    },
    Scenario {
        name: "a_refused_batch_is_followed_by_whole_tables",
        run: a_refused_batch_is_followed_by_whole_tables,
    },
];
const VM_VLANS: &str = include_str!("../fixtures/vm-vlans.toml");
const VM_PPPOE: &str = include_str!("../fixtures/vm-pppoe.toml");
const VM_PD: &str = include_str!("../fixtures/vm-pd.toml");

const VM_PUBLIC: &str = include_str!("../fixtures/vm-public.toml");
const VM_IPV6: &str = include_str!("../fixtures/vm-ipv6.toml");

/// The ICMPv6 types the WAN input accepts per RFC 4890, as a numeric listing gives them:
/// destination-unreachable 1, packet-too-big 2, time-exceeded 3, parameter-problem 4,
/// mld-listener-query 130, mld-listener-report 131, mld-listener-done 132, nd-router-advert 134,
/// nd-neighbor-solicit 135, nd-neighbor-advert 136 and mld2-listener-report 143.
const RFC_4890_WAN_TYPES: [u64; 11] = [1, 2, 3, 4, 130, 131, 132, 134, 135, 136, 143];

/// `icmpv6 type echo-request`, accepted on its own behind the limit when `wan_ping = true`.
const ICMPV6_ECHO_REQUEST: u64 = 128;

/// The lab's four ports.
fn lab_portmap4() -> PortMap {
    let mut map = lab_portmap();
    map.ports.push(PortMapEntry {
        id: "pci-0000:00:06.0".to_owned(),
        name: "p3".to_owned(),
    });
    map
}

/// The public-world ruleset, with its interval concatenations (rules sets with an `ifname`
/// field), the public-address forward maps, the translated-subnet set and the echo limit, is
/// accepted by the pinned libnftables and this kernel, and every set and map is listed. This is
/// the proof the design asks for before the rules sets stand (SPEC §7.5).
fn generated_public_ruleset_is_accepted_by_libnftables(_lab: &mut Lab) -> anyhow::Result<()> {
    nftprobe::require_expressions()?;
    let config = openfeo_config::file::parse(VM_PUBLIC)?;
    let world = World::new(config, lab_portmap4());
    let desired = nft(&world);
    let mut nft = Nft::new()?;
    let applied = nft.apply(&desired.ruleset);
    let listed_ruleset = nft.list_ruleset();
    drop_table(&mut nft, "openfeo");
    applied.context("apply the public ruleset")?;
    let ruleset = listed_ruleset?;
    for set in [
        "wan_if",
        "lan_if",
        "lan_priv_if",
        "lan_pub_dhcp_if",
        "lan_to_wan",
        "lan_pairs",
        "lan_same",
        "nat_nets",
        "rules_tcp",
        "rules_udp",
        "rules_other",
        "rules_any",
    ] {
        ensure!(
            listed(&ruleset, "set", set, Some("openfeo")).len() == 1,
            "set {set} missing or duplicated: {ruleset}"
        );
    }
    for map in ["fwd_tcp", "fwd_udp", "fwd_pub_tcp", "fwd_pub_udp"] {
        ensure!(
            listed(&ruleset, "map", map, Some("openfeo")).len() == 1,
            "map {map} missing or duplicated: {ruleset}"
        );
    }
    Ok(())
}

/// The IPv6-world ruleset (SPEC §7.3, §7.5): the IPv6 rule sets with their `ipv6_addr`
/// concatenations, the advertising-LAN set, the ICMPv6 type rules on the WAN input and the
/// link-local reverse-path exemption are accepted by the pinned libnftables and this kernel,
/// every IPv6 set is listed, and the listing keeps the rules' shapes: `Nft` lists numerically,
/// so the types are compared as numbers (`nftlist`), never as the names the generator wrote.
fn the_ipv6_ruleset_applies_on_the_pinned_nftables(_lab: &mut Lab) -> anyhow::Result<()> {
    nftprobe::require_expressions()?;
    let config = openfeo_config::file::parse(VM_IPV6)?;
    let world = World::new(config, lab_portmap4());
    let desired = nft(&world);
    let mut nft = Nft::new()?;
    let applied = nft.apply(&desired.ruleset);
    let listed_ruleset = nft.list_ruleset();
    drop_table(&mut nft, "openfeo");
    applied.context("apply the IPv6 ruleset")?;
    let ruleset = listed_ruleset?;
    for set in [
        "lan_pub_ra_if",
        "rules6_tcp",
        "rules6_udp",
        "rules6_other",
        "rules6_any",
        "rules_tcp",
        "nat_nets",
    ] {
        ensure!(
            listed(&ruleset, "set", set, Some("openfeo")).len() == 1,
            "set {set} missing or duplicated: {ruleset}"
        );
    }
    let icmpv6_type = json!({"payload": {"protocol": "icmpv6", "field": "type"}});
    let rights = nftlist::match_rights(&ruleset, "input", &icmpv6_type);
    let mut wan_types: Vec<u64> = rights
        .iter()
        .filter_map(|right| right.get("set").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_u64)
        .collect();
    wan_types.sort_unstable();
    ensure!(
        wan_types == RFC_4890_WAN_TYPES,
        "the WAN input accepts ICMPv6 types {wan_types:?}, not {RFC_4890_WAN_TYPES:?}: {ruleset}"
    );
    ensure!(
        rights
            .iter()
            .any(|right| right.as_u64() == Some(ICMPV6_ECHO_REQUEST)),
        "icmpv6 echo-request is not matched on its own in input: {ruleset}"
    );
    let ip6_saddr = json!({"payload": {"protocol": "ip6", "field": "saddr"}});
    let link_local = json!({"prefix": {"addr": "fe80::", "len": 10}});
    ensure!(
        nftlist::match_rights(&ruleset, "rpfilter", &ip6_saddr).contains(&&link_local),
        "link-local sources are not exempt from the reverse-path check: {ruleset}"
    );
    Ok(())
}

/// The delegated-prefix ruleset (SPEC §7.3, §7.5): the pinned libnftables and this kernel
/// accept the ULA rules (a unique local source or destination leaving by a WAN is rejected
/// with ICMPv6 no-route, one arriving on a WAN is dropped), the DHCPv6 client's port 546 on the
/// WAN input and port 547 among the LAN services, and the listing keeps their shapes.
fn ula_toward_the_wan_is_rejected_with_no_route(_lab: &mut Lab) -> anyhow::Result<()> {
    nftprobe::require_expressions()?;
    let config = openfeo_config::file::parse(VM_PD)?;
    let mut world = World::new(config, lab_portmap4());
    world.ula = Some("fd12:3456:789a::/48".parse()?);
    let desired = nft(&world);
    let mut nft = Nft::new()?;
    let applied = nft.apply(&desired.ruleset);
    let listed_ruleset = nft.list_ruleset();
    drop_table(&mut nft, "openfeo");
    applied.context("apply the delegated-prefix ruleset")?;
    let ruleset = listed_ruleset?;
    let ula = json!({"prefix": {"addr": "fc00::", "len": 7}});
    for field in ["saddr", "daddr"] {
        let ip6 = json!({"payload": {"protocol": "ip6", "field": field}});
        ensure!(
            nftlist::match_rights(&ruleset, "forward", &ip6).contains(&&ula),
            "no ULA {field} rule in forward: {ruleset}"
        );
    }
    let ip6_saddr = json!({"payload": {"protocol": "ip6", "field": "saddr"}});
    ensure!(
        nftlist::match_rights(&ruleset, "input", &ip6_saddr).contains(&&ula),
        "no ULA source drop in input: {ruleset}"
    );
    ensure!(
        nftlist::count_verdict(&ruleset, "forward", "reject") >= 2,
        "the ULA rules reject with no-route: {ruleset}"
    );
    // The router's own output (#45): both directions, rejected the same way.
    for field in ["saddr", "daddr"] {
        let ip6 = json!({"payload": {"protocol": "ip6", "field": field}});
        ensure!(
            nftlist::match_rights(&ruleset, "output", &ip6).contains(&&ula),
            "no ULA {field} rule in output: {ruleset}"
        );
    }
    ensure!(
        nftlist::count_verdict(&ruleset, "output", "reject") == 2,
        "the output ULA rules reject with no-route: {ruleset}"
    );
    let udp_dport = json!({"payload": {"protocol": "udp", "field": "dport"}});
    let input_ports = nftlist::match_rights(&ruleset, "input", &udp_dport);
    ensure!(
        input_ports.iter().any(|right| right.as_u64() == Some(546)),
        "udp 546 is not accepted on the WAN input: {input_ports:?}"
    );
    ensure!(
        input_ports.iter().any(|right| right
            .get("set")
            .and_then(Value::as_array)
            .is_some_and(|set| set.contains(&json!(547)))),
        "udp 547 is not among the LAN services: {input_ports:?}"
    );
    Ok(())
}

// --- who is using the line (SPEC §7.5, ADR-0028) ---------------------------------------------

/// The forwarding lab's two devices, by the hardware addresses their interfaces are given.
const DEV_A: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xa1]);
const DEV_B: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xb1]);
const DEV_B_ADDR: &str = "192.168.1.12";
/// The router's WAN interface and LAN bridge in the forwarding lab.
const LAB_WAN: &str = "wan0";
const LAB_BRIDGE: &str = "br-lan0";
const LAB_BRIDGE_ADDR: &str = "192.168.1.1";
/// The ISP's address, beyond the router.
const ISP: &str = "203.0.113.1";
/// The router-side ends of the devices' veth pairs.
const VETHS: [&str; 2] = ["veth-a", "veth-b"];

/// The sandbox's own namespace as a router: `br-lan0` (192.168.1.1/24) with a veth to each of
/// two devices in namespaces of their own, `wan0` (203.0.113.10/24) to an ISP in a third that
/// routes the LAN back, forwarding on. Taken down when dropped, and forwarding put back.
struct Forwarding {
    dev_a: NetNs,
    dev_b: NetNs,
    #[allow(dead_code)]
    isp: NetNs,
    ip_forward_was: String,
}

impl Drop for Forwarding {
    fn drop(&mut self) {
        let _ = sysctl::write("net/ipv4/ip_forward", &self.ip_forward_was);
        for link in [LAB_BRIDGE, LAB_WAN].into_iter().chain(VETHS) {
            let _ = netns::ip(&["link", "del", link]);
        }
    }
}

fn forwarding_lab(lab: &Lab) -> anyhow::Result<Forwarding> {
    // A scenario that died may have left its links behind.
    for link in [LAB_BRIDGE, LAB_WAN].into_iter().chain(VETHS) {
        let _ = netns::ip(&["link", "del", link]);
    }
    let name = lab.name();
    let net = Forwarding {
        dev_a: NetNs::create(&format!("{name}-dev-a"))?,
        dev_b: NetNs::create(&format!("{name}-dev-b"))?,
        isp: NetNs::create(&format!("{name}-isp"))?,
        ip_forward_was: sysctl::read("net/ipv4/ip_forward")?,
    };
    netns::ip(&["link", "add", LAB_BRIDGE, "type", "bridge"])?;
    netns::ip(&["addr", "add", "192.168.1.1/24", "dev", LAB_BRIDGE])?;
    netns::ip(&["link", "set", LAB_BRIDGE, "up"])?;
    for (ns, veth, mac, addr) in [
        (&net.dev_a, VETHS[0], DEV_A, "192.168.1.11/24"),
        (&net.dev_b, VETHS[1], DEV_B, "192.168.1.12/24"),
    ] {
        netns::ip(&[
            "link", "add", veth, "type", "veth", "peer", "name", "lan", "netns", &ns.name,
        ])?;
        ns.ip(&["link", "set", "lan", "address", &mac.to_string()])?;
        ns.ip(&["addr", "add", addr, "dev", "lan"])?;
        ns.ip(&["link", "set", "lan", "up"])?;
        netns::ip(&["link", "set", veth, "master", LAB_BRIDGE])?;
        netns::ip(&["link", "set", veth, "up"])?;
        ns.ip(&["route", "add", "default", "via", LAB_BRIDGE_ADDR])?;
    }
    netns::ip(&[
        "link",
        "add",
        LAB_WAN,
        "type",
        "veth",
        "peer",
        "name",
        "wan",
        "netns",
        &net.isp.name,
    ])?;
    netns::ip(&["addr", "add", "203.0.113.10/24", "dev", LAB_WAN])?;
    netns::ip(&["link", "set", LAB_WAN, "up"])?;
    net.isp
        .ip(&["addr", "add", "203.0.113.1/24", "dev", "wan"])?;
    net.isp.ip(&["link", "set", "wan", "up"])?;
    net.isp
        .ip(&["route", "add", "192.168.1.0/24", "via", "203.0.113.10"])?;
    sysctl::write("net/ipv4/ip_forward", "1")?;
    // Both devices reach the ISP before a scenario counts anything: the links have come up
    // and every neighbour on the way is known.
    for device in [&net.dev_a, &net.dev_b] {
        let reached = (0..20).any(|_| answered(device, ISP, 1, 56, 100).is_ok_and(|n| n == 1));
        ensure!(reached, "{} never reached the ISP", device.name);
    }
    Ok(net)
}

/// How many of `count` echo requests carrying `payload` bytes, `interval_ms` apart, were
/// answered.
fn answered(
    ns: &NetNs,
    to: &str,
    count: usize,
    payload: usize,
    interval_ms: u64,
) -> anyhow::Result<usize> {
    let stats = ping_sized(ns, to, count, Duration::from_millis(interval_ms), payload)?;
    ensure!(
        stats.sent == count,
        "{} sent {} of {count}",
        ns.name,
        stats.sent
    );
    Ok(stats.received)
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// The traffic tables for the forwarding lab, with room for `devices`.
fn lab_tables(devices: u32) -> Vec<Value> {
    sized_tables(&names(&[LAB_WAN]), &names(&[LAB_BRIDGE]), devices)
}

fn drop_traffic_tables(nft: &mut Nft) {
    for family in ["inet", "netdev"] {
        let _ = nft.apply(&[json!({"delete": {"table": {
            "family": family, "name": TRAFFIC_TABLE,
        }}})]);
    }
}

/// Both probes, the forwarding lab and a libnftables context for `scenario`, and both traffic
/// tables gone afterwards whatever it returned.
fn on_the_forwarding_lab(
    lab: &Lab,
    scenario: fn(&Forwarding, &mut Nft) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    nftprobe::require_expressions()?;
    nftprobe::require_netdev_egress()?;
    let net = forwarding_lab(lab)?;
    let mut nft = Nft::new()?;
    drop_traffic_tables(&mut nft);
    let result = scenario(&net, &mut nft);
    drop_traffic_tables(&mut nft);
    result
}

/// The listed objects of `kind` in the traffic table of `family`.
fn traffic_objects<'a>(ruleset: &'a Value, family: &str, kind: &str) -> Vec<&'a Value> {
    ruleset
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|object| object.get(kind))
        .filter(|object| object["family"] == family)
        .filter(|object| {
            // A table is listed by its name, everything else by the table it is in.
            let table = if kind == "table" { "name" } else { "table" };
            object[table] == TRAFFIC_TABLE
        })
        .collect()
}

/// The rate of the limit `map` reaches for `mac`, as the kernel lists it; `None` when the map
/// has no element for the device or the limit it names is not there.
fn listed_rate(ruleset: &Value, family: &str, map: &str, mac: MacAddr) -> Option<u64> {
    let maps = traffic_objects(ruleset, family, "map");
    let limit = maps
        .iter()
        .find(|listed| listed["name"] == map)?
        .get("elem")?
        .as_array()?
        .iter()
        .find(|pair| pair[0] == mac.to_string())?[1]
        .as_str()?;
    traffic_objects(ruleset, family, "limit")
        .iter()
        .find(|listed| listed["name"] == limit)?["rate"]
        .as_u64()
}

/// The cap the kernel holds for `mac`: both its limits, each reached through its map.
fn listed_cap(ruleset: &Value, mac: MacAddr) -> Option<Cap> {
    Some(Cap {
        down: listed_rate(ruleset, "netdev", "held_down", mac)?,
        up: listed_rate(ruleset, "inet", "held_up", mac)?,
    })
}

/// How many limits either table still holds under `mac`'s name, reached by a map or not.
fn limits_named_for(ruleset: &Value, mac: MacAddr) -> usize {
    let digits = mac.to_string().replace(':', "");
    ["inet", "netdev"]
        .into_iter()
        .flat_map(|family| traffic_objects(ruleset, family, "limit"))
        .filter(|listed| {
            listed["name"]
                .as_str()
                .is_some_and(|name| name.ends_with(&digits))
        })
        .count()
}

/// What the two counter sets hold, downloads then uploads, read as the router reads them.
fn counters(nft: &mut Nft) -> anyhow::Result<[Vec<Counted>; 2]> {
    let mut read = |command: &str| -> anyhow::Result<Vec<Counted>> {
        let listing: Value = serde_json::from_str(&nft.run(command)?)?;
        Ok(counted(&listing))
    };
    let [down, up] = list_commands();
    Ok([read(&down)?, read(&up)?])
}

/// The bytes counted for `mac`; `None` when the set has no element for it.
fn bytes_of(set: &[Counted], mac: MacAddr) -> Option<u64> {
    set.iter()
        .find(|device| device.mac == mac)
        .map(|device| device.bytes)
}

fn desired(caps: &[(MacAddr, Cap)]) -> DesiredTraffic {
    DesiredTraffic {
        tables: lab_tables(DEVICES),
        caps: caps.iter().copied().collect::<BTreeMap<_, _>>(),
    }
}

/// The tables the three lab fixtures call for go through the pinned libnftables into this
/// kernel: both tables, the forward chain's three rules, and the one chain on every bridge's
/// way out with its two. The bridges are made first, since a kernel older than 6.16 refuses a
/// chain on a device that is not there (the next scenario is about that).
fn the_traffic_tables_are_accepted_by_libnftables(_lab: &mut Lab) -> anyhow::Result<()> {
    nftprobe::require_expressions()?;
    nftprobe::require_netdev_egress()?;
    for (fixture, ports, bridges, wan) in [
        (VM_STATIC, lab_portmap(), vec!["br-lan0"], "p0"),
        (
            VM_VLANS,
            lab_portmap4(),
            vec!["br-guest", "br-lan0", "br-trusted"],
            "p0.101",
        ),
        (VM_PPPOE, lab_portmap(), vec!["br-lan0"], "ppp-wan0"),
    ] {
        let world = World::new(openfeo_config::file::parse(fixture)?, ports);
        let firewall = nft(&world);
        let desired = traffic(&world, &firewall);
        ensure!(firewall.wan_if == names(&[wan]), "{:?}", firewall.wan_if);
        ensure!(firewall.lan_if == names(&bridges), "{:?}", firewall.lan_if);
        let mut nft = Nft::new()?;
        for bridge in &bridges {
            let _ = netns::ip(&["link", "del", bridge]);
            netns::ip(&["link", "add", bridge, "type", "bridge"])?;
        }
        let first = nft.apply(&desired.tables);
        let second = nft.apply(&desired.tables);
        let listed_ruleset = nft.list_ruleset();
        drop_traffic_tables(&mut nft);
        for bridge in &bridges {
            let _ = netns::ip(&["link", "del", bridge]);
        }
        first.context("apply the traffic tables")?;
        second.context("apply them again (replace)")?;
        let ruleset = listed_ruleset?;
        for family in ["inet", "netdev"] {
            ensure!(
                traffic_objects(&ruleset, family, "table").len() == 1,
                "no {family} table: {ruleset}"
            );
        }
        let rules_in = |family: &str, chain: &str| {
            traffic_objects(&ruleset, family, "rule")
                .iter()
                .filter(|rule| rule["chain"] == chain)
                .count()
        };
        ensure!(rules_in("inet", "forward") == 3, "forward: {ruleset}");
        ensure!(rules_in("netdev", "lan_out") == 2, "lan_out: {ruleset}");
        let chains = traffic_objects(&ruleset, "netdev", "chain");
        ensure!(chains.len() == 1, "one chain on every bridge: {ruleset}");
        let hooked: BTreeSet<String> = match &chains[0]["dev"] {
            Value::String(one) => BTreeSet::from([one.clone()]),
            several => serde_json::from_value(several.clone())?,
        };
        ensure!(hooked == names(&bridges), "the chain is on {hooked:?}");
    }
    Ok(())
}

/// A LAN whose bridge is still to be made (ADR-0028). From Linux 6.16 a chain may name a device
/// that is not there, and the hook finds the device when it comes: its devices are counted with
/// no second batch. An older kernel refuses the batch, and then nothing of it is applied. Either
/// is held here, whichever kernel this is; the router's own takes the chain.
fn tables_naming_a_bridge_made_later_count_on_it_or_are_refused_whole(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    nftprobe::require_expressions()?;
    nftprobe::require_netdev_egress()?;
    for link in [LAB_BRIDGE, LAB_WAN] {
        let _ = netns::ip(&["link", "del", link]);
    }
    let mut nft = Nft::new()?;
    drop_traffic_tables(&mut nft);
    let applied = nft.apply(&lab_tables(DEVICES));
    let result = bridge_made_later(lab, &mut nft, applied);
    drop_traffic_tables(&mut nft);
    result
}

fn bridge_made_later(
    lab: &Lab,
    nft: &mut Nft,
    applied: Result<(), NftError>,
) -> anyhow::Result<()> {
    match applied {
        Ok(()) => {
            let net = forwarding_lab(lab)?;
            ensure!(
                answered(&net.dev_a, ISP, 3, 56, 200)? == 3,
                "dev-a lost a ping"
            );
            let [down, up] = counters(nft)?;
            ensure!(
                bytes_of(&down, DEV_A).is_some_and(|bytes| bytes > 0),
                "the hook did not find the bridge made after it: {down:?}"
            );
            ensure!(
                bytes_of(&up, DEV_A).is_some_and(|bytes| bytes > 0),
                "{up:?}"
            );
            Ok(())
        }
        Err(NftError::Rejected { message }) => {
            ensure!(
                message.contains("No such file or directory"),
                "refused, and not for the absent bridge: {message}"
            );
            let ruleset = nft.list_ruleset()?;
            for family in ["inet", "netdev"] {
                ensure!(
                    traffic_objects(&ruleset, family, "table").is_empty(),
                    "a refused batch left its {family} table: {ruleset}"
                );
            }
            eprintln!(
                "  kernel {} refuses a chain on a bridge that is not there (older than 6.16)",
                nftprobe::running_kernel()
            );
            Ok(())
        }
        Err(other) => Err(other).context("apply the traffic tables with no bridge"),
    }
}

fn devices_are_counted_by_bridge_and_address_each_way(lab: &mut Lab) -> anyhow::Result<()> {
    on_the_forwarding_lab(lab, |net, nft| {
        nft.apply(&lab_tables(DEVICES))
            .context("apply the tables")?;
        for device in [&net.dev_a, &net.dev_b] {
            ensure!(
                answered(device, ISP, 3, 56, 200)? == 3,
                "{} lost a ping",
                device.name
            );
        }
        let before = counters(nft)?;
        for (direction, set) in ["down", "up"].into_iter().zip(&before) {
            ensure!(set.len() == 2, "{direction}: two devices, not {set:?}");
            for mac in [DEV_A, DEV_B] {
                // Three echoes of 84 bytes each way, and the one that settled the lab's links
                // was before the tables.
                ensure!(
                    bytes_of(set, mac).is_some_and(|bytes| bytes >= 3 * 84),
                    "{direction}: {mac} not counted: {set:?}"
                );
            }
            ensure!(
                set.iter().all(|device| device.ifname == LAB_BRIDGE),
                "{direction}: counted on another interface: {set:?}"
            );
        }
        // Within the LAN and to the router itself: neither goes through the line.
        ensure!(
            answered(&net.dev_a, DEV_B_ADDR, 3, 56, 200)? == 3,
            "dev-b did not answer"
        );
        ensure!(
            answered(&net.dev_a, LAB_BRIDGE_ADDR, 3, 56, 200)? == 3,
            "the router did not"
        );
        let after = counters(nft)?;
        ensure!(after == before, "a count moved: {before:?} then {after:?}");
        Ok(())
    })
}

/// `dev-a`'s counters, download and upload, are still there and no lower than `before`: its
/// element was not made anew, so the tables were left alone.
fn not_fallen(before: &[Option<u64>; 2], nft: &mut Nft) -> anyhow::Result<()> {
    let now = counters(nft)?.map(|set| bytes_of(&set, DEV_A));
    ensure!(
        now.iter().zip(before).all(|(now, before)| now >= before),
        "dev-a's counters fell: {before:?} then {now:?}"
    );
    Ok(())
}

fn a_cap_is_added_changed_and_lifted_and_nothing_else_moves(lab: &mut Lab) -> anyhow::Result<()> {
    on_the_forwarding_lab(lab, |net, nft| {
        let mut applier = TrafficApplier::new(Nft::new()?);
        let first = Cap {
            down: 1_000_000,
            up: 500_000,
        };
        ensure!(
            applier.apply(&desired(&[(DEV_A, first)]))?.ops == 1,
            "new tables are one"
        );
        let ruleset = nft.list_ruleset()?;
        ensure!(
            listed_cap(&ruleset, DEV_A) == Some(first),
            "dev-a's cap: {ruleset}"
        );
        ensure!(
            listed_cap(&ruleset, DEV_B).is_none(),
            "dev-b is not held: {ruleset}"
        );

        ensure!(
            answered(&net.dev_a, ISP, 3, 56, 200)? == 3,
            "dev-a lost a ping under its cap"
        );
        let counted_before = counters(nft)?.map(|set| bytes_of(&set, DEV_A));
        ensure!(
            counted_before.iter().all(Option::is_some),
            "{counted_before:?}"
        );

        // A second device held: the first one's cap and counters are not touched.
        let second = Cap {
            down: 250_000,
            up: 125_000,
        };
        let both = desired(&[(DEV_A, first), (DEV_B, second)]);
        ensure!(applier.apply(&both)?.ops == 1, "one device touched");
        ensure!(
            applier.apply(&both)?.ops == 0,
            "nothing changed is nothing done"
        );
        let ruleset = nft.list_ruleset()?;
        ensure!(
            listed_cap(&ruleset, DEV_A) == Some(first),
            "dev-a's cap moved: {ruleset}"
        );
        ensure!(
            listed_cap(&ruleset, DEV_B) == Some(second),
            "dev-b's cap: {ruleset}"
        );
        not_fallen(&counted_before, nft)?;

        // Changed: the device's own limits have the new rates, and no old limit is left beside.
        let changed = Cap {
            down: 2_000_000,
            up: 80,
        };
        let report = applier.apply(&desired(&[(DEV_A, changed), (DEV_B, second)]))?;
        ensure!(report.ops == 1, "one device touched");
        let ruleset = nft.list_ruleset()?;
        ensure!(
            listed_cap(&ruleset, DEV_A) == Some(changed),
            "dev-a's new cap: {ruleset}"
        );
        ensure!(
            limits_named_for(&ruleset, DEV_A) == 2,
            "an old limit is left: {ruleset}"
        );
        ensure!(
            listed_cap(&ruleset, DEV_B) == Some(second),
            "dev-b's cap moved: {ruleset}"
        );

        // Lifted: out of both maps, its limits gone, the other device as it was.
        ensure!(
            applier.apply(&desired(&[(DEV_B, second)]))?.ops == 1,
            "one device touched"
        );
        let ruleset = nft.list_ruleset()?;
        ensure!(
            listed_cap(&ruleset, DEV_A).is_none(),
            "dev-a is still held: {ruleset}"
        );
        ensure!(
            limits_named_for(&ruleset, DEV_A) == 0,
            "a limit is left: {ruleset}"
        );
        ensure!(
            listed_cap(&ruleset, DEV_B) == Some(second),
            "dev-b's cap moved: {ruleset}"
        );
        not_fallen(&counted_before, nft)?;
        Ok(())
    })
}

/// A batch the kernel refuses (here a lift from tables that something else took away) is not
/// tried again as it was for ever: the applier no longer trusts what it thought the kernel
/// held, and its next pass makes the tables anew with what is wanted then. Until it does, a
/// device may be held that nobody holds, or free that somebody holds.
fn a_refused_batch_is_followed_by_whole_tables(lab: &mut Lab) -> anyhow::Result<()> {
    on_the_forwarding_lab(lab, |net, nft| {
        let mut applier = TrafficApplier::new(Nft::new()?);
        let cap = Cap {
            down: 1_000_000,
            up: 500_000,
        };
        ensure!(
            applier.apply(&desired(&[(DEV_A, cap)]))?.ops == 1,
            "new tables are one"
        );
        // The tables go from under the applier, which still thinks dev-a is held in them.
        drop_traffic_tables(nft);
        let refused = applier.apply(&desired(&[]));
        ensure!(
            refused.is_err(),
            "a lift from tables that are gone was not refused: {refused:?}"
        );
        // The same lift again is the tables made anew, with nobody held.
        let report = applier.apply(&desired(&[]))?;
        ensure!(report.ops == 1, "the tables were not made anew: {report:?}");
        let ruleset = nft.list_ruleset()?;
        for family in ["inet", "netdev"] {
            ensure!(
                traffic_objects(&ruleset, family, "table").len() == 1,
                "no {family} table after the pass that followed a refusal: {ruleset}"
            );
        }
        ensure!(
            listed_cap(&ruleset, DEV_A).is_none(),
            "dev-a is held: {ruleset}"
        );
        // And the applier knows what the kernel holds again: a cap is one device touched,
        // and it holds.
        ensure!(
            applier.apply(&desired(&[(DEV_B, cap)]))?.ops == 1,
            "one device touched"
        );
        let ruleset = nft.list_ruleset()?;
        ensure!(
            listed_cap(&ruleset, DEV_B) == Some(cap),
            "dev-b's cap: {ruleset}"
        );
        ensure!(
            answered(&net.dev_a, ISP, 3, 56, 200)? == 3,
            "dev-a lost a ping once the tables were back"
        );
        Ok(())
    })
}

fn replaced_tables_have_every_cap_again(lab: &mut Lab) -> anyhow::Result<()> {
    /// A second LAN's bridge, for tables whose own definition changes.
    const OTHER: &str = "br-lan1";
    on_the_forwarding_lab(lab, |net, nft| {
        let _ = netns::ip(&["link", "del", OTHER]);
        netns::ip(&["link", "add", OTHER, "type", "bridge"])?;
        let mut applier = TrafficApplier::new(Nft::new()?);
        let caps = [
            (
                DEV_A,
                Cap {
                    down: 1_000_000,
                    up: 500_000,
                },
            ),
            (
                DEV_B,
                Cap {
                    down: 250_000,
                    up: 125_000,
                },
            ),
        ];
        let before = desired(&caps);
        let wider = DesiredTraffic {
            tables: sized_tables(&names(&[LAB_WAN]), &names(&[LAB_BRIDGE, OTHER]), DEVICES),
            caps: before.caps.clone(),
        };
        let result = (|| {
            ensure!(applier.apply(&before)?.ops == 1, "new tables are one");
            ensure!(
                answered(&net.dev_a, ISP, 3, 56, 200)? == 3,
                "dev-a lost a ping"
            );
            ensure!(applier.apply(&wider)?.ops == 1, "tables made anew are one");
            let ruleset = nft.list_ruleset()?;
            for (mac, cap) in caps {
                ensure!(
                    listed_cap(&ruleset, mac) == Some(cap),
                    "{mac}'s cap: {ruleset}"
                );
                ensure!(
                    limits_named_for(&ruleset, mac) == 2,
                    "{mac}'s limits: {ruleset}"
                );
            }
            let chains = traffic_objects(&ruleset, "netdev", "chain");
            let hooked: BTreeSet<String> = serde_json::from_value(chains[0]["dev"].clone())?;
            ensure!(
                hooked == names(&[LAB_BRIDGE, OTHER]),
                "the chain is on {hooked:?}"
            );
            // Made anew: what was counted before is gone, which is how this is told from a pass
            // that left the tables alone.
            let [down, up] = counters(nft)?;
            ensure!(down.is_empty() && up.is_empty(), "{down:?} {up:?}");
            Ok(())
        })();
        let _ = netns::ip(&["link", "del", OTHER]);
        result
    })
}

fn over_a_cap_is_dropped_and_under_it_passes(lab: &mut Lab) -> anyhow::Result<()> {
    on_the_forwarding_lab(lab, |net, nft| {
        let mut applier = TrafficApplier::new(Nft::new()?);
        // 2000 bytes a second each way, with the bucket every small cap is given (65,600
        // bytes): of a hundred 1428-byte packets in a second about 47 get out and the rest are
        // dropped.
        let tight = Cap {
            down: 2000,
            up: 2000,
        };
        applier.apply(&desired(&[(DEV_A, tight)]))?;
        let held = answered(&net.dev_a, ISP, 100, 1400, 10)?;
        let free = answered(&net.dev_b, ISP, 100, 1400, 10)?;
        ensure!(
            held <= 60,
            "dev-a held to 2000 B/s got {held} of 100 through"
        );
        ensure!(
            held >= 20,
            "a cap is not a block: dev-a got {held} of 100 through"
        );
        ensure!(
            free == 100,
            "dev-b is not held and lost {} of 100",
            100 - free
        );
        // What got through is what was counted: capped first, counted after.
        let [down, _] = counters(nft)?;
        let got = bytes_of(&down, DEV_A).unwrap_or(0);
        ensure!(
            got <= 62 * 1442,
            "more was counted for dev-a ({got} bytes) than a cap of 2000 B/s lets through"
        );

        // The least cap there is, 1% of 64 kbit/s: without its burst no packet would ever fit
        // the bucket. Its limits are new ones, so the bucket is full again.
        let least = Cap { down: 80, up: 80 };
        applier.apply(&desired(&[(DEV_A, least)]))?;
        let ruleset = nft.list_ruleset()?;
        ensure!(
            listed_cap(&ruleset, DEV_A) == Some(least),
            "the least cap: {ruleset}"
        );
        let trickle = answered(&net.dev_a, ISP, 3, 1400, 1000)?;
        ensure!(
            trickle == 3,
            "a cap of 80 B/s stopped the device: {trickle} of 3 answered"
        );
        Ok(())
    })
}

fn a_full_table_of_devices_still_forwards(lab: &mut Lab) -> anyhow::Result<()> {
    on_the_forwarding_lab(lab, |net, nft| {
        nft.apply(&lab_tables(1))
            .context("apply tables with room for one")?;
        ensure!(
            answered(&net.dev_a, ISP, 3, 56, 200)? == 3,
            "dev-a lost a ping"
        );
        ensure!(
            answered(&net.dev_b, ISP, 3, 56, 200)? == 3,
            "a device the table has no room for was not forwarded"
        );
        for (direction, set) in ["down", "up"].into_iter().zip(counters(nft)?) {
            ensure!(
                set.len() == 1 && set[0].mac == DEV_A,
                "{direction}: the one device with room is dev-a, not {set:?}"
            );
        }
        Ok(())
    })
}

fn main() -> ExitCode {
    if let Err(err) = sandbox::enter() {
        eprintln!("{err:#}");
        return ExitCode::FAILURE;
    }
    run_all(SCENARIOS, std::env::args().nth(1).as_deref())
}

fn add_table(name: &str) -> Value {
    json!({"add": {"table": {"family": "inet", "name": name}}})
}

fn delete_table(name: &str) -> Value {
    json!({"delete": {"table": {"family": "inet", "name": name}}})
}

fn add_input_chain(table: &str) -> Value {
    json!({"add": {"chain": {
        "family": "inet", "table": table, "name": "input",
        "type": "filter", "hook": "input", "prio": 0, "policy": "accept"
    }}})
}

fn add_rule(table: &str, expr: &Value) -> Value {
    json!({"add": {"rule": {"family": "inet", "table": table, "chain": "input", "expr": expr}}})
}

/// Best-effort cleanup: the table may legitimately not exist.
fn drop_table(nft: &mut Nft, name: &str) {
    let _ = nft.apply(&[delete_table(name)]);
}

/// The listed objects of `kind` (`"table"`, `"chain"`, …) whose `"name"` is `name`, in `table`
/// when given.
fn listed<'a>(ruleset: &'a Value, kind: &str, name: &str, table: Option<&str>) -> Vec<&'a Value> {
    ruleset
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|object| object.get(kind))
        .filter(|object| object.get("name").and_then(Value::as_str) == Some(name))
        .filter(|object| {
            table.is_none_or(|t| object.get("table").and_then(Value::as_str) == Some(t))
        })
        .collect()
}

fn applies_and_lists_a_table(_lab: &mut Lab) -> anyhow::Result<()> {
    let mut nft = Nft::new()?;
    drop_table(&mut nft, "t0");
    let result = nft.apply(&[
        add_table("t0"),
        add_input_chain("t0"),
        add_rule("t0", &json!([{"accept": null}])),
    ]);
    let listed_ruleset = nft.list_ruleset();
    drop_table(&mut nft, "t0");
    result.context("apply")?;
    let ruleset = listed_ruleset.context("list")?;
    ensure!(
        listed(&ruleset, "table", "t0", None).len() == 1,
        "table t0 not listed once: {ruleset}"
    );
    ensure!(
        listed(&ruleset, "chain", "input", Some("t0")).len() == 1,
        "chain input not listed once: {ruleset}"
    );
    Ok(())
}

fn replace_is_idempotent(_lab: &mut Lab) -> anyhow::Result<()> {
    let mut nft = Nft::new()?;
    drop_table(&mut nft, "t1");
    let batch = [
        add_table("t1"),
        delete_table("t1"),
        add_table("t1"),
        add_input_chain("t1"),
        add_rule("t1", &json!([{"accept": null}])),
    ];
    let first = nft.apply(&batch);
    let second = nft.apply(&batch);
    let listed_ruleset = nft.list_ruleset();
    drop_table(&mut nft, "t1");
    first.context("first apply")?;
    second.context("second apply")?;
    let ruleset = listed_ruleset?;
    ensure!(
        listed(&ruleset, "table", "t1", None).len() == 1,
        "expected exactly one table t1: {ruleset}"
    );
    ensure!(
        listed(&ruleset, "chain", "input", Some("t1")).len() == 1,
        "expected exactly one chain input in t1: {ruleset}"
    );
    Ok(())
}

fn rejected_ruleset_reports_the_error(_lab: &mut Lab) -> anyhow::Result<()> {
    let mut nft = Nft::new()?;
    drop_table(&mut nft, "t2");
    let result = nft.apply(&[
        add_table("t2"),
        add_input_chain("t2"),
        add_rule(
            "t2",
            &json!([{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "nosuchfield"}}, "right": 1}}]),
        ),
    ]);
    let listed_ruleset = nft.list_ruleset();
    drop_table(&mut nft, "t2");
    match result {
        Err(NftError::Rejected { message }) => {
            ensure!(!message.trim().is_empty(), "empty error message");
        }
        other => anyhow::bail!("expected Rejected, got {other:?}"),
    }
    let ruleset = listed_ruleset?;
    ensure!(
        listed(&ruleset, "table", "t2", None).is_empty(),
        "a rejected batch must add nothing, but t2 exists: {ruleset}"
    );
    Ok(())
}

fn init_works_without_capabilities_until_used(_lab: &mut Lab) -> anyhow::Result<()> {
    // Creating the context opens no socket; listing does, and the sandbox has CAP_NET_ADMIN in
    // its own namespace, so a fresh context can list straight away.
    let mut nft = Nft::new().context("new")?;
    let ruleset = nft.list_ruleset().context("list on a fresh context")?;
    ensure!(
        ruleset.is_array(),
        "list_ruleset must yield the nftables array: {ruleset}"
    );
    let raw = nft.run(r#"{"nftables": [{"list": {"ruleset": null}}]}"#)?;
    ensure!(
        raw.contains("\"nftables\""),
        "raw output is the JSON document: {raw}"
    );
    Ok(())
}

/// The lab's three ports, as the QEMU VM sees them.
fn lab_portmap() -> PortMap {
    PortMap {
        ports: (0..3)
            .map(|i| PortMapEntry {
                id: format!("pci-0000:00:0{}.0", 3 + i),
                name: format!("p{i}"),
            })
            .collect(),
    }
}

/// The real ruleset for the lab's static configuration goes through libnftables into this
/// kernel, twice (the add/delete/add prologue makes the second apply a replace), and every chain
/// is there afterwards. Skips on a kernel that cannot load the ct/fib/nat modules.
fn generated_ruleset_is_accepted_by_libnftables(_lab: &mut Lab) -> anyhow::Result<()> {
    nftprobe::require_expressions()?;
    let config = openfeo_config::file::parse(VM_STATIC)?;
    let world = World::new(config, lab_portmap());
    let desired = nft(&world);
    ensure!(desired.forwarding, "the static fixture has a WAN and a LAN");
    let mut nft = Nft::new()?;
    let first = nft.apply(&desired.ruleset);
    let second = nft.apply(&desired.ruleset);
    let listed_ruleset = nft.list_ruleset();
    drop_table(&mut nft, "openfeo");
    first.context("first apply")?;
    second.context("second apply (replace)")?;
    let ruleset = listed_ruleset?;
    ensure!(
        listed(&ruleset, "table", "openfeo", None).len() == 1,
        "exactly one table openfeo: {ruleset}"
    );
    for chain in ["rpfilter", "input", "forward", "dstnat", "srcnat"] {
        ensure!(
            listed(&ruleset, "chain", chain, Some("openfeo")).len() == 1,
            "chain {chain} missing or duplicated: {ruleset}"
        );
    }
    ensure!(
        listed(&ruleset, "map", "fwd_tcp", Some("openfeo")).len() == 1,
        "map fwd_tcp missing: {ruleset}"
    );
    Ok(())
}
