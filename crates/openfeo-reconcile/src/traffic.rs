// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! Who is using the line (SPEC §7.5, ADR-0028): the two tables beside the firewall's that count
//! each LAN device's bytes through a WAN and hold a device to a cap, the WAN that is "the line",
//! and the cap a hold calls for.
//!
//! `table inet openfeo_traffic` has a chain on the forward hook that runs after the firewall's
//! (priority 10, policy accept), so what the firewall refuses never reaches it. It marks a
//! packet going from a WAN to a LAN with [`MARK_FROM_WAN`], and caps and then counts an upload
//! by the hardware address it came from. `table netdev openfeo_traffic` has one chain on every
//! LAN bridge's way out, where a marked packet (a download) is capped and then counted by the
//! hardware address it is going to. Capped first and counted after: the count is what got
//! through. A cap is a named limit reached through a map from hardware address to limit, since
//! libnftables' JSON reads no statement given with a set element (ADR-0028).
//!
//! The tables are replaced only when their own definition changes, and never hold a cap when
//! they are made: the applier adds the caps in the same batch ([`add_cap`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use openfeo_config::Wan;
use openfeo_world::{MacAddr, World};
use serde_json::{Value, json};

use crate::nft::DesiredNft;
use crate::wan_netdev;

/// The name both traffic tables carry, one in the `inet` family and one in `netdev`.
pub const TRAFFIC_TABLE: &str = "openfeo_traffic";
/// Bit 30 of the packet mark (SPEC §7.4): set on a packet forwarded from a WAN to a LAN, so that
/// the LAN bridge's way out can tell a download. No WAN's mark uses it.
pub const MARK_FROM_WAN: u32 = 0x4000_0000;
/// How many devices each counter set and each map of caps has room for.
pub const DEVICES: u32 = 4096;
/// How long a device's counters are kept after its last packet, in seconds.
pub const DEVICE_TIMEOUT_SECS: u32 = 300;
/// The least a cap's bucket holds, in bytes. A packet larger than the bucket never passes, and
/// the kernel joins segments into packets of up to 64 KiB before it forwards them, so a cap
/// under this is given the burst that makes up the difference: a cap never stops a device.
pub const LEAST_BUCKET: u64 = 65_600;

const INET: &str = "inet";
const NETDEV: &str = "netdev";

/// A device's two caps, in bytes a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cap {
    /// To the device, through the line.
    pub down: u64,
    /// From the device.
    pub up: u64,
}

/// Everything the traffic applier makes true.
#[derive(Debug, Clone, PartialEq)]
pub struct DesiredTraffic {
    /// The batch that makes both tables anew, with no cap in it.
    pub tables: Vec<Value>,
    /// The caps the kernel should hold.
    pub caps: BTreeMap<MacAddr, Cap>,
}

/// The tables and the caps the World calls for. The zones are the firewall's own (`firewall` is
/// what [`crate::nft::nft`] made of the same World), so the two never disagree about which
/// interface is a WAN. A hold calls for a cap while the line's config gives both its speeds.
#[must_use]
pub fn traffic(world: &World, firewall: &DesiredNft) -> DesiredTraffic {
    let caps = line_speeds(world)
        .map(|speeds| {
            world
                .holds
                .iter()
                .map(|(mac, hold)| (*mac, cap_of(hold.percent, speeds)))
                .collect()
        })
        .unwrap_or_default();
    DesiredTraffic {
        tables: sized_tables(&firewall.wan_if, &firewall.lan_if, DEVICES),
        caps,
    }
}

/// The same tables with room for `devices`; [`traffic`] passes [`DEVICES`].
#[must_use]
pub fn sized_tables(
    wan_if: &BTreeSet<String>,
    lan_if: &BTreeSet<String>,
    devices: u32,
) -> Vec<Value> {
    let mut objects = Vec::new();
    for family in [INET, NETDEV] {
        let table = json!({"family": family, "name": TRAFFIC_TABLE});
        objects.push(json!({"add": {"table": table}}));
        objects.push(json!({"delete": {"table": table}}));
        objects.push(json!({"add": {"table": table}}));
        if family == INET {
            objects.push(ifname_set("wan_if", wan_if));
            objects.push(ifname_set("lan_if", lan_if));
            objects.extend(device_sets(INET, "dev_up", "held_up", devices));
            objects.extend(forward_chain());
        } else {
            objects.extend(device_sets(NETDEV, "dev_down", "held_down", devices));
            objects.extend(egress_chain(lan_if));
        }
    }
    objects
}

/// The WAN a throttle is a share of: the one with the IPv4 default route, else the IPv6
/// default, else the configured one of lowest priority; of two that qualify, the lower priority.
/// So a line that is down, redialling or waiting for a lease is still the line.
#[must_use]
pub fn line(world: &World) -> Option<&Wan> {
    let with_default = |v6: bool| {
        world
            .config
            .wans
            .iter()
            .filter(|wan| world.has_default(v6, &wan_netdev(wan)))
            .min_by_key(|wan| wan.priority)
    };
    with_default(false)
        .or_else(|| with_default(true))
        .or_else(|| crate::dns::active_wan(world))
}

/// The line's download and upload in kbit/s, when its config gives both.
#[must_use]
pub fn line_speeds(world: &World) -> Option<(u32, u32)> {
    let shaping = line(world)?.shaping.as_ref()?;
    Some((shaping.download_kbit?, shaping.upload_kbit?))
}

/// `percent` of each of `speeds` (download and upload in kbit/s), in bytes a second: a kilobit a
/// second is 125 bytes a second, and a hundredth of that is 5/4.
#[must_use]
pub fn cap_of(percent: u8, speeds: (u32, u32)) -> Cap {
    let share = |kbit: u32| u64::from(kbit) * u64::from(percent) * 5 / 4;
    Cap {
        down: share(speeds.0),
        up: share(speeds.1),
    }
}

/// The batch that holds `mac` to `cap`: for the download and then the upload, a named limit and
/// the element of the map that reaches it. [`remove_cap`] is its reverse.
#[must_use]
pub fn add_cap(mac: MacAddr, cap: Cap) -> Vec<Value> {
    let mut objects = Vec::new();
    for (family, map, name, rate) in [
        (NETDEV, "held_down", limit_name("down", mac), cap.down),
        (INET, "held_up", limit_name("up", mac), cap.up),
    ] {
        let mut limit = json!({
            "family": family, "table": TRAFFIC_TABLE, "name": name,
            "rate": rate, "per": "second", "rate_unit": "bytes", "inv": true,
        });
        if rate < LEAST_BUCKET {
            limit["burst"] = json!(LEAST_BUCKET - rate);
            limit["burst_unit"] = json!("bytes");
        }
        objects.push(json!({"add": {"limit": limit}}));
        objects.push(json!({"add": {"element": held(family, map, mac, &name)}}));
    }
    objects
}

/// The batch that lets `mac` go: each map element before the limit it reaches, since a limit
/// that an element still names cannot be deleted.
#[must_use]
pub fn remove_cap(mac: MacAddr) -> Vec<Value> {
    let mut objects = Vec::new();
    for (family, map, name) in [
        (NETDEV, "held_down", limit_name("down", mac)),
        (INET, "held_up", limit_name("up", mac)),
    ] {
        objects.push(json!({"delete": {"element": held(family, map, mac, &name)}}));
        objects.push(json!({"delete": {"limit": {
            "family": family, "table": TRAFFIC_TABLE, "name": name,
        }}}));
    }
    objects
}

/// The commands that list the two counter sets, download then upload.
#[must_use]
pub fn list_commands() -> [String; 2] {
    [(NETDEV, "dev_down"), (INET, "dev_up")].map(|(family, set)| {
        json!({"nftables": [{"list": {"set": {
            "family": family, "table": TRAFFIC_TABLE, "name": set,
        }}}]})
        .to_string()
    })
}

/// One element of a counter set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    /// The LAN bridge the device was seen on.
    pub ifname: String,
    /// The device.
    pub mac: MacAddr,
    /// The bytes the kernel has counted for it since its element was made.
    pub bytes: u64,
}

/// What the output of one of [`list_commands`] holds.
///
/// # Errors
///
/// When the output is not JSON at all: libnftables wrote something that is no listing.
pub fn counted_in(output: &str) -> Result<Vec<Counted>, serde_json::Error> {
    serde_json::from_str::<Value>(output).map(|listing| counted(&listing))
}

/// What a listing holds; what cannot be read is left out, and nothing panics.
#[must_use]
pub fn counted(listing: &Value) -> Vec<Counted> {
    let objects = listing.get("nftables").and_then(Value::as_array);
    objects
        .into_iter()
        .flatten()
        .filter_map(|object| object.get("set")?.get("elem")?.as_array())
        .flatten()
        .filter_map(|element| {
            let element = element.get("elem")?;
            let [ifname, mac] = element.get("val")?.get("concat")?.as_array()?.as_slice() else {
                return None;
            };
            Some(Counted {
                ifname: ifname.as_str()?.to_owned(),
                mac: mac.as_str()?.parse().ok()?,
                bytes: element.get("counter")?.get("bytes")?.as_u64()?,
            })
        })
        .collect()
}

// --- the tables' parts -----------------------------------------------------------------------

/// `down_0200000000c1`: a limit's name, from its direction and the device.
fn limit_name(direction: &str, mac: MacAddr) -> String {
    let mut name = format!("{direction}_");
    for byte in mac.0 {
        // Writing into a `String` cannot fail.
        let _ = write!(name, "{byte:02x}");
    }
    name
}

/// The element of `map` that reaches `mac`'s limit.
fn held(family: &str, map: &str, mac: MacAddr, limit: &str) -> Value {
    json!({
        "family": family, "table": TRAFFIC_TABLE, "name": map,
        "elem": [[mac.to_string(), limit]],
    })
}

/// `set <name> { type ifname; elements = { … } }` (`elem` omitted when empty), as the firewall's.
fn ifname_set(name: &str, members: &BTreeSet<String>) -> Value {
    let mut set = json!({"family": INET, "table": TRAFFIC_TABLE, "name": name, "type": "ifname"});
    if !members.is_empty() {
        set["elem"] = json!(members);
    }
    json!({"add": {"set": set}})
}

/// A family's counter set, an element a device's own packets make and its last packet's time
/// lets go, and its map of caps.
fn device_sets(family: &str, counters: &str, caps: &str, devices: u32) -> [Value; 2] {
    [
        json!({"add": {"set": {
            "family": family, "table": TRAFFIC_TABLE, "name": counters,
            "type": ["ifname", "ether_addr"], "size": devices,
            "flags": ["timeout", "dynamic"], "timeout": DEVICE_TIMEOUT_SECS,
            "stmt": [{"counter": null}],
        }}}),
        json!({"add": {"map": {
            "family": family, "table": TRAFFIC_TABLE, "name": caps,
            "type": "ether_addr", "map": "limit", "size": devices,
        }}}),
    ]
}

fn rule(family: &str, chain: &str, expr: Vec<Value>) -> Value {
    let mut rule = json!({"family": family, "table": TRAFFIC_TABLE, "chain": chain});
    rule["expr"] = Value::Array(expr);
    json!({"add": {"rule": rule}})
}

fn meta(key: &str) -> Value {
    json!({"meta": {"key": key}})
}

fn ether(field: &str) -> Value {
    json!({"payload": {"protocol": "ether", "field": field}})
}

fn ifname_in(key: &str, set: &str) -> Value {
    json!({"match": {"op": "==", "left": meta(key), "right": format!("@{set}")}})
}

/// `limit name ether <field> map @<map> drop`, as two statements: a device with no element in
/// the map matches nothing and passes.
fn over_its_cap(field: &str, map: &str) -> [Value; 2] {
    [
        json!({"limit": {"map": {"key": ether(field), "data": format!("@{map}")}}}),
        json!({"drop": null}),
    ]
}

/// `update @<set> { <ifname key> . ether <field> }`: the device's element, made by its first
/// packet and counted by every one.
fn count(ifname_key: &str, field: &str, set: &str) -> Value {
    json!({"set": {
        "op": "update",
        "elem": {"concat": [meta(ifname_key), ether(field)]},
        "set": format!("@{set}"),
    }})
}

/// The chain after the firewall's: the mark on a download, and an upload capped and counted.
fn forward_chain() -> Vec<Value> {
    let up = || {
        vec![
            ifname_in("iifname", "lan_if"),
            ifname_in("oifname", "wan_if"),
        ]
    };
    let [limit, drop] = over_its_cap("saddr", "held_up");
    vec![
        json!({"add": {"chain": {
            "family": INET, "table": TRAFFIC_TABLE, "name": "forward",
            "type": "filter", "hook": "forward", "prio": 10, "policy": "accept",
        }}}),
        rule(
            INET,
            "forward",
            vec![
                ifname_in("iifname", "wan_if"),
                ifname_in("oifname", "lan_if"),
                json!({"mangle": {
                    "key": meta("mark"),
                    "value": {"|": [meta("mark"), MARK_FROM_WAN]},
                }}),
            ],
        ),
        rule(INET, "forward", [up(), vec![limit, drop]].concat()),
        rule(
            INET,
            "forward",
            [up(), vec![count("iifname", "saddr", "dev_up")]].concat(),
        ),
    ]
}

/// One chain on every LAN bridge's way out, left out when there is no LAN: a download capped
/// and counted. At this hook the interface a packet came in by matches nothing and a route
/// lookup is refused (ADR-0028), hence the mark.
fn egress_chain(lan_if: &BTreeSet<String>) -> Vec<Value> {
    let bridges: Vec<&String> = lan_if.iter().collect();
    let dev = match bridges.as_slice() {
        [] => return Vec::new(),
        [one] => json!(one),
        several => json!(several),
    };
    let marked = || {
        json!({"match": {
            "op": "==",
            "left": {"&": [meta("mark"), MARK_FROM_WAN]},
            "right": MARK_FROM_WAN,
        }})
    };
    let [limit, drop] = over_its_cap("daddr", "held_down");
    vec![
        json!({"add": {"chain": {
            "family": NETDEV, "table": TRAFFIC_TABLE, "name": "lan_out",
            "type": "filter", "hook": "egress", "dev": dev, "prio": 0, "policy": "accept",
        }}}),
        rule(NETDEV, "lan_out", vec![marked(), limit, drop]),
        rule(
            NETDEV,
            "lan_out",
            vec![marked(), count("oifname", "daddr", "dev_down")],
        ),
    ]
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use openfeo_config::{Config, Shaping};
    use openfeo_world::{HoldFact, KernelRoute};
    use serde_json::json;

    use super::*;
    use crate::fixtures::{VM_PPPOE, VM_VLANS, pppoe_world, static_world, vlans_world};
    use crate::nft::nft;

    pub(crate) const DEVICE: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xc1]);

    fn config(world: &mut World) -> &mut Config {
        Arc::make_mut(&mut world.config)
    }

    /// `world` with its first WAN's line said to carry `down` and `up`.
    pub(crate) fn with_speeds(mut world: World, down: Option<u32>, up: Option<u32>) -> World {
        config(&mut world).wans[0].shaping = Some(Shaping {
            download_kbit: down,
            upload_kbit: up,
        });
        world
    }

    pub(crate) fn held(mut world: World, percent: u8) -> World {
        world.holds = Arc::new(BTreeMap::from([(
            DEVICE,
            HoldFact {
                percent,
                ends_boot_ms: None,
            },
        )]));
        world
    }

    pub(crate) fn default_through(world: &mut World, v6: bool, ifname: &str) {
        let mut routes = (*world.routes).clone();
        routes.insert(KernelRoute {
            v6,
            ifname: ifname.to_owned(),
            dst: None,
        });
        world.routes = Arc::new(routes);
    }

    /// The static world with a second WAN, `wan1` on `p1`, of a higher priority number.
    pub(crate) fn two_wans() -> World {
        let mut world = static_world();
        let mut second = world.config.wans[0].clone();
        second.name = "wan1".to_owned();
        second.port = "p1".to_owned();
        second.priority = world.config.wans[0].priority + 10;
        config(&mut world).wans.push(second);
        world
    }

    #[test]
    fn a_listing_is_read_from_the_text_libnftables_writes() {
        let text = r#"{"nftables":[{"metainfo":{"json_schema_version":1}},{"set":{"family":"netdev","name":"dev_down","table":"openfeo_traffic","type":["ifname","ether_addr"],"elem":[{"elem":{"val":{"concat":["br-lan0","02:00:00:00:00:c1"]},"timeout":300,"expires":299,"counter":{"packets":3,"bytes":4284}}}]}}]}"#;
        assert_eq!(
            counted_in(text).unwrap(),
            [Counted {
                ifname: "br-lan0".to_owned(),
                mac: DEVICE,
                bytes: 4284
            }]
        );
        assert_eq!(counted_in(r#"{"nftables":[]}"#).unwrap(), []);
        assert!(counted_in("").is_err(), "nothing at all is no listing");
        assert!(counted_in("Error: No such file or directory").is_err());
    }

    fn tables_of(world: &World) -> Vec<Value> {
        traffic(world, &nft(world)).tables
    }

    /// The chains a batch makes, by family and name.
    fn chains(tables: &[Value]) -> Vec<(String, String)> {
        tables
            .iter()
            .filter_map(|object| {
                let chain = &object["add"]["chain"];
                Some((
                    chain["family"].as_str()?.to_owned(),
                    chain["name"].as_str()?.to_owned(),
                ))
            })
            .collect()
    }

    #[test]
    fn tables_for_one_lan() {
        let tables = tables_of(&static_world());
        assert_eq!(
            chains(&tables),
            [
                ("inet".to_owned(), "forward".to_owned()),
                ("netdev".to_owned(), "lan_out".to_owned())
            ]
        );
        insta::assert_yaml_snapshot!(tables);
    }

    #[test]
    fn tables_for_three_lans_and_a_pppoe_wan() {
        let mut world = vlans_world();
        let pppoe = openfeo_config::file::parse(VM_PPPOE).expect("fixture parses");
        config(&mut world).wans[0]
            .kind
            .clone_from(&pppoe.wans[0].kind);
        assert_eq!(
            openfeo_config::file::parse(VM_VLANS)
                .expect("fixture parses")
                .lans
                .len(),
            3
        );
        let tables = tables_of(&world);
        let egress = tables
            .iter()
            .find(|object| object["add"]["chain"]["hook"] == "egress")
            .expect("an egress chain");
        assert_eq!(
            egress["add"]["chain"]["dev"],
            json!(["br-guest", "br-lan0", "br-trusted"])
        );
        let wan_if = tables
            .iter()
            .find(|object| object["add"]["set"]["name"] == "wan_if")
            .expect("the WAN set");
        assert_eq!(wan_if["add"]["set"]["elem"], json!(["ppp-wan0"]));
        insta::assert_yaml_snapshot!(tables);
    }

    #[test]
    fn tables_with_no_lan() {
        let mut world = static_world();
        config(&mut world).lans.clear();
        let tables = tables_of(&world);
        assert_eq!(chains(&tables), [("inet".to_owned(), "forward".to_owned())]);
        let made: Vec<&str> = tables
            .iter()
            .filter_map(|object| object["add"]["table"]["family"].as_str())
            .collect();
        assert_eq!(made, ["inet", "inet", "netdev", "netdev"]);
        insta::assert_yaml_snapshot!(tables);
    }

    #[test]
    fn the_tables_have_room_for_the_devices_asked_for() {
        let firewall = nft(&static_world());
        let sizes = |devices| -> Vec<u64> {
            sized_tables(&firewall.wan_if, &firewall.lan_if, devices)
                .iter()
                .filter_map(|object| object["add"]["set"]["size"].as_u64())
                .collect()
        };
        assert_eq!(sizes(DEVICES), [4096, 4096]);
        assert_eq!(sizes(2), [2, 2]);
        assert_eq!(
            sized_tables(&firewall.wan_if, &firewall.lan_if, DEVICES),
            tables_of(&static_world())
        );
    }

    #[test]
    fn a_cap_is_a_share_of_each_direction() {
        assert_eq!(
            cap_of(25, (900_000, 110_000)),
            Cap {
                down: 28_125_000,
                up: 3_437_500
            }
        );
        assert_eq!(cap_of(1, (64, 64)), Cap { down: 80, up: 80 });
        // The largest the config and the API allow, which a 32-bit count of bytes could not hold.
        assert_eq!(
            cap_of(99, (100_000_000, 100_000_000)),
            Cap {
                down: 12_375_000_000,
                up: 12_375_000_000
            }
        );
    }

    #[test]
    fn a_small_cap_is_given_a_bucket_that_holds_a_joined_packet() {
        let small = add_cap(DEVICE, Cap { down: 80, up: 80 });
        for limit in [&small[0], &small[2]] {
            assert_eq!(limit["add"]["limit"]["rate"], 80);
            assert_eq!(limit["add"]["limit"]["burst"], 65_520);
            assert_eq!(limit["add"]["limit"]["burst_unit"], "bytes");
        }
        let large = add_cap(
            DEVICE,
            Cap {
                down: 28_125_000,
                up: LEAST_BUCKET,
            },
        );
        for limit in [&large[0], &large[2]] {
            assert!(limit["add"]["limit"].get("burst").is_none(), "{limit}");
            assert!(limit["add"]["limit"].get("burst_unit").is_none(), "{limit}");
        }
    }

    #[test]
    fn a_cap_is_two_limits_and_two_elements_and_goes_in_reverse() {
        let cap = Cap {
            down: 28_125_000,
            up: 3_437_500,
        };
        assert_eq!(
            add_cap(DEVICE, cap),
            [
                json!({"add": {"limit": {"family": "netdev", "table": "openfeo_traffic",
                    "name": "down_0200000000c1", "rate": 28_125_000, "per": "second",
                    "rate_unit": "bytes", "inv": true}}}),
                json!({"add": {"element": {"family": "netdev", "table": "openfeo_traffic",
                    "name": "held_down", "elem": [["02:00:00:00:00:c1", "down_0200000000c1"]]}}}),
                json!({"add": {"limit": {"family": "inet", "table": "openfeo_traffic",
                    "name": "up_0200000000c1", "rate": 3_437_500, "per": "second",
                    "rate_unit": "bytes", "inv": true}}}),
                json!({"add": {"element": {"family": "inet", "table": "openfeo_traffic",
                    "name": "held_up", "elem": [["02:00:00:00:00:c1", "up_0200000000c1"]]}}}),
            ]
        );
        assert_eq!(
            remove_cap(DEVICE),
            [
                json!({"delete": {"element": {"family": "netdev", "table": "openfeo_traffic",
                    "name": "held_down", "elem": [["02:00:00:00:00:c1", "down_0200000000c1"]]}}}),
                json!({"delete": {"limit": {"family": "netdev", "table": "openfeo_traffic",
                    "name": "down_0200000000c1"}}}),
                json!({"delete": {"element": {"family": "inet", "table": "openfeo_traffic",
                    "name": "held_up", "elem": [["02:00:00:00:00:c1", "up_0200000000c1"]]}}}),
                json!({"delete": {"limit": {"family": "inet", "table": "openfeo_traffic",
                    "name": "up_0200000000c1"}}}),
            ]
        );
    }

    #[test]
    fn a_hold_calls_for_its_cap() {
        let world = held(
            with_speeds(static_world(), Some(900_000), Some(110_000)),
            25,
        );
        let desired = traffic(&world, &nft(&world));
        assert_eq!(
            desired.caps,
            BTreeMap::from([(
                DEVICE,
                Cap {
                    down: 28_125_000,
                    up: 3_437_500
                }
            )])
        );
        // The caps ride beside the tables, never inside them: a table made anew holds none.
        assert_eq!(desired.tables, tables_of(&static_world()));
        assert_eq!(line_speeds(&world), Some((900_000, 110_000)));
    }

    #[test]
    fn a_hold_whose_line_lacks_a_speed_calls_for_none() {
        for (down, up) in [(None, Some(110_000)), (Some(900_000), None), (None, None)] {
            let world = held(with_speeds(static_world(), down, up), 25);
            assert_eq!(line_speeds(&world), None);
            assert!(traffic(&world, &nft(&world)).caps.is_empty());
        }
        let unsaid = held(static_world(), 25);
        assert_eq!(line_speeds(&unsaid), None);
        assert!(traffic(&unsaid, &nft(&unsaid)).caps.is_empty());
    }

    #[test]
    fn with_no_wan_no_cap() {
        let mut world = held(
            with_speeds(static_world(), Some(900_000), Some(110_000)),
            25,
        );
        config(&mut world).wans.clear();
        assert!(line(&world).is_none());
        assert_eq!(line_speeds(&world), None);
        assert!(traffic(&world, &nft(&world)).caps.is_empty());
    }

    #[test]
    fn the_line_is_the_wan_with_the_ipv4_default() {
        let mut world = two_wans();
        default_through(&mut world, true, "p0");
        default_through(&mut world, false, "p1");
        assert_eq!(line(&world).map(|wan| wan.name.as_str()), Some("wan1"));

        let pppoe = pppoe_world();
        assert_eq!(line(&pppoe).map(|wan| wan.name.as_str()), Some("wan0"));
    }

    #[test]
    fn else_the_one_with_the_ipv6_default() {
        let mut world = two_wans();
        default_through(&mut world, true, "p1");
        assert_eq!(line(&world).map(|wan| wan.name.as_str()), Some("wan1"));
    }

    #[test]
    fn else_the_configured_one_of_lowest_priority() {
        let mut world = two_wans();
        assert!(world.routes.is_empty());
        assert_eq!(line(&world).map(|wan| wan.name.as_str()), Some("wan0"));
        config(&mut world).wans[0].priority = 99;
        assert_eq!(line(&world).map(|wan| wan.name.as_str()), Some("wan1"));

        // A line that is down is still the line, and its caps stay in the kernel.
        let down = held(
            with_speeds(static_world(), Some(900_000), Some(110_000)),
            50,
        );
        assert!(down.routes.is_empty());
        assert_eq!(traffic(&down, &nft(&down)).caps.len(), 1);
    }

    #[test]
    fn of_two_with_a_default_the_lower_priority() {
        let mut world = two_wans();
        default_through(&mut world, false, "p0");
        default_through(&mut world, false, "p1");
        assert_eq!(line(&world).map(|wan| wan.name.as_str()), Some("wan0"));
        config(&mut world).wans[0].priority = 99;
        assert_eq!(line(&world).map(|wan| wan.name.as_str()), Some("wan1"));
    }

    #[test]
    fn the_listing_commands_name_the_two_counter_sets() {
        let [down, up] = list_commands();
        assert_eq!(
            serde_json::from_str::<Value>(&down).expect("JSON"),
            json!({"nftables": [{"list": {"set": {"family": "netdev",
                "table": "openfeo_traffic", "name": "dev_down"}}}]})
        );
        assert_eq!(
            serde_json::from_str::<Value>(&up).expect("JSON"),
            json!({"nftables": [{"list": {"set": {"family": "inet",
                "table": "openfeo_traffic", "name": "dev_up"}}}]})
        );
    }

    /// A listing as libnftables writes one.
    const LISTING: &str = r#"{"nftables":[{"metainfo":{"version":"1.1.7","release_name":"x","json_schema_version":1}},{"set":{"family":"netdev","name":"dev_down","table":"openfeo_traffic","type":["ifname","ether_addr"],"handle":2,"size":4096,"flags":["timeout","dynamic"],"timeout":300,"elem":[{"elem":{"val":{"concat":["br-lan0","02:00:00:00:00:c1"]},"timeout":300,"expires":298,"counter":{"packets":3,"bytes":4096}}}],"stmt":[{"counter":null}]}}]}"#;

    #[test]
    fn a_listing_is_read() {
        let listing: Value = serde_json::from_str(LISTING).expect("JSON");
        assert_eq!(
            counted(&listing),
            [Counted {
                ifname: "br-lan0".to_owned(),
                mac: DEVICE,
                bytes: 4096
            }]
        );
    }

    #[test]
    fn a_listing_with_no_elements_or_no_set_is_empty() {
        for listing in [
            json!({"nftables": [{"metainfo": {"version": "1.1.7"}},
                {"set": {"family": "inet", "name": "dev_up", "table": "openfeo_traffic"}}]}),
            json!({"nftables": [{"metainfo": {"version": "1.1.7"}}]}),
            json!({"nftables": []}),
            json!({}),
            json!(null),
            json!([1, 2, 3]),
            json!({"nftables": {"set": {"elem": 7}}}),
        ] {
            assert_eq!(counted(&listing), [], "{listing}");
        }
    }

    #[test]
    fn what_cannot_be_read_is_left_out() {
        let element =
            |val: Value, counter: Value| json!({"elem": {"val": val, "counter": counter}});
        let good = json!({"concat": ["br-lan0", "02:00:00:00:00:c2"]});
        let listing = json!({"nftables": [{"set": {"elem": [
            element(json!("02:00:00:00:00:c1"), json!({"packets": 1, "bytes": 1})),
            element(json!({"concat": ["br-lan0", "not-an-address"]}), json!({"bytes": 2})),
            element(json!({"concat": ["br-lan0"]}), json!({"bytes": 3})),
            element(json!({"concat": [7, "02:00:00:00:00:c1"]}), json!({"bytes": 4})),
            element(good.clone(), json!({"packets": 5})),
            element(good.clone(), json!({"bytes": -6})),
            element(good.clone(), json!({"bytes": "7"})),
            json!({"elem": {"val": good}}),
            json!("br-lan0"),
            element(good, json!({"packets": 9, "bytes": 9})),
        ]}}]});
        assert_eq!(
            counted(&listing),
            [Counted {
                ifname: "br-lan0".to_owned(),
                mac: MacAddr([0x02, 0, 0, 0, 0, 0xc2]),
                bytes: 9
            }]
        );
    }
}
