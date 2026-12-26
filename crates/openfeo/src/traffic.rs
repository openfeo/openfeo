// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! Who is using the line (SPEC §7.5): every device's totals, made from the kernel's counters.
//!
//! The kernel counts each device's bytes in two sets of the traffic tables, an element a device
//! made by its first packet and let go five minutes after its last. The router lists both once
//! a second and keeps, for each device, the bytes down and up since the router started, which
//! only grow: a counter lower than at the last read started again (its table was replaced, or
//! its element went and came back) and is added on whole. They stay out of the World, as the
//! link counters do: they change with every packet.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use openfeo_api::telemetry::TrafficSource;
use openfeo_config::state::{DeviceTraffic, Traffic};
use openfeo_nft::Nft;
use openfeo_reconcile::bridge_name;
use openfeo_reconcile::traffic::{Counted, counted_in, list_commands};
use openfeo_runtime::clock::boot_ms;
use openfeo_runtime::world::WorldRx;
use openfeo_world::{MacAddr, TrafficApplied};
use tracing::{info, warn};

use crate::api::{Failing, Turn};

/// How long after its counters last moved a device stays listed: the kernel's own five minutes.
pub const FORGET_MS: u64 = 300_000;

/// One device as the tally keeps it.
#[derive(Debug, Default)]
struct Device {
    down: u64,
    up: u64,
    /// When its counters last moved.
    seen_ms: u64,
    /// The bridge they last moved on.
    bridge: String,
}

/// Every device's totals since the router started, made from the kernel's counters.
#[derive(Debug, Default)]
pub struct Tally {
    devices: BTreeMap<MacAddr, Device>,
    /// The kernel's counters at the last read, download then upload, by bridge and address.
    last: [BTreeMap<(String, MacAddr), u64>; 2],
}

impl Tally {
    /// Fold one read in and say every device: those whose counters moved in the last
    /// [`FORGET_MS`] and every one of `held`, in the order of their addresses.
    /// `lans` names each bridge's LAN.
    pub fn fold(
        &mut self,
        now_ms: u64,
        down: &[Counted],
        up: &[Counted],
        lans: &BTreeMap<String, String>,
        held: &BTreeSet<MacAddr>,
    ) -> Vec<DeviceTraffic> {
        // What each device's counters grew by in this read, on each bridge.
        let mut moved: BTreeMap<MacAddr, BTreeMap<&str, u64>> = BTreeMap::new();
        for (way, read) in [down, up].into_iter().enumerate() {
            let mut counters = BTreeMap::new();
            for element in read {
                let key = (element.ifname.clone(), element.mac);
                // No counter at the last read, or a higher one: this one started from nothing.
                let grew = match self.last[way].get(&key) {
                    Some(before) if *before <= element.bytes => element.bytes - before,
                    _ => element.bytes,
                };
                counters.insert(key, element.bytes);
                if grew == 0 {
                    continue;
                }
                let device = self.devices.entry(element.mac).or_default();
                let total = if way == 0 {
                    &mut device.down
                } else {
                    &mut device.up
                };
                *total = total.saturating_add(grew);
                let on = moved.entry(element.mac).or_default();
                let bridge = on.entry(element.ifname.as_str()).or_default();
                *bridge = bridge.saturating_add(grew);
            }
            // An element that is not in this read went: back, it is counted from nothing.
            self.last[way] = counters;
        }
        for (mac, bridges) in moved {
            let Some(device) = self.devices.get_mut(&mac) else {
                continue;
            };
            device.seen_ms = now_ms;
            // On two bridges in one read, it is on the one that carried more; the first by
            // name of two that carried the same, so that the answer does not turn on the
            // order of the kernel's listing.
            let most = bridges
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(a.0)));
            if let Some((bridge, _)) = most {
                bridge.clone_into(&mut device.bridge);
            }
        }
        self.devices.retain(|mac, device| {
            held.contains(mac) || now_ms.saturating_sub(device.seen_ms) < FORGET_MS
        });

        let mut listed: BTreeMap<MacAddr, DeviceTraffic> = held
            .iter()
            .map(|mac| {
                let never_seen = DeviceTraffic {
                    mac: mac.to_string(),
                    ..DeviceTraffic::default()
                };
                (*mac, never_seen)
            })
            .collect();
        for (mac, device) in &self.devices {
            let seen = DeviceTraffic {
                mac: mac.to_string(),
                lan: lans.get(&device.bridge).cloned().unwrap_or_default(),
                down_bytes: device.down,
                up_bytes: device.up,
                seen_monotonic_ms: Some(device.seen_ms),
            };
            listed.insert(*mac, seen);
        }
        listed.into_values().collect()
    }
}

/// The output of the two listings, download then upload, or why there is none.
type Lister = Box<dyn FnMut() -> Result<[String; 2], String> + Send>;

/// The listings and what was made of the ones before: one read at a time has both.
struct Reader {
    list: Lister,
    tally: Tally,
}

impl Reader {
    fn read(
        &mut self,
        now: fn() -> u64,
        lans: &BTreeMap<String, String>,
        held: &BTreeSet<MacAddr>,
    ) -> Result<Traffic, String> {
        let [down, up] = (self.list)()?;
        let down = counted_in(&down).map_err(|err| format!("the download listing: {err}"))?;
        let up = counted_in(&up).map_err(|err| format!("the upload listing: {err}"))?;
        // After the listing: a read that waited on the kernel says when its numbers were true.
        let now_ms = now();
        Ok(Traffic {
            monotonic_ms: now_ms,
            devices: self.tally.fold(now_ms, &down, &up, lans, held),
        })
    }
}

/// The two counter sets listed through a libnftables context of the reader's own, made at the
/// first read.
fn kernel() -> Lister {
    let mut context: Option<Nft> = None;
    Box::new(move || {
        let nft = match &mut context {
            Some(nft) => nft,
            None => context.insert(Nft::new().map_err(|err| err.to_string())?),
        };
        let [down, up] = list_commands();
        let down = nft.run(&down).map_err(|err| err.to_string())?;
        let up = nft.run(&up).map_err(|err| err.to_string())?;
        Ok([down, up])
    })
}

/// What there is to say in the log of a read.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    Failed(String),
    Works(String),
}

/// The line for a read that failed after one that worked, or worked after one that failed:
/// the counters are read every second, and a line for each second would bury the log.
fn said<T>(failing: &Failing, read: &Result<T, String>) -> Option<Said> {
    match (failing.turned(read.is_err())?, read) {
        (Turn::Began, Err(error)) => Some(Said::Failed(format!(
            "traffic: reading the counters failed: {error}"
        ))),
        (Turn::Ended, _) => Some(Said::Works(
            "traffic: reading the counters works again".to_owned(),
        )),
        (Turn::Began, Ok(_)) => None,
    }
}

/// The router's reader: a libnftables context of its own, the tally, and the World for the
/// LANs' names and the holds. The listing runs on a blocking thread.
pub struct RouterTraffic {
    world: WorldRx,
    reader: Arc<Mutex<Reader>>,
    now: fn() -> u64,
    failing: Failing,
}

impl RouterTraffic {
    /// A reader of the kernel's counter sets, stamping each read on the boot clock.
    pub fn new(world: WorldRx) -> Self {
        Self::with(world, kernel(), boot_ms)
    }

    fn with(world: WorldRx, list: Lister, now: fn() -> u64) -> Self {
        let reader = Reader {
            list,
            tally: Tally::default(),
        };
        RouterTraffic {
            world,
            reader: Arc::new(Mutex::new(reader)),
            now,
            failing: Failing::default(),
        }
    }
}

impl TrafficSource for RouterTraffic {
    fn read(&self) -> Pin<Box<dyn Future<Output = Option<Traffic>> + Send + '_>> {
        Box::pin(async move {
            let (lans, held) = {
                let world = self.world.borrow();
                // Before the applier's first pass there are no tables to list, and that is
                // no failure: the read is simply not there yet.
                if world.traffic_applied == TrafficApplied::NotYet {
                    return None;
                }
                let lans: BTreeMap<String, String> = world
                    .config
                    .lans
                    .iter()
                    .map(|lan| (bridge_name(&lan.name), lan.name.clone()))
                    .collect();
                let held: BTreeSet<MacAddr> = world.holds.keys().copied().collect();
                (lans, held)
            };
            let (reader, now) = (self.reader.clone(), self.now);
            let read = tokio::task::spawn_blocking(move || {
                let mut reader = reader.lock().unwrap_or_else(PoisonError::into_inner);
                reader.read(now, &lans, &held)
            })
            .await
            .unwrap_or_else(|err| Err(format!("the reader stopped: {err}")));
            match said(&self.failing, &read) {
                Some(Said::Failed(line)) => warn!("{line}"),
                Some(Said::Works(line)) => info!("{line}"),
                None => {}
            }
            read.ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use openfeo_config::{Config, Lan, PortMap};
    use openfeo_runtime::Publisher;
    use openfeo_world::{HoldFact, World};

    use super::*;

    const A: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xa1]);
    const B: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xb1]);

    fn at(ifname: &str, mac: MacAddr, bytes: u64) -> Counted {
        Counted {
            ifname: ifname.to_owned(),
            mac,
            bytes,
        }
    }

    fn lans() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("br-lan0".to_owned(), "lan0".to_owned()),
            ("br-iot".to_owned(), "iot".to_owned()),
        ])
    }

    fn nobody() -> BTreeSet<MacAddr> {
        BTreeSet::new()
    }

    fn device(mac: MacAddr, lan: &str, down: u64, up: u64, seen: Option<u64>) -> DeviceTraffic {
        DeviceTraffic {
            mac: mac.to_string(),
            lan: lan.to_owned(),
            down_bytes: down,
            up_bytes: up,
            seen_monotonic_ms: seen,
        }
    }

    #[test]
    fn a_device_is_its_bytes_each_way_and_the_lan_of_its_bridge() {
        let mut tally = Tally::default();
        let read = tally.fold(
            1_000,
            &[at("br-iot", B, 70), at("br-lan0", A, 5_000)],
            &[at("br-lan0", A, 300)],
            &lans(),
            &nobody(),
        );
        assert_eq!(
            read,
            [
                device(A, "lan0", 5_000, 300, Some(1_000)),
                device(B, "iot", 70, 0, Some(1_000)),
            ],
            "in the order of their addresses"
        );
        // A read in which nothing moved says the same, and when they last moved.
        let read = tally.fold(
            2_000,
            &[at("br-iot", B, 70), at("br-lan0", A, 5_000)],
            &[at("br-lan0", A, 300)],
            &lans(),
            &nobody(),
        );
        assert_eq!(
            read,
            [
                device(A, "lan0", 5_000, 300, Some(1_000)),
                device(B, "iot", 70, 0, Some(1_000)),
            ]
        );
        // An upload alone moves the device too.
        let read = tally.fold(
            3_000,
            &[at("br-iot", B, 70), at("br-lan0", A, 5_000)],
            &[at("br-lan0", A, 450)],
            &lans(),
            &nobody(),
        );
        assert_eq!(read[0], device(A, "lan0", 5_000, 450, Some(3_000)));
    }

    #[test]
    fn totals_only_grow_across_a_counter_that_started_again() {
        let mut tally = Tally::default();
        let up = [at("br-lan0", A, 300)];
        let mut down = |now, bytes| {
            tally.fold(now, &[at("br-lan0", A, bytes)], &up, &lans(), &nobody())[0].down_bytes
        };
        assert_eq!(down(1_000, 5_000), 5_000);
        assert_eq!(down(2_000, 1_200), 6_200);
        assert_eq!(down(3_000, 1_300), 6_300);
        let read = tally.fold(4_000, &[at("br-lan0", A, 1_300)], &up, &lans(), &nobody());
        assert_eq!(
            read,
            [device(A, "lan0", 6_300, 300, Some(3_000))],
            "the other way's counter did not start again and is counted once"
        );
    }

    #[test]
    fn an_element_that_went_and_came_back_adds_on() {
        let mut tally = Tally::default();
        tally.fold(1_000, &[at("br-lan0", A, 5_000)], &[], &lans(), &nobody());
        let gone = tally.fold(2_000, &[], &[], &lans(), &nobody());
        assert_eq!(gone, [device(A, "lan0", 5_000, 0, Some(1_000))]);
        let back = tally.fold(3_000, &[at("br-lan0", A, 400)], &[], &lans(), &nobody());
        assert_eq!(back, [device(A, "lan0", 5_400, 0, Some(3_000))]);
        // And back with more than it had when it went: all of it is new.
        tally.fold(4_000, &[], &[], &lans(), &nobody());
        let back = tally.fold(5_000, &[at("br-lan0", A, 9_000)], &[], &lans(), &nobody());
        assert_eq!(back, [device(A, "lan0", 14_400, 0, Some(5_000))]);
    }

    #[test]
    fn a_device_on_two_bridges_is_one_device_on_the_lan_it_last_moved_on() {
        let mut tally = Tally::default();
        let read = tally.fold(1_000, &[at("br-lan0", A, 1_000)], &[], &lans(), &nobody());
        assert_eq!(read, [device(A, "lan0", 1_000, 0, Some(1_000))]);
        let read = tally.fold(
            2_000,
            &[at("br-lan0", A, 1_000), at("br-iot", A, 500)],
            &[],
            &lans(),
            &nobody(),
        );
        assert_eq!(read, [device(A, "iot", 1_500, 0, Some(2_000))]);
        let read = tally.fold(
            3_000,
            &[at("br-iot", A, 500), at("br-lan0", A, 1_600)],
            &[],
            &lans(),
            &nobody(),
        );
        assert_eq!(read, [device(A, "lan0", 2_100, 0, Some(3_000))]);
        // Moving on both in one read, it is on the one that carried more, whichever is listed
        // first.
        for down in [
            [at("br-iot", A, 600), at("br-lan0", A, 1_650)],
            [at("br-lan0", A, 1_700), at("br-iot", A, 800)],
        ] {
            let read = tally.fold(4_000, &down, &[], &lans(), &nobody());
            assert_eq!(read[0].lan, "iot", "{down:?}");
        }
    }

    #[test]
    fn a_device_is_forgotten_five_minutes_after_it_last_moved() {
        assert_eq!(FORGET_MS, 300_000);
        let mut tally = Tally::default();
        let down = [at("br-lan0", A, 5_000)];
        tally.fold(1_000, &down, &[], &lans(), &nobody());
        let read = tally.fold(1_000 + 299_999, &down, &[], &lans(), &nobody());
        assert_eq!(read, [device(A, "lan0", 5_000, 0, Some(1_000))]);
        assert_eq!(
            tally.fold(1_000 + 300_000, &down, &[], &lans(), &nobody()),
            []
        );
        assert_eq!(tally.fold(400_000, &[], &[], &lans(), &nobody()), []);
        // Back later, its totals begin again from what the kernel says.
        let read = tally.fold(500_000, &[at("br-lan0", A, 700)], &[], &lans(), &nobody());
        assert_eq!(read, [device(A, "lan0", 700, 0, Some(500_000))]);
    }

    /// The kernel lets an element go five minutes after its last packet, by its own clock: one
    /// that outlives the router's five minutes by a moment and has not moved makes no device.
    #[test]
    fn a_forgotten_device_whose_element_lingers_stays_forgotten() {
        let mut tally = Tally::default();
        let down = [at("br-lan0", A, 5_000)];
        tally.fold(1_000, &down, &[], &lans(), &nobody());
        assert_eq!(tally.fold(301_000, &down, &[], &lans(), &nobody()), []);
        assert_eq!(tally.fold(302_000, &down, &[], &lans(), &nobody()), []);
    }

    #[test]
    fn a_held_device_is_not_forgotten() {
        let mut tally = Tally::default();
        let held = BTreeSet::from([A]);
        tally.fold(1_000, &[at("br-lan0", A, 5_000)], &[], &lans(), &held);
        let read = tally.fold(1_000 + 300_000, &[], &[], &lans(), &held);
        assert_eq!(read, [device(A, "lan0", 5_000, 0, Some(1_000))]);
        let read = tally.fold(86_400_000, &[], &[], &lans(), &held);
        assert_eq!(read, [device(A, "lan0", 5_000, 0, Some(1_000))]);
        // Lifted long after it last moved, it goes at once.
        assert_eq!(tally.fold(86_401_000, &[], &[], &lans(), &nobody()), []);
    }

    #[test]
    fn a_held_device_never_seen_is_listed_with_nothing() {
        let mut tally = Tally::default();
        let held = BTreeSet::from([B]);
        let read = tally.fold(1_000, &[at("br-lan0", A, 10)], &[], &lans(), &held);
        assert_eq!(
            read,
            [
                device(A, "lan0", 10, 0, Some(1_000)),
                device(B, "", 0, 0, None)
            ]
        );
        // Seen at last, it is a device like any other.
        let read = tally.fold(2_000, &[at("br-iot", B, 90)], &[], &lans(), &held);
        assert_eq!(read[1], device(B, "iot", 90, 0, Some(2_000)));
    }

    #[test]
    fn a_bridge_that_is_no_lans_gives_an_empty_lan() {
        let mut tally = Tally::default();
        let read = tally.fold(1_000, &[at("br-gone", A, 10)], &[], &lans(), &nobody());
        assert_eq!(read, [device(A, "", 10, 0, Some(1_000))]);
        // The LAN is named as the config names it at each read.
        let renamed = BTreeMap::from([("br-gone".to_owned(), "guests".to_owned())]);
        let read = tally.fold(2_000, &[at("br-gone", A, 10)], &[], &renamed, &nobody());
        assert_eq!(read, [device(A, "guests", 10, 0, Some(1_000))]);
    }

    // --- the reader -------------------------------------------------------------------------

    /// One counter set's listing as libnftables writes it.
    fn listing(set: &str, elements: &[(&str, MacAddr, u64)]) -> String {
        let elements: Vec<String> = elements
            .iter()
            .map(|(ifname, mac, bytes)| {
                format!(
                    r#"{{"elem":{{"val":{{"concat":["{ifname}","{mac}"]}},"timeout":300,"expires":299,"counter":{{"packets":3,"bytes":{bytes}}}}}}}"#
                )
            })
            .collect();
        format!(
            r#"{{"nftables":[{{"metainfo":{{"json_schema_version":1}}}},{{"set":{{"family":"inet","name":"{set}","table":"openfeo_traffic","type":["ifname","ether_addr"],"elem":[{}]}}}}]}}"#,
            elements.join(",")
        )
    }

    /// A World with one LAN, `lan0`, `B` held, and the traffic tables as `applied`.
    fn world(applied: TrafficApplied) -> (Arc<Publisher>, WorldRx) {
        let config = Config {
            lans: vec![Lan {
                name: "lan0".to_owned(),
                ..Lan::default()
            }],
            ..Config::default()
        };
        let mut world = World::new(config, PortMap::default());
        world.traffic_applied = applied;
        world.holds = Arc::new(BTreeMap::from([(
            B,
            HoldFact {
                percent: 25,
                ends_boot_ms: None,
            },
        )]));
        let (publisher, rx) = Publisher::new(world);
        (Arc::new(publisher), rx)
    }

    #[tokio::test]
    async fn nothing_is_listed_before_the_tables_are_applied() {
        let (publisher, rx) = world(TrafficApplied::NotYet);
        let asked = Arc::new(AtomicUsize::new(0));
        let reader = RouterTraffic::with(
            rx,
            Box::new({
                let asked = asked.clone();
                move || {
                    asked.fetch_add(1, Ordering::Relaxed);
                    Err("No such file or directory".to_owned())
                }
            }),
            || 42_000,
        );
        assert_eq!(reader.read().await, None);
        assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing to list yet");
        // Refused, the tables of before may still be there: the kernel is asked.
        publisher.update(|world| world.traffic_applied = TrafficApplied::Refused);
        assert_eq!(reader.read().await, None);
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_read_is_every_device_and_every_held_one_stamped_after_the_listing() {
        let (_publisher, rx) = world(TrafficApplied::Applied);
        let reader = RouterTraffic::with(
            rx,
            Box::new(|| {
                Ok([
                    listing("dev_down", &[("br-lan0", A, 5_000)]),
                    listing("dev_up", &[("br-lan0", A, 300)]),
                ])
            }),
            || 42_000,
        );
        assert_eq!(
            reader.read().await,
            Some(Traffic {
                monotonic_ms: 42_000,
                devices: vec![
                    device(A, "lan0", 5_000, 300, Some(42_000)),
                    device(B, "", 0, 0, None),
                ],
            })
        );
    }

    #[tokio::test]
    async fn a_listing_that_fails_or_is_no_listing_is_a_failed_read() {
        let (_publisher, rx) = world(TrafficApplied::Applied);
        let answers = Arc::new(std::sync::Mutex::new(vec![
            Ok([listing("dev_down", &[]), listing("dev_up", &[])]),
            Ok([listing("dev_down", &[]), "not a listing".to_owned()]),
            Err("Operation not permitted".to_owned()),
        ]));
        let reader = RouterTraffic::with(
            rx,
            Box::new({
                let answers = answers.clone();
                move || answers.lock().unwrap().pop().unwrap()
            }),
            || 42_000,
        );
        assert_eq!(reader.read().await, None);
        assert_eq!(reader.read().await, None);
        assert_eq!(
            reader.read().await,
            Some(Traffic {
                monotonic_ms: 42_000,
                devices: vec![device(B, "", 0, 0, None)],
            })
        );
    }

    /// The counters are read every second: a failure is one line when it begins and one when
    /// it ends.
    #[test]
    fn a_failing_read_is_said_once_and_its_end_once() {
        let failing = Failing::default();
        let failed: Result<(), String> = Err("Operation not permitted".to_owned());
        assert_eq!(said(&failing, &Ok(())), None);
        assert_eq!(
            said(&failing, &failed),
            Some(Said::Failed(
                "traffic: reading the counters failed: Operation not permitted".to_owned()
            ))
        );
        assert_eq!(said(&failing, &failed), None);
        assert_eq!(
            said(&failing, &Ok(())),
            Some(Said::Works(
                "traffic: reading the counters works again".to_owned()
            ))
        );
        assert_eq!(said(&failing, &Ok(())), None);
    }
}
