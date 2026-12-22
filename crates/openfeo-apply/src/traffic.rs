// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The traffic applier (SPEC §7.5, ADR-0028): keeps the kernel's two `openfeo_traffic` tables
//! and the caps in them as the World calls for.
//!
//! The tables are made anew only when their own definition differs from the one this process
//! last applied, and every cap goes back in with them in the same batch, so there is no moment
//! with tables and no caps. Otherwise a pass touches only the devices whose cap came, went or
//! changed: every other cap, and every counter, is left as it is. A new firewall is no business
//! of this applier's: its table is another one.
//!
//! A batch is all or nothing to the kernel, so a refused one changed nothing there. But it
//! was refused because the kernel does not hold what this applier thought it did (a lift from
//! tables that something else took away would be refused for ever), so the applier forgets
//! what it thought, and the next pass makes the tables anew with every cap that is wanted
//! then.

use std::collections::{BTreeMap, BTreeSet};

use openfeo_nft::Nft;
use openfeo_reconcile::traffic::{Cap, DesiredTraffic, add_cap, remove_cap};
use openfeo_world::MacAddr;
use serde_json::Value;

use crate::{ApplyError, Report};

/// Makes the kernel's two traffic tables and its caps match [`DesiredTraffic`].
#[derive(Debug)]
pub struct TrafficApplier {
    nft: Nft,
    known: Known,
}

/// What this process believes the kernel holds, by its own doing.
#[derive(Debug, Default)]
struct Known {
    /// The tables last applied; `None` until a pass succeeds, and again after one is refused.
    tables: Option<Vec<Value>>,
    /// The caps in them.
    held: BTreeMap<MacAddr, Cap>,
}

impl Known {
    /// The batch that takes the kernel from this to `desired`, or `None`.
    fn batch(&self, desired: &DesiredTraffic) -> Option<Vec<Value>> {
        batch(self.tables.as_deref(), &self.held, desired)
    }

    /// Whether that batch makes the tables anew.
    fn anew(&self, desired: &DesiredTraffic) -> bool {
        self.tables.as_deref() != Some(desired.tables.as_slice())
    }

    /// What a batch towards `desired` left known: `desired` itself when it was applied, and
    /// nothing when it was refused.
    fn settle(&mut self, desired: &DesiredTraffic, applied: bool) {
        if applied {
            if self.anew(desired) {
                self.tables = Some(desired.tables.clone());
            }
            self.held.clone_from(&desired.caps);
        } else {
            *self = Known::default();
        }
    }
}

impl TrafficApplier {
    /// An applier over one libnftables context; nothing applied yet.
    #[must_use]
    pub fn new(nft: Nft) -> Self {
        TrafficApplier {
            nft,
            known: Known::default(),
        }
    }

    /// One pass. New tables go in with every cap, as one batch. Otherwise only the devices
    /// whose cap came, went or changed are touched, as one batch; nothing to do is no call.
    /// `ops` is 1 for new tables, else the devices touched.
    ///
    /// # Errors
    ///
    /// [`ApplyError::Nft`] with libnftables' error text when the batch is refused. Nothing of a
    /// refused batch is applied; the next pass makes the tables anew, with every cap.
    pub fn apply(&mut self, desired: &DesiredTraffic) -> Result<Report, ApplyError> {
        let Some(batch) = self.known.batch(desired) else {
            return Ok(Report { ops: 0 });
        };
        let anew = self.known.anew(desired);
        let ops = if anew {
            1
        } else {
            touched(&self.known.held, &desired.caps)
        };
        let outcome = self.nft.apply(&batch);
        self.known.settle(desired, outcome.is_ok());
        match outcome {
            Ok(()) => {
                let held = desired.caps.len();
                if anew {
                    tracing::info!("traffic: tables applied, {held} held");
                } else {
                    tracing::info!("traffic: {held} held");
                }
                Ok(Report { ops })
            }
            Err(err) => {
                let message = err.to_string();
                tracing::warn!("traffic: refused: {message}");
                Err(ApplyError::Nft(message))
            }
        }
    }
}

/// The batch that takes the kernel from `tables` and `held` to `desired`, or `None`. Tables
/// that differ from `desired`'s (or none yet) are made anew with every cap; tables made anew
/// hold none, so `held` is not looked at then.
fn batch(
    tables: Option<&[Value]>,
    held: &BTreeMap<MacAddr, Cap>,
    desired: &DesiredTraffic,
) -> Option<Vec<Value>> {
    if tables != Some(desired.tables.as_slice()) {
        let mut batch = desired.tables.clone();
        for (mac, cap) in &desired.caps {
            batch.extend(add_cap(*mac, *cap));
        }
        return Some(batch);
    }
    let mut batch = Vec::new();
    for mac in changed(held, &desired.caps) {
        if held.contains_key(&mac) {
            batch.extend(remove_cap(mac));
        }
        if let Some(cap) = desired.caps.get(&mac) {
            batch.extend(add_cap(mac, *cap));
        }
    }
    (!batch.is_empty()).then_some(batch)
}

/// The devices whose cap is not the same in `held` and in `wanted`, in order.
fn changed(held: &BTreeMap<MacAddr, Cap>, wanted: &BTreeMap<MacAddr, Cap>) -> BTreeSet<MacAddr> {
    held.keys()
        .chain(wanted.keys())
        .filter(|mac| held.get(mac) != wanted.get(mac))
        .copied()
        .collect()
}

/// How many devices a pass from `held` to `wanted` touches.
fn touched(held: &BTreeMap<MacAddr, Cap>, wanted: &BTreeMap<MacAddr, Cap>) -> usize {
    changed(held, wanted).len()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const A: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xa1]);
    const B: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xb2]);
    const C: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xc3]);

    fn cap(rate: u64) -> Cap {
        Cap {
            down: rate,
            up: rate / 8,
        }
    }

    fn tables(name: &str) -> Vec<Value> {
        vec![
            json!({"add": {"table": {"family": "inet", "name": name}}}),
            json!({"add": {"table": {"family": "netdev", "name": name}}}),
        ]
    }

    fn desired(caps: &[(MacAddr, Cap)]) -> DesiredTraffic {
        DesiredTraffic {
            tables: tables("openfeo_traffic"),
            caps: caps.iter().copied().collect(),
        }
    }

    #[test]
    fn nothing_changed_is_no_batch() {
        let want = desired(&[(A, cap(1000)), (B, cap(2000))]);
        assert_eq!(batch(Some(&want.tables), &want.caps, &want), None);
        let none = desired(&[]);
        assert_eq!(batch(Some(&none.tables), &none.caps, &none), None);
    }

    #[test]
    fn new_tables_carry_every_cap() {
        let want = desired(&[(A, cap(1000)), (B, cap(2000))]);
        let whole = [
            want.tables.clone(),
            add_cap(A, cap(1000)),
            add_cap(B, cap(2000)),
        ]
        .concat();
        // Nothing applied yet: whatever this applier believed it held is not in tables made anew.
        assert_eq!(batch(None, &BTreeMap::new(), &want), Some(whole.clone()));
        // The tables' own definition changed (a LAN was added): made anew, every cap put back,
        // and nothing removed first, since the new tables hold none.
        let before = tables("as-it-was");
        assert_eq!(batch(Some(&before), &want.caps, &want), Some(whole));
        let none = desired(&[]);
        assert_eq!(
            batch(Some(&before), &want.caps, &none),
            Some(none.tables.clone())
        );
    }

    /// A refused batch says the kernel does not hold what this applier thought (a lift from
    /// tables something else took away is refused for ever): what it thought is forgotten, and
    /// the next batch is the tables made anew with every cap that is wanted then.
    #[test]
    fn what_was_known_is_forgotten_when_a_batch_is_refused() {
        let first = desired(&[(A, cap(1000))]);
        let mut known = Known::default();
        known.settle(&first, true);
        let want = desired(&[(B, cap(2000))]);
        assert_eq!(
            known.batch(&want),
            Some([remove_cap(A), add_cap(B, cap(2000))].concat())
        );
        known.settle(&want, false);
        assert_eq!(
            known.batch(&want),
            Some([want.tables.clone(), add_cap(B, cap(2000))].concat())
        );
        // Applied, it is known again: nothing to do, and a lift touches its device alone.
        known.settle(&want, true);
        assert_eq!(known.batch(&want), None);
        assert_eq!(known.batch(&desired(&[])), Some(remove_cap(B)));
    }

    #[test]
    fn a_new_cap_touches_only_its_device() {
        let held = BTreeMap::from([(A, cap(1000))]);
        let want = desired(&[(A, cap(1000)), (B, cap(2000))]);
        assert_eq!(
            batch(Some(&want.tables), &held, &want),
            Some(add_cap(B, cap(2000)))
        );
    }

    #[test]
    fn a_changed_cap_is_removed_and_added_in_one_batch() {
        let held = BTreeMap::from([(A, cap(1000)), (B, cap(2000)), (C, cap(3000))]);
        let want = desired(&[(A, cap(1000)), (B, cap(2500)), (C, cap(3000))]);
        assert_eq!(
            batch(Some(&want.tables), &held, &want),
            Some([remove_cap(B), add_cap(B, cap(2500))].concat())
        );
        // One direction alone is a change too.
        let up_only = Cap { down: 2000, up: 9 };
        let want = desired(&[(A, cap(1000)), (B, up_only), (C, cap(3000))]);
        assert_eq!(
            batch(Some(&want.tables), &held, &want),
            Some([remove_cap(B), add_cap(B, up_only)].concat())
        );
    }

    #[test]
    fn a_lifted_cap_is_removed_and_the_rest_are_left() {
        let held = BTreeMap::from([(A, cap(1000)), (B, cap(2000)), (C, cap(3000))]);
        let want = desired(&[(A, cap(1000)), (C, cap(3000))]);
        assert_eq!(batch(Some(&want.tables), &held, &want), Some(remove_cap(B)));
        let none = desired(&[]);
        assert_eq!(
            batch(Some(&none.tables), &held, &none),
            Some([remove_cap(A), remove_cap(B), remove_cap(C)].concat())
        );
    }

    #[test]
    fn several_changes_ride_in_one_batch_device_by_device() {
        let held = BTreeMap::from([(A, cap(1000)), (B, cap(2000))]);
        let want = desired(&[(B, cap(2500)), (C, cap(3000))]);
        assert_eq!(
            batch(Some(&want.tables), &held, &want),
            Some(
                [
                    remove_cap(A),
                    remove_cap(B),
                    add_cap(B, cap(2500)),
                    add_cap(C, cap(3000))
                ]
                .concat()
            )
        );
        assert_eq!(touched(&held, &want.caps), 3);
        assert_eq!(touched(&held, &held), 0);
    }
}
