// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! Fuzz the reader of a counter set's listing (SPEC §7.5, §11): whatever libnftables hands back
//! for `list set`, reading it never panics, and what is read is a device on an interface that
//! the listing named.

#![no_main]

use libfuzzer_sys::fuzz_target;
use openfeo_reconcile::traffic::{counted, counted_in};

fuzz_target!(|data: &[u8]| {
    // The text as libnftables hands it over: read or refused, never a panic.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = counted_in(text);
    }
    let Ok(listing) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let read = counted(&listing);
    if listing.get("nftables").and_then(|objects| objects.as_array()).is_none() {
        assert!(read.is_empty(), "read {read:?} from a listing with no objects");
    }
    let text = listing.to_string();
    for device in &read {
        // A name is written into JSON escaped, so compare it as JSON writes it.
        let name = serde_json::Value::from(device.ifname.as_str()).to_string();
        assert!(text.contains(&name), "{name} is not in the listing");
    }
});
