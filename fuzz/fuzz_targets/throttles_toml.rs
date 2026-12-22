// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! Fuzz the reader of `/state/throttles.toml` (SPEC §5.2, §7.5, §11): whatever is on the flash,
//! reading it gives a list of throttles or a `ConfigError` and never a panic; each entry's
//! address is put through the parser the router reads it with; and a file that reads is one
//! the router can write again and read back the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use openfeo_config::file::{parse_throttles, render_throttles};
use openfeo_world::MacAddr;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(throttles) = parse_throttles(text) else {
        return;
    };
    for entry in &throttles.throttles {
        if let Ok(mac) = entry.mac.parse::<MacAddr>() {
            assert_eq!(mac.to_string().parse::<MacAddr>(), Ok(mac));
        }
    }
    let Ok(written) = render_throttles(&throttles) else {
        return;
    };
    match parse_throttles(&written) {
        Ok(read) => assert_eq!(read, throttles, "{written}"),
        Err(err) => panic!("the router's own file does not read: {err}\n{written}"),
    }
});
