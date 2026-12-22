// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The lab's paced transfers (SPEC §7.5): `harness/fixtures/traffic.py` as the ISP side's end
//! and as a LAN host's, so that a scenario has something for the router to count and to hold.
//! A transfer is offered at a pace and counted by whichever end receives it, a second at a
//! time; nothing runs flat out, so one that is held shows the router's rate and one that is
//! not shows the pace it was offered at.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use serde::Deserialize;

use crate::daemons::Daemon;
use crate::lines::{Cursor, Regex};
use crate::netns::NetNs;

/// How long a server may take to listen, and a transfer to report beyond its own seconds.
const GRACE: Duration = Duration::from_secs(20);

fn script(ns: &NetNs, words: &[&str]) -> Result<std::process::Command> {
    let script = crate::lab::workspace_root().join("harness/fixtures/traffic.py");
    let mut cmd = ns.command("python3")?;
    cmd.args(["-I", "-u"]).arg(&script).args(words);
    Ok(cmd)
}

fn regex(pattern: &str) -> Result<Regex> {
    Regex::new(pattern).with_context(|| format!("the pattern {pattern:?}"))
}

/// The ISP side's end: `traffic.py serve` in `ns`, on every address, IPv4 and IPv6, and
/// listening before this returns.
///
/// # Errors
///
/// When python3 cannot be spawned or the server does not say it is listening.
pub fn serve(ns: &NetNs, port: u16) -> Result<Daemon> {
    let server = Daemon::spawn(
        &format!("traffic-{}-{port}", ns.name),
        script(ns, &["serve", &port.to_string()])?,
    )?;
    server
        .log
        .wait_for(&mut Cursor::default(), &regex(r"^serving on \d+$")?, GRACE)
        .with_context(|| format!("{} did not start: {:?}", server.name, server.log.tail(5)))?;
    Ok(server)
}

/// A transfer under way.
#[derive(Debug)]
pub struct Flow {
    run: Daemon,
    started: Instant,
    secs: u32,
}

/// What the receiving end counted in each whole second.
#[derive(Debug, Clone, Deserialize)]
pub struct Measured {
    /// Bytes, one number for each second of the transfer.
    pub per_sec: Vec<u64>,
    /// Their sum.
    pub total: u64,
}

fn flow(ns: &NetNs, mode: &str, target: SocketAddr, mbit: u32, secs: u32) -> Result<Flow> {
    let bits = u64::from(mbit) * 1_000_000;
    let run = Daemon::spawn(
        &format!("{mode}-{}-{target}", ns.name),
        script(
            ns,
            &[
                mode,
                &target.ip().to_string(),
                &target.port().to_string(),
                &bits.to_string(),
                &secs.to_string(),
            ],
        )?,
    )?;
    Ok(Flow {
        run,
        started: Instant::now(),
        secs,
    })
}

/// A paced transfer from `target` to a host in `ns`, offered at `mbit` for `secs`.
///
/// # Errors
///
/// When python3 cannot be spawned.
pub fn pull(ns: &NetNs, target: SocketAddr, mbit: u32, secs: u32) -> Result<Flow> {
    flow(ns, "pull", target, mbit, secs)
}

/// A paced transfer to `target` from a host in `ns`, offered at `mbit` for `secs`.
///
/// # Errors
///
/// When python3 cannot be spawned.
pub fn push(ns: &NetNs, target: SocketAddr, mbit: u32, secs: u32) -> Result<Flow> {
    flow(ns, "push", target, mbit, secs)
}

impl Flow {
    /// Wait for the transfer to end: what the receiving end counted.
    ///
    /// # Errors
    ///
    /// When it ends without saying, or says nothing within its seconds and a margin.
    pub fn finish(mut self) -> Result<Measured> {
        let whole = Duration::from_secs(u64::from(self.secs)) + GRACE;
        let left = whole.saturating_sub(self.started.elapsed());
        let said = regex(r#"^\{"per_sec": "#)?;
        let deadline = Instant::now() + left;
        loop {
            let step =
                Duration::from_millis(200).min(deadline.saturating_duration_since(Instant::now()));
            if let Ok(found) = self.run.log.wait_for(&mut Cursor::default(), &said, step) {
                return serde_json::from_str(&found.line)
                    .with_context(|| format!("{}: {:?}", self.run.name, found.line));
            }
            let gone = !self.run.is_running();
            if gone || Instant::now() >= deadline {
                // One more look: its last line may have been written as it went.
                if let Ok(found) =
                    self.run
                        .log
                        .wait_for(&mut Cursor::default(), &said, Duration::from_millis(500))
                {
                    return serde_json::from_str(&found.line)
                        .with_context(|| format!("{}: {:?}", self.run.name, found.line));
                }
                bail!(
                    "{} counted nothing ({}); it said {:?}",
                    self.run.name,
                    if gone {
                        "it ended"
                    } else {
                        "it is still running"
                    },
                    self.run.log.tail(5)
                );
            }
        }
    }
}

impl Measured {
    /// Mbit/s over the whole seconds after the first `skip`.
    #[must_use]
    pub fn mbit_after(&self, skip: usize) -> f64 {
        let rest = self.per_sec.get(skip..).unwrap_or_default();
        if rest.is_empty() {
            return 0.0;
        }
        let bytes: u64 = rest.iter().sum();
        #[allow(clippy::cast_precision_loss)]
        let mean = bytes as f64 / rest.len() as f64;
        mean * 8.0 / 1_000_000.0
    }
}

/// The hardware address of `ifname` in `ns`, as the router will say it (lower case).
///
/// # Errors
///
/// When `ip` fails or shows no such address.
pub fn mac_of(ns: &NetNs, ifname: &str) -> Result<String> {
    let shown = ns.ip(&["-o", "link", "show", "dev", ifname])?;
    let mut words = shown.split_whitespace();
    words
        .by_ref()
        .find(|word| *word == "link/ether")
        .and_then(|_| words.next())
        .map(str::to_ascii_lowercase)
        .with_context(|| format!("no hardware address for {ifname} in {shown:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rate_is_over_the_seconds_after_those_skipped() {
        let measured = Measured {
            per_sec: vec![9_000_000, 9_000_000, 1_250_000, 1_250_000],
            total: 20_500_000,
        };
        assert!((measured.mbit_after(2) - 10.0).abs() < 1e-9);
        assert!((measured.mbit_after(4) - 0.0).abs() < 1e-9);
        assert!((measured.mbit_after(9) - 0.0).abs() < 1e-9);
    }

    #[test]
    fn what_the_script_prints_is_read() {
        let measured: Measured =
            serde_json::from_str(r#"{"per_sec": [10, 20, 30], "total": 60}"#).unwrap();
        assert_eq!(measured.per_sec, [10, 20, 30]);
        assert_eq!(measured.total, 60);
    }
}
