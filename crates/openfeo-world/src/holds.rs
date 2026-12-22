// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The facts of per-device throttling (SPEC §7.5): which devices are held to a share of the
//! line, and whether the kernel has the tables and caps that makes true.

/// One device held to a share of the line (SPEC §7.5). The task that owns the holds writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldFact {
    /// 1 to 99.
    pub percent: u8,
    /// When it ends, in milliseconds since the kernel booted; `None` for until it is lifted.
    pub ends_boot_ms: Option<u64>,
}

/// Whether the kernel has the traffic tables and the caps the World calls for. The applier
/// writes it, so that a page hears of a refusal when it happens and not at health's next look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficApplied {
    /// No pass has finished since the router started.
    #[default]
    NotYet,
    /// The last pass left the kernel as the World calls for.
    Applied,
    /// The last pass was refused: what the kernel holds is not known.
    Refused,
}
