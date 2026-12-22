// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The World (SPEC §6.2): one immutable snapshot of config plus facts with a generation number,
//! and the pure logic around it: sticky port naming (§7.1), interface rename planning, and the
//! health report PID 1's heartbeat is gated on (§5.3). No tokio, no libc, no clocks: everything
//! here is unit-testable without a kernel (SPEC §13). The runtime around it lives in
//! `openfeo-runtime` (ADR-0009).

#![forbid(unsafe_code)]

pub mod dhcp4;
pub mod dhcp6;
pub mod event;
pub mod health;
pub mod holds;
pub mod ipv6;
pub mod leases;
pub mod mac;
pub mod pending;
pub mod portmap;
pub mod pppoe;
pub mod rename;
pub mod time;
pub mod world;

pub use dhcp4::Dhcp4Fact;
pub use dhcp6::{Deprecated, Lifetimed, WanDhcp6Fact};
pub use event::{Event, EventDraft};
pub use holds::{HoldFact, TrafficApplied};
pub use ipv6::{KernelRoute, Preference, WanIpv6Fact};
pub use leases::LeaseFact;
pub use mac::MacAddr;
pub use pending::{Effect, EffectKind, PendingFact};
pub use pppoe::{PppIpv4, PppIpv6, PppoeFact};
pub use time::TimeFact;
pub use world::{AddrFact, LinkFact, WanPhase, WanStatusFact, World};
