# M4 part 4a: who is using the line Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The router counts what each device moves through the internet line and can hold a
device to a share of it; the panel gains the Traffic page, the dashboard says how full the line
is and who the busiest devices are, and the WAN page takes the line's speed.

**Architecture:** Two nftables tables of the router's own, beside the firewall's, count forwarded
bytes per hardware address (uploads at the forward hook, downloads at each LAN bridge's way out,
told by one bit of the packet mark) and drop what is over a device's cap (a named limit reached
through a map). They are generated from the World by a pure reconciler and kept by an applier of
their own that changes one device's cap without touching anything else. A throttle is a fact in
the World, owned by one task that keeps `/state/throttles.toml` and its clock; the line's speed
is config. The counters are read once a second in the telemetry tick, made into totals that only
grow, and sent on a topic; clients work out the rates. The panel's pages are built as Leases
was: what a page works out is a plain function in `model/`, the page joins it to the live store.

**Tech Stack:** Rust (prost, tonic, axum, tokio, serde_json, libnftables through `openfeo-nft`),
protobuf, nftables on Linux 6.18, TypeScript 6, Vue 3.5, vitest 5, Playwright, Python 3 (the
lab's traffic), the QEMU harness.

**Spec:** `docs/superpowers/specs/2026-12-21-m4-part4a-traffic-design.md` (every section; its
"What is left to the builder" is settled here under "Calls made on the design's behalf"). The
milestone's rules are in `docs/superpowers/specs/2026-11-10-m4-api-and-panel-design.md`, how a
page changes config in `2026-11-11-m4-part2-changing-config-design.md`, the dashboard and Leases
in `2026-11-23-m4-part3-remaining-pages-design.md`. The words on the pages are those of the
mockup the maintainer approved; they are written out in Tasks 16 to 18.

## Global Constraints

- Branch `m4-4a`, which already carries the design. Commits are `git commit -s` as the
  repository's identity, subject `<area>: <summary>`, with the trailers
  `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>` and
  `Claude-Session: https://claude.ai/code/session_0116otzWsJaMkBGiFuKrNFDQ`. Nothing is pushed
  and no pull request is opened but on the maintainer's word; the branch is swept before any
  push, and linted with the newest stable Rust as well as the dev host's
  (`RUSTUP_TOOLCHAIN=1.100.0 cargo clippy --workspace --all-targets --all-features -- -D
  warnings`). The local branch `spike/traffic-nft` is read for its rule forms and never pushed
  or merged.
- `clippy -D warnings`, pedantic as warnings. No `unwrap`/`expect` outside tests. `thiserror` in
  libraries. No `std::process::Command` outside `harness/`.
- Only `openfeo-netlink`, `openfeo-nft`, `openfeo-net`, `openfeo-platform` and `openfeo-init`
  call the kernel. `openfeo-world` and `openfeo-reconcile` stay pure. `openfeo-api` does not
  depend on `openfeo-nft`: what it needs comes through a trait that `crates/openfeo` implements.
- Every source file starts with `SPDX-License-Identifier: GPL-2.0-or-later` and
  `Copyright (C) 2026 Andrew Newton`.
- No password, token or hash reaches a log line, an error or a `Debug` output. No field of a new
  message has a name holding `pass`, `token`, `secret`, `hash`, `key`, `psk`, `credential` or
  `cookie` (`crates/openfeo-config/build.rs` reads those as secrets).
- No packet comes to userspace. Counting never costs a packet: a full table of devices, a
  refused batch and a failed read all leave forwarding as it was.
- `web/client` imports no Vue and uses no DOM beyond `fetch` and `WebSocket`; `web/ui` knows
  nothing of the API; `web/panel` reaches protobuf only through `@openfeo/client` and holds no
  CSS beyond page layout. The content security policy allows no inline script, no `style`
  attribute and no `data:` URL, and is not changed: a bar's length is an SVG attribute.
- The design system's copies under `web/ui` (`tokens.json`, `ofo.css`, fonts, logos, `docs/`)
  are not edited. What they lack goes in `web/ui/additions.css` and is said in
  `web/ui/docs/gaps.md`.
- Addresses in tests and fixtures are documentation ranges (RFC 5737, RFC 3849) or the RFC 1918
  ranges the fixtures already use; hardware addresses are locally administered (`02:00:00:…`) or
  QEMU's (`52:54:00:…`).
- A hardware address on the wire and in the file is six pairs of lowercase hex digits joined by
  colons; a call takes either case.
- The numbers. A line's speed is 64 to 100,000,000 kbit/s each way (`LINE_KBIT_MIN`,
  `LINE_KBIT_MAX`). A throttle is 1 to 99 percent and lasts until lifted (`secs = 0`) or at most
  2,592,000 s (`MAX_HOLD_SECS`, 720 hours); the router holds at most 256 (`MAX_HOLDS`). A cap in
  bytes a second is `kbit × percent × 5 / 4`. The tables hold 4096 devices (`DEVICES`), each for
  300 s after its last packet (`DEVICE_TIMEOUT_SECS`); the router forgets a device 300,000 ms
  after its counters last moved (`FORGET_MS`) unless it is held. The mark bit is `0x4000_0000`
  (`MARK_FROM_WAN`). A cap's bucket holds at least 65,600 bytes (`LEAST_BUCKET`). The panel
  offers 10, 25, 50 and 75 percent, hours from 1 to 720, opens at Temporary and 2 hours, and
  lists five busiest devices on the dashboard.
- Rust commands need `OPENFEO_NFT_SRC=$PWD/build/nft/src` and
  `OPENFEO_UAPI_INCLUDE=$PWD/build/kernel/headers/include` (the `make` targets set them). The
  unit gate is `make test`, never `cargo test --workspace` (that runs the QEMU suites). A
  harness scenario is `make test-harness FILTER=<name>`; no source is edited while one runs.
  After Task 2 the kernel is rebuilt (`make kernel`, in the background) before any QEMU
  scenario.
- A snapshot that changes is read before it is taken: no `.snap.new` is left in the tree.

## Review Focus

What the design implies and a person will meet, most likely first. Each has its test in the
task that owns the code.

1. **A device that is on two LANs, or moves.** A laptop that goes from a wired LAN to an access
   point on another, or a hardware address seen on two bridges at once: one row, one total that
   only grows, and the LAN it last moved anything on. Test in Task 10
   (`a_device_on_two_bridges_is_one_device_on_the_lan_it_last_moved_on`).
2. **A clock that is set after a temporary throttle was made.** The router boots at its build's
   date, someone throttles a device for two hours, and SNTP then steps the clock by months; or
   the router restarts before or after that step. The throttle ends two hours after it was made,
   and after a restart is never given more than it was. Tests in Task 8
   (`a_stepped_wall_clock_moves_no_end`, `a_step_is_written_to_the_file`,
   `after_a_restart_what_is_left_is_never_more_than_was_given`).
3. **Two asks at once.** A double click, two tabs, a lift racing a throttle for the same device:
   the last one stands, the file, the World and the kernel agree, and the kernel never holds two
   caps for one device. Tests in Task 5 (`a_changed_cap_is_removed_and_added_in_one_batch`) and
   Task 8 (`asks_are_taken_one_at_a_time_and_the_last_stands`).
4. **A reader that wakes late, and a tab that slept.** The router busy for three seconds, or a
   browser tab hidden for a minute and then sent one push: a rate is over the time that really
   passed, and a total that fell gives no rate and no negative number. Tests in Task 13
   (`a rate is over the time between the two reads`, `a total that fell gives no rate`).
5. **A name or an address that is odd.** A lease whose hostname holds markup, a device with no
   lease at all, a hardware address typed in capitals or with a group bit: the page shows text
   as text and a row with only its MAC, and the call takes either case and refuses a group
   address. Tests in Task 11 (`throttle_device_refuses_what_is_out_of_range`,
   `a_hardware_address_is_taken_in_either_case_and_answered_in_lower`) and Task 16
   (`a device with no lease has its MAC and its LAN`, `a name is shown as text`).

---

## File Structure

| File | Responsibility |
|---|---|
| `SPEC.md`, `docs/adr/0028-…md` (new) | the nine amendments; what the kernel and libnftables allow |
| `kernel/required.config` | `NETFILTER_EGRESS`, `NF_TABLES_NETDEV` |
| `proto/openfeo/v1/{config,state,api}.proto` | `Shaping`, `Throttles`; `Throttle`, `Traffic`, the WAN's line; `TrafficService`, the topic |
| `crates/openfeo-config/src/{validate,file,lib}.rs` | the speeds' range; the throttles file; re-exports |
| `crates/openfeo-world/src/{holds.rs (new),world.rs,health.rs,lib.rs}` | `HoldFact`, `TrafficApplied`, `Subsystem::Traffic` |
| `crates/openfeo-reconcile/src/traffic.rs` (new) | the tables, the line, a cap, the batches, reading a listing |
| `crates/openfeo-reconcile/src/state.rs` | the WAN's line and speeds, the throttles, in `State` |
| `crates/openfeo-apply/src/traffic.rs` (new) | `TrafficApplier`: what batch brings the kernel to the desired |
| `crates/openfeo/src/holds.rs` (new) | the book of holds, its file and clock, the task, its handle |
| `crates/openfeo/src/traffic.rs` (new) | the tally (totals that only grow) and the reader |
| `crates/openfeo/src/{router,api,main}.rs` | the applier in the loop, its outcome as a fact, the wiring |
| `crates/openfeo-api/src/{lib,telemetry,server,envelope,ws,grpc,testing,limits}.rs` | `TrafficSource`, `Throttler`, the calls, the topic |
| `fuzz/fuzz_targets/{throttles_toml,traffic_listing}.rs` (new), `fuzz/Cargo.toml` | the two parsers |
| `harness/fixtures/traffic.py` (new), `harness/src/traffic.rs` (new) | the lab's paced traffic and what it measured |
| `harness/src/{apiclient,nftprobe,lib}.rs`, `harness/tests/{nft,m4}.rs` | the calls from the LAN; the sandbox and QEMU scenarios |
| `web/client/src/{traffic.ts (new),router,socket,messages,index}.ts` | device rates, the three calls, the topic |
| `web/client/itest/traffic.test.ts` (new) | the client against the VM |
| `web/ui/src/components/{OfoMeter.vue (new),OfoChart,OfoSegmented}.vue`, `chart.ts`, `index.ts`, `additions.css`, `docs/gaps.md` | the meter, the chart's rules, a small and a disabled segmented control |
| `web/panel/src/model/{traffic.ts (new),dashboard,wan,changes,format}.ts` | what the pages work out |
| `web/panel/src/pages/{Traffic.vue (new),Dashboard,Wan}.vue` | the pages |
| `web/panel/src/{routes.ts,Shell.vue,live.ts,session.ts,layout.css}`, `test/fake-router.ts` | the address, the nav, the live store, the fake's new calls |
| `web/panel/e2e/traffic.spec.ts` (new) | the browser run |
| `CLAUDE.md`, `docs/progress.md` | the harness notes; the log's entry |

A ledger of what each task found is kept in the session's scratchpad, not in the repository.

---

### Task 1: SPEC amendments and the ADR

**Files:**
- Modify: `SPEC.md`
- Create: `docs/adr/0028-per-device-counting-and-caps-in-nftables.md`

- [ ] **Step 1: Amend SPEC** as the design's "SPEC amendments" lists, in SPEC's own voice and
  with no status words:
  - §4.2: `NETFILTER_EGRESS` and `NF_TABLES_NETDEV` in the required options.
  - §5.2: `/state/throttles.toml` in the list of what `/state` holds.
  - §7.4: bit 30 of the packet mark (`0x40000000`) is the router's, set on a packet forwarded
    from a WAN to a LAN, never saved in a conntrack mark; the per-WAN marks keep clear of it.
  - §7.5: beside `table inet openfeo` the router owns `table inet openfeo_traffic` and
    `table netdev openfeo_traffic`: what is counted (forwarded between a LAN and a WAN, after
    the firewall's verdict, by hardware address), what a cap is (a named limit in bytes a
    second through a map, dropping what is over), and that the two are replaced only when their
    own definition changes. The flowtable's sentence gains that it keeps both true.
  - §7.8: `[wans.shaping]` holds `download_kbit` and `upload_kbit` from M4 part 4a; CAKE and
    its fields join it in M6.
  - §8.2: the example's `[wans.shaping]` gains `download_kbit = 900000`.
  - §8.3: `TrafficService` (`GetTraffic`, `ThrottleDevice`, `LiftThrottle`); the topic
    `traffic`; `State` lists the throttles and marks the line and its speeds.
  - §8.4: Traffic between Leases and Firewall in the navigation; the dashboard's share of the
    line and busiest devices; the WAN page's line speed; a throttle is outside the apply flow.
  - §10: per-device counters are read once a second with the interface counters; "never per
    packet in userspace" stands.
  - §12: the M4 row's part 4 is three slices (4a who is using the line, 4b port health, 4c the
    toolbox and capture); 4a is proven by Playwright: a device pulling through the router is on
    Traffic with its rate, is held to 25% of the line in one click, its rate comes down under
    the cap, and it is let go.

- [ ] **Step 2: Write ADR-0028** (Context, Decision, Consequences) from the design's
  "Constraints" and the spike's commit message (`git log -1 spike/traffic-nft`): at a device's
  way out the incoming interface cannot be matched and a route lookup is refused, so a download
  is told by a mark bit set at the forward hook; libnftables 1.1.7's JSON input drops a statement
  given with a set element without an error, so a cap is a named limit through a map; the tables
  are the router's own because the firewall's is replaced whole; a limit's bucket is a second of
  its rate. Consequences: one mark bit spent, M6's flowtable has to keep both true, the first
  second of a cap carries up to twice it.

- [ ] **Step 3: Run** `make lint` (the docs are swept for SPDX and addresses): pass.

- [ ] **Step 4: Commit** `spec: who is using the line (M4 part 4a), and ADR-0028`.

---

### Task 2: The kernel's two options

**Files:**
- Modify: `kernel/required.config`

- [ ] **Step 1: Add** `CONFIG_NETFILTER_EGRESS=y` and `CONFIG_NF_TABLES_NETDEV=y` beside the
  other netfilter lines, each with the comment the file's lines carry (what needs it).

- [ ] **Step 2: Run** `make test` (the boot-time check in `openfeo-platform` reads this file
  with `include_str!`; a test that lists or counts the options is updated here), then
  `make kernel` in the background. When it ends, `grep -E 'NETFILTER_EGRESS|NF_TABLES_NETDEV'
  build/kernel/out/.config` shows both `=y`.

- [ ] **Step 3: Run** `make test-harness FILTER=boots_and_logs`: the router still boots on the
  new kernel, and its option check passes.

- [ ] **Step 4: Commit** `kernel: the hook at a device's way out, and nftables' netdev family`.

---

### Task 3: The line's speed in the config

**Files:**
- Modify: `proto/openfeo/v1/config.proto`, `crates/openfeo-config/src/{validate,lib}.rs`
- Modify: `crates/openfeo-reconcile/src/effects.rs` (a test only)
- Regenerate: `web/client/src/gen` (`npm run gen` in `web/`)

**Interfaces:**
- Produces: in `config.proto`, the design's `Shaping` exactly, and `Shaping shaping = 9;` in
  `Wan` with the comment "What the line carries (SPEC §7.8); absent when the owner has not said."
  In `validate.rs`: `pub const LINE_KBIT_MIN: u32 = 64;`, `pub const LINE_KBIT_MAX: u32 =
  100_000_000;` and `Code::LineSpeed` (`"line_speed"`). `openfeo_config::Shaping` re-exported
  beside `Ipv6Wan`.

- [ ] **Step 1: Write the failing tests** in `validate.rs` and `file.rs`'s test modules:
  - `a_wan_may_say_what_its_line_carries`: the TOML of the design parses to
    `download_kbit: Some(900000)`, `upload_kbit: Some(110000)` and has no violation; a WAN with
    only `upload_kbit` has none either; one with no `[wans.shaping]` is as before.
  - `a_line_speed_out_of_range_is_said_at_its_own_field`: `download_kbit = 63` gives exactly
    `("wans[0].shaping.download_kbit", Code::LineSpeed)`; `upload_kbit = 100000001` gives
    `("wans[0].shaping.upload_kbit", Code::LineSpeed)`; 64 and 100000000 give none.
  - `an_unknown_key_under_shaping_is_refused`: `link = "ethernet"` under `[wans.shaping]` is a
    parse error (M6's fields are not taken early).
  - in `effects.rs`, `a_line_speed_change_restarts_nothing`: two configs that differ only in
    `shaping` give no effect.

- [ ] **Step 2: Run** `cargo test -p openfeo-config -p openfeo-reconcile line_speed shaping`:
  fail (no such field).

- [ ] **Step 3: Implement**: the message, the field, the check in the WAN loop (the message says
  the range in Mbit/s: "a line's speed is from 0.064 to 100000 Mbit/s"), the re-export.

- [ ] **Step 4: Run** `make test`, `scripts/check-proto.sh`, `make web-lint`: pass.

- [ ] **Step 5: Commit** `config: what the line carries, [wans.shaping]`.

---

### Task 4: The tables, the line and a cap, from the World

**Files:**
- Create: `crates/openfeo-world/src/holds.rs`, `crates/openfeo-reconcile/src/traffic.rs`,
  `fuzz/fuzz_targets/traffic_listing.rs`
- Modify: `crates/openfeo-world/src/{world,health,lib}.rs`,
  `crates/openfeo-reconcile/src/{lib,nft}.rs`, `fuzz/Cargo.toml`, `fuzz/.gitignore`

**Interfaces:**
- Consumes: `openfeo_reconcile::nft::{DesiredNft, nft}` (its `wan_if` and `lan_if`),
  `World::has_default(v6: bool, netdev: &str)`, `crate::{wan_netdev, bridge_name}`,
  `dns::active_wan`.
- Produces, in `openfeo-world`:

```rust
// holds.rs
/// One device held to a share of the line (SPEC §7.5). The task that owns the holds writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldFact {
    /// 1 to 99.
    pub percent: u8,
    /// When it ends, in milliseconds since the kernel booted; `None` for until it is lifted.
    pub ends_boot_ms: Option<u64>,
}
/// Whether the kernel has the traffic tables and the caps the World calls for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficApplied { #[default] NotYet, Applied, Refused }

// world.rs, in `World`
pub holds: Arc<BTreeMap<MacAddr, HoldFact>>,
pub traffic_applied: TrafficApplied,
// health.rs
Subsystem::Traffic        // "traffic"
```

  and in `openfeo-reconcile::traffic`:

```rust
pub const TRAFFIC_TABLE: &str = "openfeo_traffic";
pub const MARK_FROM_WAN: u32 = 0x4000_0000;
pub const DEVICES: u32 = 4096;
pub const DEVICE_TIMEOUT_SECS: u32 = 300;
pub const LEAST_BUCKET: u64 = 65_600;

/// A device's two caps, in bytes a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cap { pub down: u64, pub up: u64 }

#[derive(Debug, Clone, PartialEq)]
pub struct DesiredTraffic {
    /// The batch that makes both tables anew, with no cap in it.
    pub tables: Vec<Value>,
    /// The caps the kernel should hold.
    pub caps: BTreeMap<MacAddr, Cap>,
}
pub fn traffic(world: &World, firewall: &DesiredNft) -> DesiredTraffic;
/// The same tables with room for `devices`; `traffic` passes [`DEVICES`].
pub fn sized_tables(wan_if: &BTreeSet<String>, lan_if: &BTreeSet<String>, devices: u32) -> Vec<Value>;
/// The WAN a throttle is a share of: the one with the IPv4 default route, else the IPv6
/// default, else the configured one of lowest priority; of two that qualify, the lower priority.
pub fn line(world: &World) -> Option<&Wan>;
/// The line's download and upload in kbit/s, when its config gives both.
pub fn line_speeds(world: &World) -> Option<(u32, u32)>;
pub fn cap_of(percent: u8, speeds: (u32, u32)) -> Cap;
/// Two limits and two map elements; then the reverse.
pub fn add_cap(mac: MacAddr, cap: Cap) -> Vec<Value>;
pub fn remove_cap(mac: MacAddr) -> Vec<Value>;
/// The commands that list the two counter sets, download then upload.
pub fn list_commands() -> [String; 2];
/// One element of a counter set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted { pub ifname: String, pub mac: MacAddr, pub bytes: u64 }
/// What a listing holds; what cannot be read is left out, and nothing panics.
pub fn counted(listing: &Value) -> Vec<Counted>;
```

  The rules are the design's ("Counting"), in JSON as the spike wrote them
  (`git show spike/traffic-nft:crates/openfeo-reconcile/src/nft.rs`, `spike_inet_sets`,
  `spike_netdev` and the three forward rules), with these differences: the table names; the
  forward chain is the traffic table's own at priority 10 with policy accept; the two counter
  sets are keyed `ifname . ether_addr` (`update @dev_up { iifname . ether saddr }`,
  `update @dev_down { oifname . ether daddr }`), the two maps stay keyed by `ether_addr`; the
  table carries its own `wan_if` and `lan_if` sets; one egress chain names every bridge
  (`"dev"` a string for one, an array for several) and is left out when there is no LAN. A
  limit is named `down_<12 hex digits>` or `up_<…>`, `"rate_unit": "bytes"`, `"per": "second"`,
  `"inv": true`, and carries `"burst": LEAST_BUCKET - rate, "burst_unit": "bytes"` when its rate
  is under `LEAST_BUCKET`.

- [ ] **Step 1: Add the facts** to `openfeo-world` (both empty and `NotYet` in `World::new`),
  the subsystem's name, and make `nft.rs`'s `zones` reachable if `traffic` needs more than
  `DesiredNft` gives.

- [ ] **Step 2: Write the failing tests** in `traffic.rs` (fixtures from `crate::fixtures`):
  - snapshots `tables_for_one_lan`, `tables_for_three_lans_and_a_pppoe_wan` (the egress chain's
    `dev` is the three bridges; `wan_if` holds `ppp-wan0`) and `tables_with_no_lan` (no egress
    chain, both tables still made).
  - `a_cap_is_a_share_of_each_direction`: 25% of (900000, 110000) is
    `Cap { down: 28_125_000, up: 3_437_500 }`; 1% of (64, 64) is `Cap { down: 80, up: 80 }`.
  - `a_small_cap_is_given_a_bucket_that_holds_a_joined_packet`: `add_cap` of 80 bytes a second
    has `burst: 65_520`; of 28_125_000 has no `burst`.
  - `a_cap_is_two_limits_and_two_elements_and_goes_in_reverse`: `add_cap` is limit, element,
    limit, element (netdev then inet); `remove_cap` deletes each element before its limit.
  - `a_hold_calls_for_its_cap`, `a_hold_whose_line_lacks_a_speed_calls_for_none` (only
    `upload_kbit` set), `with_no_wan_no_cap`.
  - `the_line_is_the_wan_with_the_ipv4_default`, `else_the_one_with_the_ipv6_default`,
    `else_the_configured_one_of_lowest_priority` (no route at all: still a line, still caps),
    `of_two_with_a_default_the_lower_priority`.
  - `a_listing_is_read`: a listing as libnftables writes one
    (`{"nftables":[{"metainfo":…},{"set":{…,"elem":[{"elem":{"val":{"concat":["br-lan0",
    "02:00:00:00:00:c1"]},"counter":{"packets":3,"bytes":4096}}}]}}]}`) gives one `Counted`;
    `a_listing_with_no_elements_or_no_set_is_empty`; `what_cannot_be_read_is_left_out` (a
    value that is no concat, a MAC that is none, a counter with no bytes).

- [ ] **Step 3: Run** `cargo test -p openfeo-reconcile traffic::`: fail.

- [ ] **Step 4: Implement.** Read each snapshot whole before taking it, against the design's
  listing.

- [ ] **Step 5: Add the fuzz target** `traffic_listing` (bytes to `serde_json::from_slice`, then
  `counted`; never panics), registered in `fuzz/Cargo.toml` (dependency `openfeo-reconcile`) and
  `fuzz/.gitignore`, with the test's listing as a seed. Run it for 30 s:
  `cargo +nightly fuzz run traffic_listing -- -max_total_time=30`.

- [ ] **Step 6: Run** `make test`, `scripts/check-deps.sh`: pass.

- [ ] **Step 7: Commit** `reconcile: the traffic tables, the line, and a device's cap`.

---

### Task 5: The applier

**Files:**
- Create: `crates/openfeo-apply/src/traffic.rs`
- Modify: `crates/openfeo-apply/src/lib.rs`

**Interfaces:**
- Consumes: Task 4's `DesiredTraffic`, `Cap`, `add_cap`, `remove_cap`.
- Produces:

```rust
/// Makes the kernel's two traffic tables and its caps match [`DesiredTraffic`].
pub struct TrafficApplier { /* an Nft, the tables last applied, the caps the kernel holds */ }
impl TrafficApplier {
    pub fn new(nft: Nft) -> Self;
    /// One pass. New tables go in with every cap, as one batch. Otherwise only the devices
    /// whose cap came, went or changed are touched, as one batch; nothing to do is no call.
    /// `ops` is 1 for new tables, else the devices touched.
    pub fn apply(&mut self, desired: &DesiredTraffic) -> Result<Report, ApplyError>;
}
/// The batch that takes the kernel from `tables` and `held` to `desired`, or `None`.
fn batch(tables: Option<&[Value]>, held: &BTreeMap<MacAddr, Cap>, desired: &DesiredTraffic)
    -> Option<Vec<Value>>;
```

  A refused batch is `ApplyError::Nft` and leaves the applier's own record as it was (nothing
  of a refused batch is applied). Lines: `traffic: tables applied, {n} held` at INFO for new
  tables, `traffic: {n} held` at INFO for a change of caps, `traffic: refused: {message}` at
  WARN.

- [ ] **Step 1: Write the failing tests** on `batch`:
  - `nothing_changed_is_no_batch`.
  - `new_tables_carry_every_cap`: the batch is the tables and then `add_cap` of each.
  - `a_new_cap_touches_only_its_device`: one held, a second added: the batch is the second's
    `add_cap` and nothing else.
  - `a_changed_cap_is_removed_and_added_in_one_batch`: `remove_cap` then `add_cap` of that
    device, in that order, and no other device.
  - `a_lifted_cap_is_removed_and_the_rest_are_left`.

- [ ] **Step 2: Run** `cargo test -p openfeo-apply traffic::`: fail. **Step 3: Implement.**

- [ ] **Step 4: Run** `make test`: pass. **Step 5: Commit**
  `apply: the traffic tables and one device's cap at a time`.

---

### Task 6: The tables and the caps on a kernel, in the sandbox

**Files:**
- Modify: `harness/tests/nft.rs`, `harness/src/nftprobe.rs`, and where `make check-env` prints
  the nft probes

**Interfaces:**
- Consumes: Tasks 4 and 5.
- Produces: `nftprobe::require_netdev_egress() -> Result<()>` (a netdev table with an egress
  chain on `lo`, added and deleted; its error is the skip's reason, and `make check-env` says
  it), and in `nft.rs` a helper `forwarding_lab() -> anyhow::Result<Forwarding>`: the sandbox's
  namespace as the router, a bridge `br-lan0` (192.168.1.1/24) with a veth to each of two
  namespaces `dev-a` (192.168.1.11, `02:00:00:00:00:a1`) and `dev-b` (192.168.1.12,
  `02:00:00:00:00:b1`), a veth `wan0` (203.0.113.10/24) to a namespace `isp` (203.0.113.1, with
  a route back to the LAN), forwarding on, made with `NetNs` and `ip` as the `dhcp4` suite makes
  its pair, and taken down when dropped. The scenarios use the traffic tables alone (policy
  accept; no firewall table), `sized_tables` with the lab's two interface names.

- [ ] **Step 1: Write the scenarios**, each skipping by `require_netdev_egress` and
  `require_expressions`:
  - `the_traffic_tables_are_accepted_by_libnftables`: `traffic(world, &nft(world))` for
    `vm-static.toml`, for `vm-vlans.toml` and for `vm-pppoe.toml`, each applied with none of its
    devices present; the listed ruleset has both tables, the three rules of the forward chain
    and, where there is a LAN, the egress chain with its two.
  - `devices_are_counted_by_bridge_and_address_each_way`: `dev-a` and `dev-b` each ping the ISP
    three times; `counted` of each listing has both addresses on `br-lan0` with bytes above 0.
    `dev-a` then pings `dev-b` and the router's own LAN address: no count moves.
  - `a_cap_is_added_changed_and_lifted_and_nothing_else_moves`: through `TrafficApplier`: hold
    `dev-a`; the listed `held_down` and `held_up` have it and the listed limits its rate. Hold
    `dev-b` too: `dev-a`'s counters did not fall. Change `dev-a`'s cap: its limits have the new
    rate, `dev-b`'s are as they were. Lift `dev-a`: gone from both maps and no limit of its
    name is left; `dev-b`'s remain.
  - `replaced_tables_have_every_cap_again`: with both held, a desired state whose tables differ
    (one more bridge name) is applied: both caps are listed again.
  - `over_a_cap_is_dropped_and_under_it_passes`: `dev-a` held to 2000 bytes a second: of 100
    pings of 1400 bytes sent 10 ms apart at least 40 are lost, and `dev-b`'s 100 lose none.
    `dev-a` held to 80 bytes a second: three pings of 1400 bytes a second apart all pass (the
    bucket holds them).
  - `a_full_table_of_devices_still_forwards`: `sized_tables(…, 1)`: `dev-a` pings, then
    `dev-b`: both are answered, and the listing has one device.

- [ ] **Step 2: Run** `cargo test -p openfeo-harness --test nft` (with the env the Makefile
  sets). They pass on a host that has the hook. A kernel that refuses a form is a finding: the
  form is changed in Task 4's module, its snapshot read again, and the finding goes in the
  ledger and in ADR-0028. If the concatenated key or the list of bridges is refused, see "Calls
  made on the design's behalf" 2 and 8 for the way back.

- [ ] **Step 3: Commit** `harness: the traffic tables and caps on a kernel, in the sandbox`.

---

### Task 7: The applier in the router, and its outcome as a fact

**Files:**
- Modify: `crates/openfeo/src/router.rs`, `harness/tests/m4.rs`

**Interfaces:**
- Consumes: Tasks 4 and 5; `Publisher::update`.
- Produces: `APPLY_ORDER` of five, `Subsystem::Traffic` last; `Appliers.traffic:
  TrafficApplier` on a libnftables context of its own; `apply_task` takes the `Arc<Publisher>`
  and, after each pass, publishes `world.traffic_applied` (`Applied` when the traffic applier
  succeeded, `Refused` when it failed) only when it differs from what it last published. The
  sysctl applier still waits for the firewall alone (`may_run` is unchanged), and a refused
  traffic batch retries with the loop's own backoff.

- [ ] **Step 1: Write the failing tests** in `router.rs`:
  - `forwarding_waits_for_the_firewall_and_not_for_the_traffic_tables`: `may_run(Sysctl, true)`
    whatever the traffic applier did; `may_run(Traffic, false)` is true.
  - `the_outcome_is_published_when_it_changes_and_only_then` (a small pure function
    `fn outcome_to_publish(last: TrafficApplied, now: Result<(), ()>) -> Option<TrafficApplied>`).
  and the scenario `the_routers_kernel_takes_the_traffic_tables` in `m4.rs`: `boot`, then the
  console has `openfeo: traffic: tables applied, 0 held` and no line matching
  `apply traffic failed`; the state over the API names no `traffic` among `unhealthy`; ends with
  `no_task_failed`.

- [ ] **Step 2: Run** the unit tests: fail. **Step 3: Implement.**

- [ ] **Step 4: Run** `make test`, then `make test-harness
  FILTER=the_routers_kernel_takes_the_traffic_tables`: pass. This is the first proof of the
  tables' own layout on the router's kernel (the design's call 11): if it is refused here, stop
  and settle the form in the sandbox before going on.

- [ ] **Step 5: Commit** `router: the traffic tables are kept beside the firewall's`.

---

### Task 8: The holds: their book, their file, their task

**Files:**
- Create: `crates/openfeo/src/holds.rs`, `fuzz/fuzz_targets/throttles_toml.rs`
- Modify: `proto/openfeo/v1/config.proto`, `crates/openfeo-config/src/{file,lib}.rs`,
  `crates/openfeo/src/{main,router}.rs`, `fuzz/Cargo.toml`, `fuzz/.gitignore`

**Interfaces:**
- Consumes: `HoldFact`; `crate::state::write`; `openfeo_runtime::clock::boot_ms`; `Publisher`.
- Produces, in `config.proto` beside the lease files' messages:

```proto
// One throttle as `/state/throttles.toml` keeps it (SPEC §5.2).
message StoredThrottle {
  string mac = 1;
  // 1 to 99.
  uint32 percent = 2;
  // What it was given; 0 for until it is lifted.
  uint32 secs = 3;
  // When it ends, on the wall clock; absent for one that lasts until it is lifted.
  optional uint64 ends_unix = 4;
}
message Throttles {
  repeated StoredThrottle throttles = 1;
}
```

  in `file.rs`, `parse_throttles(text: &str) -> Result<Throttles, ConfigError>` and
  `render_throttles(&Throttles) -> Result<String, ConfigError>`; and in `holds.rs`:

```rust
pub const HOLDS_PATH: &str = "/state/throttles.toml";
pub const MAX_HOLDS: usize = 256;
pub const MAX_HOLD_SECS: u32 = 2_592_000;

/// The holds and their clock; no I/O.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Book { /* by MacAddr: percent, secs given, ends_boot_ms */ }
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HoldError { #[error("256 devices are throttled already")] Full,
                     #[error("the router is restarting")] Gone }
impl Book {
    /// What the file holds that is still running at `unix_now`, on the boot clock: an entry
    /// that ran out is dropped, one that cannot be read (its address, a percent outside 1 to
    /// 99, a group address, more than [`MAX_HOLD_SECS`]) is dropped, and none is given more
    /// than its `secs`.
    pub fn from_file(file: &Throttles, boot_ms: u64, unix_now: u64) -> Book;
    pub fn to_file(&self, boot_ms: u64, unix_now: u64) -> Throttles;
    /// Hold `mac`; a hold it already has is replaced wholly. `secs` 0 is until lifted.
    pub fn hold(&mut self, mac: MacAddr, percent: u8, secs: u32, boot_ms: u64) -> Result<(), HoldError>;
    pub fn lift(&mut self, mac: MacAddr) -> bool;
    /// Remove and name the holds whose time has passed.
    pub fn run_out(&mut self, boot_ms: u64) -> Vec<MacAddr>;
    pub fn next_end(&self) -> Option<u64>;
    pub fn facts(&self) -> BTreeMap<MacAddr, HoldFact>;
}
/// How the rest of the router asks; cheap to clone.
#[derive(Debug, Clone)]
pub struct Holds { /* an mpsc sender */ }
impl Holds {
    /// Answers once the hold is in the file and in the World.
    pub async fn hold(&self, mac: MacAddr, percent: u8, secs: u32) -> Result<(), HoldError>;
    pub async fn lift(&self, mac: MacAddr) -> Result<(), HoldError>;
}
/// Read the file (missing or unreadable is an empty book, said at WARN), put the facts in the
/// World, and run the task under the supervisor.
pub fn spawn(supervisor: &Supervisor, publisher: &Arc<Publisher>, world: &WorldRx, path: PathBuf) -> Holds;
```

  The task takes asks one at a time; after each change it writes the file and then publishes
  `world.holds`, and answers. It wakes at `next_end`, removes what ran out, writes, publishes,
  logs `traffic: throttle of {mac} ran out` and emits the event. On every change of the World
  it compares the wall clock's lead over the boot clock with the lead at its last write; more
  than a second apart is a step, and the file is written again (as `Wall` in `dhcp4_server.rs`
  judges a step). Events: `traffic.throttled` with `mac`, `percent`, `secs`; `traffic.lifted`
  with `mac` and `why` (`asked` or `ran out`). In `router.rs` it is spawned before the apply
  task, so the first pass has the holds.

- [ ] **Step 1: Write the failing tests** in `holds.rs`:
  - `a_hold_for_seconds_ends_when_they_have_passed`: held at boot 10,000 ms for 60 s:
    `run_out(69_999)` is empty, `run_out(70_000)` names it, and it is gone.
  - `a_hold_until_lifted_never_runs_out`, and its file entry has `secs: 0` and no `ends_unix`.
  - `a_new_hold_replaces_the_old_wholly`: 25% for 60 s, then 50% until lifted: one hold, 50%,
    no end.
  - `the_257th_is_refused_and_a_held_device_can_be_held_again`.
  - `a_stepped_wall_clock_moves_no_end`: `to_file` at the same boot time and two wall clocks a
    year apart gives `ends_unix` a year apart, and `run_out` is the same for both.
  - `after_a_restart_what_is_left_is_never_more_than_was_given`: a file entry of 7200 s ending
    a year from `unix_now` is held for 7200 s from now; one ending in 600 s is held for 600 s.
  - `one_that_ran_out_while_the_router_was_off_is_dropped`.
  - `an_entry_the_file_spoils_is_left_out_and_the_rest_kept`: a bad address, percent 0 and 100,
    `01:00:5e:00:00:01`, `secs` above the limit, and an entry with `secs` above 0 and no
    `ends_unix`.
  - `the_file_round_trips`.
  and on the task (tokio's paused clock, a temporary directory):
  - `a_hold_is_in_the_file_and_the_world_before_the_ask_answers`.
  - `asks_are_taken_one_at_a_time_and_the_last_stands`: a hold at 25%, one at 50% and a lift of
    the same device sent together; after all three answer, the file and the World agree with
    the last.
  - `one_that_runs_out_is_removed_with_its_event_and_its_line`.
  - `a_step_is_written_to_the_file`: with the wall clock (a function the task is given) moved a
    year, the next change of the World rewrites the file with ends a year on.
  - `a_file_that_cannot_be_read_is_an_empty_book`.

- [ ] **Step 2: Run** `cargo test -p openfeo --all-features holds::`: fail.
  **Step 3: Implement.**

- [ ] **Step 4: Add the fuzz target** `throttles_toml` (text to `parse_throttles`, then
  `Book::from_file`; never panics), with a seed; run it for 30 s.

- [ ] **Step 5: Run** `make test`, `scripts/check-proto.sh`: pass.

- [ ] **Step 6: Commit**
  `router: throttles are kept in a file of their own, on a clock that does not jump`.

---

### Task 9: The line and the throttles in `State`

**Files:**
- Modify: `proto/openfeo/v1/state.proto`, `crates/openfeo-config/src/lib.rs`,
  `crates/openfeo-reconcile/src/state.rs` and its snapshots
- Regenerate: `web/client/src/gen`

**Interfaces:**
- Consumes: Task 4's `line`, `line_speeds`, `cap_of`; the World's `holds` and
  `traffic_applied`.
- Produces: the design's "On the wire" for `state.proto` exactly (`WanState` 17 to 19,
  `State.throttles = 8`, `Throttle`, `ThrottleIdle`), and in `state.rs`
  `pub fn throttle_pb(world: &World, mac: MacAddr) -> Option<Throttle>` (what `State` says of
  one device's hold). `down_bps` and `up_bps` are the cap's bytes times 8, and both 0 while
  `idle` is set. `idle` is `NO_LINE_SPEED` when the line lacks a speed, else `NOT_APPLIED`
  unless the World's `traffic_applied` is `Applied`. Throttles are listed in the order of their
  addresses.

- [ ] **Step 1: Write the failing tests** in `state.rs`:
  - `a_wan_says_what_its_line_carries_and_one_wan_is_the_line`: two WANs, the second with the
    IPv4 default: it alone has `line`, and each says its own speeds or none.
  - `with_no_default_route_the_lowest_priority_wan_is_still_the_line`.
  - `a_hold_in_force_says_its_caps_and_its_end`: 25% of (900000, 110000), applied:
    `down_bps: 225_000_000`, `up_bps: 27_500_000`, `ends_uptime_ms` the fact's, `idle`
    unspecified.
  - `a_hold_with_no_line_speed_says_so`, `a_hold_not_yet_applied_says_so` (`NotYet` and
    `Refused`), each with both caps 0.

- [ ] **Step 2: Run**: fail. **Step 3: Implement**, and read each changed `State` snapshot
  before taking it (they gain the new fields and nothing else).

- [ ] **Step 4: Run** `make test`, `scripts/check-proto.sh`, `make web-lint`: pass.

- [ ] **Step 5: Commit** `state: the line, its speeds, and every throttle`.

---

### Task 10: The reader and its tally

**Files:**
- Create: `crates/openfeo/src/traffic.rs`
- Modify: `proto/openfeo/v1/state.proto` (`Traffic`, `DeviceTraffic`, as the design),
  `crates/openfeo-config/src/lib.rs`, `crates/openfeo-api/src/lib.rs`,
  `crates/openfeo/src/main.rs`

**Interfaces:**
- Consumes: Task 4's `list_commands`, `counted`, `Counted`; `openfeo_nft::Nft::run`;
  `crate::api::Failing` (made `pub(crate)`); `bridge_name`.
- Produces, in `openfeo-api`'s `lib.rs` beside `CounterSource`'s re-export:

```rust
/// Where the per-device counters are read from.
pub trait TrafficSource: Send + Sync {
    /// One read of every device; `None` when the read failed.
    fn read(&self) -> Pin<Box<dyn Future<Output = Option<Traffic>> + Send + '_>>;
}
```

  and in `crates/openfeo/src/traffic.rs`:

```rust
pub const FORGET_MS: u64 = 300_000;
/// Every device's totals since the router started, made from the kernel's counters.
#[derive(Debug, Default)]
pub struct Tally { /* by MacAddr, and by (bridge, MacAddr) the kernel's last counters */ }
impl Tally {
    /// Fold one read in and say every device: those whose counters moved in the last
    /// [`FORGET_MS`] and every one of `held`, in the order of their addresses.
    /// `lans` names each bridge's LAN.
    pub fn fold(&mut self, now_ms: u64, down: &[Counted], up: &[Counted],
                lans: &BTreeMap<String, String>, held: &BTreeSet<MacAddr>) -> Vec<DeviceTraffic>;
}
/// The router's reader: a libnftables context of its own, the tally, and the World for the
/// LANs' names and the holds. The listing runs on a blocking thread.
pub struct RouterTraffic { /* … */ }
impl RouterTraffic { pub fn new(world: WorldRx) -> Self; }
impl TrafficSource for RouterTraffic { /* stamps with boot_ms() read after the listing */ }
```

  A kernel counter lower than at the last read of the same bridge and address started again and
  is added on whole. A device's `lan` is the LAN of the bridge its counters last moved on,
  empty when the bridge is no LAN's. `seen_monotonic_ms` is absent until its counters have
  moved since the router started. A failed read is `None`, logged
  `traffic: reading the counters failed: {error}` once and
  `traffic: reading the counters works again` when it does.

- [ ] **Step 1: Write the failing tests** on `Tally`:
  - `a_device_is_its_bytes_each_way_and_the_lan_of_its_bridge`.
  - `totals_only_grow_across_a_counter_that_started_again`: down 5000, then 1200: the total is
    6200, then 6300 after 1300.
  - `an_element_that_went_and_came_back_adds_on`: absent for a read, back at 400: the total is
    the old one plus 400.
  - `a_device_on_two_bridges_is_one_device_on_the_lan_it_last_moved_on`: counted on `br-lan0`
    and then on `br-iot`: one device, its total the sum, its `lan` `iot`; when `br-lan0`'s
    element then moves, `lan0`.
  - `a_device_is_forgotten_five_minutes_after_it_last_moved`: listed at 299,999 ms after, not at
    300,000; back later, its totals begin again from what the kernel says.
  - `a_held_device_is_not_forgotten`, and `a_held_device_never_seen_is_listed_with_nothing`
    (zero bytes, no `seen_monotonic_ms`, empty `lan`).
  - `a_bridge_that_is_no_lans_gives_an_empty_lan`.

- [ ] **Step 2: Run** `cargo test -p openfeo --all-features traffic::`: fail.
  **Step 3: Implement** the tally and the reader.

- [ ] **Step 4: Run** `make test`: pass. **Step 5: Commit**
  `router: every device's totals, read from the kernel each second`.

---

### Task 11: `TrafficService` and the topic `traffic`

**Files:**
- Modify: `proto/openfeo/v1/api.proto`, `crates/openfeo-config/src/lib.rs`
- Modify: `crates/openfeo-api/src/{lib,telemetry,server,envelope,ws,grpc,testing}.rs`,
  `crates/openfeo/src/api.rs` (stand-ins until Task 12)
- Regenerate: `web/client/src/gen`

**Interfaces:**
- Consumes: Task 10's `TrafficSource`; Task 9's `throttle_pb`; Task 4's `line_speeds`.
- Produces: in `api.proto`, the design's service and messages exactly; `get_traffic = 14`,
  `throttle_device = 15`, `lift_throttle = 16` in both `Request.body` and `Response.body`;
  `Traffic traffic = 5` in `Telemetry.body`; `Traffic traffic = 6` in `SubscribeResponse.body`;
  the `Subscribe` comment names the topic. In `lib.rs`:

```rust
/// How a throttle is asked of the router; the router's task owns them.
pub trait Throttler: Send + Sync {
    fn throttle(&self, mac: MacAddr, percent: u8, secs: u32)
        -> Pin<Box<dyn Future<Output = Result<(), ThrottleRefusal>> + Send + '_>>;
    fn lift(&self, mac: MacAddr)
        -> Pin<Box<dyn Future<Output = Result<(), ThrottleRefusal>> + Send + '_>>;
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleRefusal { Full, Unavailable }
```

  `ApiDeps.traffic: Arc<dyn TrafficSource>` and `ApiDeps.throttler: Arc<dyn Throttler>`;
  `Telemetry::new(counters, traffic)`, whose tick reads both, and
  `Telemetry::{subscribe_traffic(&Arc<Self>) -> TrafficSub, traffic(&self) -> Option<Traffic>}`;
  `Topic::Traffic` (`"traffic"`, coalesced as `counters` is); on `Shared`:

```rust
pub fn traffic(&self) -> GetTrafficResponse;
pub async fn throttle_device(&self, ask: &ThrottleDeviceRequest, from: IpAddr)
    -> Result<ThrottleDeviceResponse, ApiError>;
pub async fn lift_throttle(&self, ask: &LiftThrottleRequest, from: IpAddr)
    -> Result<LiftThrottleResponse, ApiError>;
```

  Refusals, each with these words: `InvalidArgument` "not a hardware address"; "a group address
  is not one device"; "a share is from 1 to 99 percent"; "a throttle lasts at most 720 hours";
  `FailedPrecondition` "the line's speed is not set in both directions"; `ResourceExhausted`
  "256 devices are throttled already; lift one first"; `Unavailable` when the task is gone.
  Lines at INFO: `traffic: throttle of {mac} to {percent}% for {secs} s asked from {ip}` (or
  `until lifted`), `traffic: lift of {mac} asked from {ip}`.

- [ ] **Step 1: Add the schema**, re-export, regenerate; give the rig a source whose reads a
  test sets (`Rig::traffic`) and a throttler that records what it was asked and can refuse
  (`Rig::throttler`); give `crates/openfeo` a source that reads nothing and a throttler that is
  unavailable, which Task 12 replaces.

- [ ] **Step 2: Write the failing tests** through the rig:
  - `get_traffic_answers_the_newest_read_and_nothing_before_the_first`, on the WebSocket and
    over gRPC.
  - `the_topic_traffic_is_pushed_each_second_and_only_the_newest_waits`.
  - `a_read_that_fails_is_a_second_with_no_push_and_the_link_counters_still_go`.
  - `throttle_device_refuses_what_is_out_of_range`: a table of asks and the code and words of
    each refusal above; nothing reaches the throttler.
  - `a_hardware_address_is_taken_in_either_case_and_answered_in_lower`:
    `02:00:00:00:00:C1` is asked of the throttler as that device and answered
    `02:00:00:00:00:c1`.
  - `throttle_device_refuses_a_line_without_both_speeds`, and takes it with both.
  - `throttle_device_answers_the_throttle_as_the_state_has_it` (percent, caps, end).
  - `a_device_never_seen_may_be_throttled`.
  - `lift_of_a_device_not_held_succeeds`.
  - `the_257th_is_resource_exhausted`.
  - `the_three_calls_need_a_session` (gRPC, no token: `Unauthenticated`).
  - `a_throttle_and_a_lift_are_logged_with_who_asked`.

- [ ] **Step 3: Run**: fail. **Step 4: Implement** the arms in `ws::perform`, the push in
  `ws::drive` and in gRPC's `Subscribe`, `impl TrafficService for Grpc`, its `route_service`
  line.

- [ ] **Step 5: Run** the crate's tests, `scripts/check-proto.sh`, `make web-lint`, and the
  fuzz target `api_envelope` for 30 s: pass.

- [ ] **Step 6: Commit** `api: TrafficService, and the topic traffic`.

---

### Task 12: The harness asks, the router answers

**Files:**
- Create: `harness/fixtures/traffic.py`, `harness/src/traffic.rs`
- Modify: `harness/src/{apiclient,lib}.rs`, `harness/tests/m4.rs`,
  `crates/openfeo/src/{api,router}.rs`

**Interfaces:**
- Consumes: Tasks 8, 10 and 11.
- Produces, on `Ws`:

```rust
pub fn traffic(&mut self) -> Result<Option<Traffic>>;
/// The next push on `traffic` (the socket is subscribed by the first call).
pub fn traffic_push(&mut self, timeout: Duration) -> Result<Traffic>;
pub fn throttle(&mut self, mac: &str, percent: u32, secs: u32) -> Result<Result<Throttle, Error>>;
pub fn lift(&mut self, mac: &str) -> Result<Result<(), Error>>;
```

  on `Api`: `grpc_traffic`, `grpc_throttle`, `grpc_lift`, each taking `token: Option<&str>` and
  answering `Result<Result<_, tonic::Status>>`; and in `harness::traffic`:

```rust
/// The ISP side's end: `traffic.py serve` in `ns`, on every address, IPv4 and IPv6.
pub fn serve(ns: &NetNs, port: u16) -> Result<Daemon>;
/// A paced transfer from (`pull`) or to (`push`) `target`, offered at `mbit` for `secs`.
pub fn pull(ns: &NetNs, target: SocketAddr, mbit: u32, secs: u32) -> Result<Flow>;
pub fn push(ns: &NetNs, target: SocketAddr, mbit: u32, secs: u32) -> Result<Flow>;
impl Flow { pub fn finish(self) -> Result<Measured>; }
/// What the receiving end counted in each whole second.
pub struct Measured { pub per_sec: Vec<u64> }
impl Measured { /// Mbit/s over the whole seconds after the first `skip`.
                pub fn mbit_after(&self, skip: usize) -> f64; }
/// The hardware address of `ifname` in `ns`, as the router will say it.
pub fn mac_of(ns: &NetNs, ifname: &str) -> Result<String>;
```

  `traffic.py` (Python 3, standard library, run with `-I -u`): `serve <port>` takes on each
  connection one line, `send <bits_per_sec> <secs>` (it writes zeros, paced, and closes) or
  `take` (it reads to the end and answers one line, the bytes it read in each whole second);
  `pull <host> <port> <bits_per_sec> <secs>` and `push …` are the client's two modes and print
  one line of JSON, `{"per_sec": […]}`, counted by whichever end received. In
  `crates/openfeo`: `impl Throttler for Holds`, `RouterTraffic` and the task's handle given to
  `api::spawn` in place of Task 11's stand-ins.

  The scenarios share these numbers: a line of 40,000 kbit/s down and 8,000 up, set by an apply
  and a confirm; a hold at 25% (caps of 10 and 2 Mbit/s); transfers offered at 30 Mbit/s down
  and 6 up for 12 s, judged over the seconds after the first 3, and "held" means within 15% of
  the cap; "not held" means above twice the cap. Nothing runs flat out.

  They share a helper in `m4.rs`, `boot_line(lab) -> anyhow::Result<Line>`: `Lab::add_lan1`,
  `boot_claimed`, `traffic::serve` on `isp0`, one apply and confirm that sets the line's speed
  and puts `p3` in `lan0` beside `p2`, and the `lan1` namespace placed on `lan0`'s subnet by
  hand (192.168.1.3/24) as the second host. `Line` holds the API, the token, a socket and the
  two hosts' hardware addresses (`mac_of`). `line_speed(config, down_kbit, up_kbit) -> Config`
  is the change of config alone, for the scenarios that boot another fixture.

- [ ] **Step 1: Write the client's methods, the lab's traffic and the scenarios**, registered
  as the suite's others are, each ending with `no_task_failed` and `password_never_logged`:
  - `a_device_moving_through_the_wan_is_counted_and_one_at_home_is_not`: `boot_line`. The
    first host pulls and pushes through the WAN: successive
    pushes on `traffic` have its address with `lan: "lan0"`, `down_bytes` and `up_bytes` that
    rise and a `seen_monotonic_ms` that follows; `GetTraffic` and the gRPC call agree. The
    second host fetches the router's own page and exchanges a megabyte with the first: its
    totals and the first's do not move for it. Over what the first host moved, the router's
    totals are within 10% of what the receiving ends counted.
  - `a_throttle_holds_a_device_both_ways_and_a_lift_frees_it`: before a line speed is set the
    throttle is refused with `FailedPrecondition`. With it set and the first host held at 25%
    for 3600 s: the answer and the state have 25%, caps of 10,000,000 and 2,000,000 and an end
    an hour on; the event `traffic.throttled` arrives; the console names who asked. Its pull
    and push, at once, are each held; the second host's pull is not. With `p0`'s
    carrier taken and `wan0` down in the state, the throttle is still in force with its caps
    (a line with no default route is still the line); with the carrier back and `wan0` up, a
    pull is held. After the lift (event `traffic.lifted`, `why: asked`) the first host's pull
    is not held, and the throttle is gone from the state.
  - `a_new_firewall_leaves_a_held_device_held`: with the host held and pulling for 20 s, a
    config that adds a port forward is applied and confirmed in the middle: the console has a
    second `ruleset applied`, the whole pull is still held, and no push on `traffic` during it
    has a total below the one before.
  - `a_throttle_for_seconds_ends_by_itself`: held for 10 s: within 15 s `traffic.lifted` with
    `why: ran out`, the state has no throttle, and a pull is not held.
  - `a_permanent_throttle_outlives_a_restart`: held until lifted, then `Ws::reboot`; after
    `openfeo-init: reboot requested by child` and a second boot, a new session's state has the
    throttle, in force, and a pull is held. Nothing but the file could have carried it.
  - `a_line_speed_taken_out_idles_the_throttle_and_put_back_restores_it`: with the host held,
    the speeds are taken out by an apply: the state's throttle says `NO_LINE_SPEED` with no
    caps and a pull is not held; put back, it is in force and a pull is held.
  - `the_smallest_cap_still_passes`: a line of 1000 kbit/s both ways and a hold at 10%: a pull
    offered at 1 Mbit/s for 12 s moves more than 60,000 bytes after its first 3 s and less than
    twice the cap.
  - `one_cap_holds_ipv4_and_ipv6_together`: `boot_ipv6`, the password set, the line's speed
    applied; the host held at 25% pulls over IPv4 and over IPv6 (the ISP's `2001:db8:ffff::1`)
    at once, each offered at 30 Mbit/s: the two together are held to the one cap.
  - `a_throttle_holds_over_pppoe`: `boot_pppoe` (skipped as the `m3` suite is), the same.
  - `a_tagged_lan_and_a_second_lan_are_counted_and_capped`: `vm-vlans.toml`, booted by a helper
    that does what `m2`'s `boot_vlans` does (Kea on `wan0.101`, skipped without `8021q`), the
    password set and the line's speed applied; a host on `guest` (`Lab::vlan_host` on `p2.223`)
    and the `lan1` host on `trusted`: each is listed with its own LAN's name, and each, held,
    is held.

- [ ] **Step 2: Run** three of them (`FILTER=a_device_moving_through_the_wan`,
  `FILTER=a_throttle_holds_a_device_both_ways`, `FILTER=a_permanent_throttle_outlives`): each
  fails for want of an answer (no device in an empty read; the throttle unavailable). Keep the
  failures' words in the ledger.

- [ ] **Step 3: Wire the router** (`impl Throttler for Holds`, the reader, the handle).

- [ ] **Step 4: Run** `make test`, then every scenario of Step 1 by its name: pass. Look at
  the numbers each printed, not only at the verdict, and put them in the ledger.

- [ ] **Step 5: Commit** `harness: who is using the line, asked and held from the LAN` and
  `router: the API is given the counters and the throttles` (the scenarios first, as two
  commits).

---

### Task 13: The client

**Files:**
- Create: `web/client/src/traffic.ts`, `web/client/test/traffic.test.ts`,
  `web/client/itest/traffic.test.ts`
- Modify: `web/client/src/{router,socket,messages,index}.ts`, `web/client/test/scripted.ts`,
  `harness/tests/m4.rs`, `web/scripts/labctl.mjs` if a verb needs a helper

**Interfaces:**
- Produces:

```ts
// traffic.ts
export interface DeviceRate {
  mac: string
  /** To the device, in bits per second. */
  downBitsPerSec: number
  /** From it. */
  upBitsPerSec: number
}
/** The rate of every device in both reads; reads out of order or of one instant give nothing. */
export function deviceRates(previous: Traffic, next: Traffic): DeviceRate[]
// router.ts
getTraffic(): Promise<Traffic | undefined>
throttleDevice(mac: string, percent: number, secs: number): Promise<Throttle>
liftThrottle(mac: string): Promise<void>
// socket.ts
export type Topic = 'state' | 'leases' | 'counters' | 'events' | 'logs' | 'traffic'
subscribe(topic: 'traffic', onPush: (traffic: Traffic) => void): Subscription
```

  The lab gains the verb `pull <mbit> <secs>` (`lab_verb` in `m4.rs`): the LAN host begins a
  paced pull from the ISP side and the verb answers at once; the suite's `traffic::serve` is
  started by the scenario.

- [ ] **Step 1: Write the failing tests** in `test/traffic.test.ts`:
  - `a rate is over the time between the two reads`: 1,250,000 bytes more in 1000 ms is
    10,000,000 bit/s; the same in 4000 ms is 2,500,000.
  - `a total that fell gives no rate`: 0 for that direction, the other direction still said.
  - `a device in only one read has no rate`, `reads of one instant give nothing`.
  - `throttleDevice answers the throttle and a refusal is the router's error`, `liftThrottle
    answers`, `getTraffic is undefined before the first read` (through `scripted.ts`).
  - `a traffic push reaches its listener and only the newest is kept`.

- [ ] **Step 2: Run** `npm test -w @openfeo/client`: fail. **Step 3: Implement.**

- [ ] **Step 4: Write the itest and its scenario**
  `the_javascript_client_reads_traffic_and_throttles_from_the_lan` (made as
  `the_javascript_client_changes_config_from_the_lan` is, naming `traffic.test`): the test sets
  the line's speed by an apply and a confirm, asks the lab to `pull 30 20`, sees its own
  address on `traffic` with a download rate above 15 Mbit/s, throttles it to 25% for 60 s, sees
  the state's throttle with its caps and the rate fall under 12.5 Mbit/s, and lifts it.

- [ ] **Step 5: Run** `make web-lint`, `make web-test`, `make test-harness
  FILTER=the_javascript_client_reads_traffic`: pass.

- [ ] **Step 6: Commit** `client: device rates, the throttle calls, and the topic traffic`.

---

### Task 14: The components

**Files:**
- Create: `web/ui/src/components/OfoMeter.vue`
- Modify: `web/ui/src/components/{OfoChart,OfoSegmented}.vue`, `web/ui/src/chart.ts`,
  `web/ui/src/index.ts`, `web/ui/additions.css`, `web/ui/docs/gaps.md`, the package's tests

**Interfaces:**
- Produces:

```ts
// OfoMeter: a number over a thin bar. `share` is 0 to 1 and absent for no bar.
defineProps<{ value: string; share?: number; label: string }>()
// OfoChart gains
rules?: { value: number; label: string }[]     // a dashed level across the plot, drawn only
                                               // when its value is within the chart's scale
// OfoSegmented gains
small?: boolean        // a size that fits a table's row
disabled?: boolean     // shown, pressed as it is, and not clickable
```

  The meter's bar is an SVG `rect` whose `width` attribute is the share (no `style`
  attribute); a share above 1 is drawn full. `OfoSegmented` still emits `update:modelValue` on
  every click, the pressed option included, and with `modelValue` `''` nothing is pressed. Row
  classes for `OfoDataTable.rowClass`: `ofo-table__row--held` (the oxide edge
  `ofo-table__row--new` has) and `ofo-table__row--away` (dimmed), in `additions.css`, each with
  its reason, and each said in `docs/gaps.md` with the meter, the rule and the small control.

- [ ] **Step 1: Write the failing tests** (the package's own, as `OfoCode`'s are):
  `a meter's bar is its share and no wider than the track`, `a meter with no share has no
  bar`, `a rule inside the scale is drawn with its label and one outside is not`, `the scale is
  the data's and a rule does not stretch it`, `a click on the pressed option is still said`,
  `a disabled control says nothing and keeps what is pressed`.

- [ ] **Step 2: Run** `npm test -w @openfeo/ui`: fail. **Step 3: Implement.**

- [ ] **Step 4: Run** `make web-lint`, `make web-test`: pass (the layering and CSP gates
  included).

- [ ] **Step 5: Commit** `ui: a meter, a chart's rules, and a small segmented control`.

---

### Task 15: What the Traffic page works out

**Files:**
- Create: `web/panel/src/model/traffic.ts`, `web/panel/test/traffic-model.test.ts`
- Modify: `web/panel/src/model/format.ts`

**Interfaces:**
- Consumes: `deviceRates`, `DeviceRate`, `Traffic`, `Leases`, `State`, `Throttle`,
  `ThrottleIdle` from `@openfeo/client`; `leases.ts`'s naming of a device.
- Produces:

```ts
export const SHARES = [10, 25, 50, 75] as const
export const SEEN_MS = 300_000
/** The line as the router marks it, with its speeds in bit/s when it has both. */
export function lineOf(state: State): { wan: WanState; down?: number; up?: number } | undefined
export interface DeviceRow {
  mac: string
  name: string            // the lease's hostname; 'none given' with a lease and no name;
                          // '' with no lease
  address: string         // the lease's, or ''
  lan: string             // traffic's, else the lease's
  downBps: number
  upBps: number
  downShare?: number      // of the line, 0 to 1 and above; absent with no line speed
  upShare?: number
  away?: string           // 'not seen for 3 h': held, and not seen in the last five minutes
  held?: { percent: number; idle: boolean; says: string }
}
export function rows(traffic: Traffic, rates: Map<string, DeviceRate> | null, leases: Leases | null,
                     state: State, uptimeMs: number): DeviceRow[]
/** Heaviest first: by the larger share, by the sum of the rates with no line speed; away last. */
export function ordered(rows: DeviceRow[]): DeviceRow[]
/** `rows` in the order of `kept`, with any that are not in it at the end. */
export function kept(kept: string[], rows: DeviceRow[]): DeviceRow[]
export function filtered(rows: DeviceRow[], text: string): DeviceRow[]
export function tiles(rows: DeviceRow[], state: State): Tile[]
/** 'Held to 25% · 225 down / 27.5 up at most · 1 h 42 min left'. */
export function heldSays(throttle: Throttle, uptimeMs: number): string
/** '3 d 4 h left', '1 h 42 min left', '42 min left', 'under a minute left'. */
export function timeLeft(ms: number): string
/** What a click asks for: seconds for Temporary and its hours, 0 for Permanent. */
export function secsOf(kind: 'temporary' | 'permanent', hours: number): number
export function hoursProblem(text: string): string | undefined     // a whole number from 1 to 720
```

  The words: a held line ends `· until lifted` for one with no end; in place of the caps,
  `· not in force: the line's speed is not set` or `· not in force: the router could not set
  it`. The Throttled tile's foot is `1 temporary · 1 permanent`; Devices' is `seen in the last
  5 minutes`; Download's and Upload's `53% of the line's 900` with a line speed and nothing
  without.

- [ ] **Step 1: Write the failing tests**:
  - `a device is joined to its lease by its hardware address`, `a device with no lease has its
    MAC and its LAN`, `a lease with no name says none given`.
  - `heaviest first is by the larger share of the line`: on a line of 900 down and 110 up, a
    device sending 100 up ranks above one taking 400 down.
  - `with no line speed heaviest is by the sum, and there are no shares`.
  - `a held device that is away is listed last, says how long, and is not counted among the
    devices`.
  - `rows keep the order they were held in, and a new device goes at the end`.
  - `the filter reads names, addresses and MACs, in any case`.
  - `the tiles are the sum of the rows`, `throttled counts the temporary and the permanent`.
  - `a held line says its caps and what is left`, `one with no end says until lifted`, `one not
    in force says why` (both reasons).
  - `time left is said to the minute`: the four forms above.
  - `temporary for two hours is 7200 seconds and permanent is 0`, `hours are a whole number
    from 1 to 720`.

- [ ] **Step 2: Run** `npm test -w @openfeo/panel -- traffic-model`: fail.
  **Step 3: Implement.** **Step 4: Run** `make web-lint`, `make web-test`: pass.

- [ ] **Step 5: Commit** `panel: what the Traffic page works out`.

---

### Task 16: The Traffic page

**Files:**
- Create: `web/panel/src/pages/Traffic.vue`, `web/panel/test/traffic.test.ts`
- Modify: `web/panel/src/{routes.ts,Shell.vue,live.ts,session.ts,layout.css}`,
  `web/panel/test/{fake-router.ts,shell.test.ts,live.test.ts}`

**Interfaces:**
- Consumes: Tasks 13 to 15.
- Produces: `PAGES.traffic = '/traffic'`; the nav entry `Traffic` under Network between Leases
  and Firewall (not among the shell's `settings` pages: no save bar); `PanelRouter` picks
  `getTraffic`, `throttleDevice` and `liftThrottle`; on `LiveData`:

```ts
traffic: Ref<Traffic | null>
deviceRates: Ref<Map<string, DeviceRate> | null>
/** Follow `traffic` while something shows it; the answer stops following. */
followTraffic(): () => void
```

  (the topic is subscribed while at least one follower is there, and both refs are null again
  when the last leaves); `FakeRouter` gains `trafficNow`, `throttleAnswer`, `liftRefusal`, what
  it was asked (`throttled`, `lifted`) and `push('traffic', …)`.

  The page, with the mockup's words (the design's sketch under "The Traffic page"): the title
  `Traffic`, the subtitle `What each device is moving through the internet line now, heaviest
  first.`; the four tiles; the filter (`Filter by name, address or MAC`); `A new throttle is`
  with `Temporary` and `Permanent`, then `for [2] hours` or `until you lift it`; the columns
  `Device`, `Address`, `LAN`, `Down`, `Up`, `Throttle to a share of the line`; the buttons
  `10%`, `25%`, `50%`, `75%` and `Lift`; beneath the table the mockup's paragraph, word for word
  as the design's sketch has it. With no line speed, above the table: `Throttling needs the
  line's speed. Set it on the WAN page.` (`WAN` a link). With no device: `Nothing has crossed
  the internet line in the last 5 minutes.` Before the first read: skeletons.

- [ ] **Step 1: Write the failing tests** (mounted with the fake, as `leases.test.ts` is):
  - `the page lists devices heaviest first with a rate and a bar each way`.
  - `a click on a percent asks for a temporary throttle of the hours shown`: 25% with the page
    as it opens asks `(mac, 25, 7200)`; with `Permanent` chosen, `(mac, 25, 0)`; with 5 hours,
    18000.
  - `the row is busy until the answer, and what is pressed comes from the state`: after the
    answer nothing is pressed until a state with the throttle arrives.
  - `a refusal is said beneath its row`.
  - `a click on the pressed percent asks again with the choice as it now stands`.
  - `Lift asks for the lift`, and its refusal is said.
  - `hours that are no whole number from 1 to 720 are said and no throttle is asked`.
  - `changing the choice changes no throttle already on`.
  - `rows hold their places while the pointer is over the table or the focus is in it, and
    take up the order again after`.
  - `a device with no lease has its MAC and its LAN`, `a name is shown as text` (a hostname of
    `<b>tv</b>` is those characters).
  - `with no line speed there are rates and no bars, no buttons on a row with no throttle, a
    disabled four and a working Lift on a held one, and the line that says where to set it`.
  - `a throttle not in force keeps its pressed percent and says why`.
  - `the page follows traffic while it is shown and stops when it is left`.
  - in `shell.test.ts`: `Traffic is between Leases and Firewall`.

- [ ] **Step 2: Run** `npm test -w @openfeo/panel -- traffic shell live`: fail.
  **Step 3: Implement** (page layout only in `layout.css`; the table is `OfoDataTable` with cell
  slots, `OfoMeter` in Down and Up, the small `OfoSegmented` in the last column with
  `@update:modelValue`).

- [ ] **Step 4: Run** `make web-lint`, `make web-test`: pass.

- [ ] **Step 5: Commit** `panel: the Traffic page`.

---

### Task 17: The dashboard's share of the line and its busiest devices

**Files:**
- Modify: `web/panel/src/model/{dashboard,chart}.ts`, `web/panel/src/pages/Dashboard.vue`,
  `web/panel/test/{dashboard.test.ts,chart-model.test.ts,app.test.ts}`

**Interfaces:**
- Consumes: Task 15's `lineOf`, `rows`, `ordered`; Task 14's `rules`; Task 16's
  `followTraffic`.
- Produces: `defaultWan(state)` is the WAN marked `line`, else as it was (a state from before
  the mark); `tiles` puts `53% of the line` before the hour's peak (`53% of the line · peak
  918.2 this hour`) when the line's speed in that direction is known; in `dashboard.ts`
  `lineRules(state, unit): { value: number; label: string }[]` (`line down`, `line up`, in the
  chart's unit) and `busiest(rows: DeviceRow[]): DeviceRow[]` (the first five of `ordered`
  that are not away). The card `Busiest devices` beneath the chart: `Device`, `Address`,
  `Down`, `Up`, with `Held to 25%` beside a held device's name, and the link `All 8 devices` to
  Traffic; absent with no device.

- [ ] **Step 1: Write the failing tests**:
  - `the dashboard's WAN is the one the router marks as the line`.
  - `a tile says its share of the line before the peak, and nothing of it with no speed`.
  - `the chart is given the line's two speeds as rules`, `with one speed, one rule`.
  - `the five busiest are listed and a held one says so`, `with no device there is no card`,
    `the link says how many devices there are`.
  - `the dashboard follows traffic while it is shown`.

- [ ] **Step 2: Run**: fail. **Step 3: Implement.** **Step 4: Run** `make web-lint`,
  `make web-test`: pass.

- [ ] **Step 5: Commit** `panel: how full the line is, and who is filling it, on the dashboard`.

---

### Task 18: The WAN page's line speed

**Files:**
- Modify: `web/panel/src/model/{wan,changes}.ts`, `web/panel/src/pages/Wan.vue`,
  `web/panel/test/{wan-model.test.ts,wan.test.ts,changes.test.ts}`

**Interfaces:**
- Produces: in `model/wan.ts`, `mbitText(kbit: number | undefined): string` (`900000` is
  `900`, `18500` is `18.5`, absent is `''`), `toKbit(text: string): number | undefined` (`''`
  is undefined), `setLineSpeed(wan, field, kbit)` (it makes `shaping` when a speed is given and
  takes it away when both are gone), the two paths in `WAN_FIELDS`, and in `wanProblems` the
  local checks (`a number of Mbit/s, from 0.064 to 100000`, at most three decimals); in
  `changes.ts` the labels `Line speed, download` and `Line speed, upload`, said in Mbit/s.

  The section, after the WAN's own settings: `Line speed`, the text `What the line carries, from
  your contract or a speed test. The router cannot read it off the line. A throttle is a share
  of these, and the dashboard shows how full the line is.`, the fields `Download` and `Upload`,
  each with the unit `Mbit/s`.

- [ ] **Step 1: Write the failing tests**: `a speed is shown in Mbit/s and kept in kbit/s`
  (the three forms), `clearing both speeds takes the table out of the config`, `a speed that is
  no number or out of range is said at its field and holds the save`, `a typed speed is named
  among the changes, in Mbit/s`, `the router's violation is shown at the field`
  (`wans[0].shaping.download_kbit`), `the section is on the page with its words`.

- [ ] **Step 2: Run**: fail. **Step 3: Implement.** **Step 4: Run** `make web-lint`,
  `make web-test`: pass.

- [ ] **Step 5: Commit** `panel: the line's speed, on the WAN page`.

---

### Task 19: The pages in a browser

**Files:**
- Create: `web/panel/e2e/traffic.spec.ts`
- Modify: `harness/tests/m4.rs`

- [ ] **Step 1: Write the spec** (one test, `who is using the line`, with the helpers of
  `e2e/support.ts`; navigation by `getByRole('navigation', { name: 'Pages' })`):
  1. Log in. **Traffic** with no line speed: the line that says where to set it, and no
     percent buttons. Screenshots `traffic-no-line`.
  2. **WAN**: `Line speed`, Download `40` and Upload `8`, Apply, the dialog names both changes,
     Confirm. Screenshots `wan-line-speed`.
  3. The lab's `pull 30 90`. **Traffic**: a row with the browser's own address has a Down above
     15 Mbit/s and a bar; the Download tile says a share of the line's 40. Screenshots
     `traffic`.
  4. `25%` in that row: the row says `Held to 25%`, `10 down / 2 up at most` and time left
     (`1 h 59 min left` or `2 h` less a minute, by pattern); within 15 s its Down is under
     12.5 Mbit/s. The panel still answers: the page was not reloaded and its next push
     arrived. Screenshots `traffic-held`.
  5. **Dashboard**: Download's foot has `% of the line`, and `Busiest devices` lists the row
     with `Held to 25%`; its link leads to Traffic. Screenshots `dashboard-line`.
  6. **Traffic**: `Lift`; the row has no `Held to`, and within 15 s its Down is above
     15 Mbit/s.

- [ ] **Step 2: Write the scenario** `the_panel_shows_who_is_using_the_line_in_a_browser`, made
  as `the_panel_changes_config_in_a_browser` is (`openfeo.confirm_secs=40`), with
  `traffic::serve` on the ISP side, naming `traffic.spec`, ending with `no_task_failed` and
  `password_never_logged`.

- [ ] **Step 3: Run** `make test-harness FILTER=the_panel_shows_who_is_using_the_line`: pass.
  Look at each of the ten screenshots, both themes, at the width they were taken.

- [ ] **Step 4: Commit** `panel: who is using the line, in a browser, against the VM`.

---

### Task 20: What the rules cost, the notes, and the whole gate

**Files:**
- Modify: `CLAUDE.md` (Harness), `docs/progress.md`

- [ ] **Step 1: Measure what the rules cost**, once, by hand: the VM's throughput with nothing
  held (a `curl`-free flat-out transfer made with `traffic.py` at an offered rate above what
  the VM carries, down and up, 20 s each) on this branch, and on a build of this branch whose
  traffic applier is given empty tables (a local change, not committed). The four numbers go
  in the ledger and in the pull request's text.

- [ ] **Step 2: `CLAUDE.md`**: after the paragraph on part 3c's scenarios, part 4a's: the six
  sandbox scenarios in the `nft` suite and what they need (the netdev egress hook, which
  `make check-env` reports); the lab's paced traffic (`harness::traffic`,
  `harness/fixtures/traffic.py`) and that no scenario runs a transfer flat out; the eleven that
  ask from the LAN, the client's (`traffic.test`) and the browser's (`traffic.spec`); the count
  of web scenarios that name their own file becomes ten, with the two new names; the lab verb
  `pull <mbit> <secs>`; and that the kernel now carries the two options.

- [ ] **Step 3: Run the whole gate** on the final tree: `make lint`, the same under Rust
  1.100.0, `make test`, `make bin FEATURES=`, `make kernel`, `make check-env`, and
  `OPENFEO_NO_SKIP=1 make test-harness`.

- [ ] **Step 4: `docs/progress.md`**: the M4 row and an entry for this part, with the counts
  the gate gave, written once the review and its fix pass are done.

- [ ] **Step 5: Commit** `docs: part 4a in the harness notes and the progress log`.

---

## Calls made on the design's behalf

The design left these to the builder, or did not foresee them. Each is the author's, with what
it costs if wrong; they are reported again, with what the build found, when the branch is done.

1. **In Rust a throttle is a "hold"** (`HoldFact`, `holds.rs`, `Holds`), and on the wire and in
   the file it is a throttle, as the design has it. `openfeo-net` already has a `throttle`, the
   log's rate limiter. Cost: two words for one thing, on either side of the wire.
2. **The counter sets are keyed by bridge and address**, so that a device with no lease still
   has a LAN, and a device on two bridges is two elements the tally joins. The spike keyed them
   by address alone. Cost: a form the spike did not prove; Task 6 proves it on a kernel before
   anything is built on it. If it is refused, the key goes back to the address, a device's LAN
   is its lease's, and a device with no lease shows none (the design's call 21 then covers its
   LAN too).
3. **A cap's bucket holds at least 65,600 bytes**: the largest packet the kernel joins before
   it forwards (64 KiB of IP) and its link header. Cost: a device held to a few kbit/s can
   still take 64 KiB at once after it has been idle; with a smaller bucket, a sender whose
   segments the kernel joined would have every one dropped.
4. **The totals are kept by the reader in the router's binary, not in the API's telemetry**,
   so the API task restarting does not set every device's total back. Cost: none seen.
5. **The traffic applier's outcome is published by the apply loop**, and only when it changes;
   the loop is handed the publisher. Cost: one more pass of the loop after each change of
   outcome, which finds nothing to do.
6. **The holds are in the World before the first pass of the appliers**: their file is read as
   the task is spawned, ahead of the apply task. Cost: a file that is slow to read delays the
   first ruleset by that much; it is a few kilobytes.
7. **The page follows `traffic` only while Traffic or the dashboard is shown**; the other pages
   do not carry it. Cost: the first rate on arriving at either page takes two reads, about two
   seconds.
8. **One chain names every LAN's bridge.** The spike ran one bridge. Cost: if the kernel
   refuses a list with a device that is not there yet, each bridge gets a chain of its own
   (Task 6 says which).
9. **The lab's transfers are paced and small** (a line of 40 and 8 Mbit/s, transfers offered at
   30 and 6), and nothing runs flat out. Cost: the scenarios do not show the router at speed;
   the spike did, and Task 20 measures it once by hand. A flat-out transfer starves the VM's
   processors and makes the reader late, and a slow CI runner would fail a test that needs
   speed.
10. **A held rate is judged over the seconds after the first three, within 15% of its cap.**
    Cost: a cap that is 10% off would pass. The spike's averages were within 2%.
11. **That a throttle outlives a restart is judged by the state and a held transfer after it**,
    not by reading the file off the disk. Cost: none seen; nothing else carries it.
12. **Events are made by the task that owns the holds; who asked is in the log, written by the
    API.** An event has no address in it. Cost: the panel's event list says a device was
    throttled and not from where.
13. **The refusals' words and the lines' words** are the ones in Tasks 11 and 15. Cost: wording.
14. **A meter's bar is an SVG attribute**, since the page's policy allows no `style` attribute.
    Cost: none seen.
15. **The dashboard's rule labels are `line down` and `line up`.** The mockup drew the rules
    without settling their words. Cost: wording.
16. **A listing from libnftables is treated as a parser's input and fuzzed**, though the
    library is the router's own. Cost: one more fuzz target.
