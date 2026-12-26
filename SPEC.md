# OpenFeO — Specification

**Status:** Draft 0.3, 29 October 2026. Supersedes *OpenFeO — Design & Decisions* (29 October 2026).
**Audience:** Claude Code sessions and human contributors. This file is the source of truth. `CLAUDE.md` summarises the working rules; `docs/adr/` records every change to a decision in §2.
**Normative language:** MUST / MUST NOT / SHOULD / MAY as in RFC 2119.
**Marks:** ⚠ CONFIRM = a decision taken on recommendation that Andy has not yet signed off. Proceed on the stated default.

## 0. How to use this document

- §§1–11 define the MVP. Build only what they say. Appendix A is context for keeping interfaces compatible and MUST NOT be scaffolded or implemented until the MVP is complete.
- Work in the milestone order of §12. Each milestone has acceptance tests in the QEMU harness; a milestone is done when they pass in CI.
- Any deviation from §2 requires an ADR before code. Record protocol-level and kernel-interface discoveries (quirks, unsupported attributes, workarounds) as ADRs too.
- Prefer the simplest mechanism that satisfies a requirement. OpenFeO is a small, auditable appliance, not a framework.

## 1. What OpenFeO is

OpenFeO is a tiny Linux router: an upstream Linux kernel plus one static Rust binary, shipped as a single bootable image. The kernel does all forwarding, NAT, filtering and shaping. The Rust binary is the control plane: it is PID 1, and it configures the kernel over netlink, libnftables and syscalls.

Target users: people who want a hardened, wired home or small-office router they install and forget; fleets of edge routers and IoT gateways; virtual routers in VMs and microVMs. First dogfood deployment: Andy's AAISP FTTP line (PPPoE, DHCPv6-PD) on an x86 N100 box.

The name: FeO is iron(II) oxide, i.e. rust. `openfeo` in lowercase is used for the repository, crates, binary, kernel command-line keys and on-disk paths.

### 1.1 Goals

- **Memory-safe parsers** for everything that touches untrusted packets in userspace: DHCPv4, DHCPv6, NDP/RA, PPPoE/PPP, DNS. Every parser has a fuzz target.
- **Minimal attack surface.** No shell, no busybox, no package manager, no SSH, no stray daemons. The binary is the operating system.
- **One coherent state machine.** WAN events update routes, firewall, DHCP, DNS and router advertisements through one reconciliation loop. IPv6 prefix changes and multi-WAN failover are handled correctly by construction.
- **Immutable image, typed config, safe updates.** Reproducible builds, A/B slots with automatic rollback, commit-confirmed config, no half-applied state.
- **Testable end to end** in QEMU against a fake ISP, in CI, with deterministic protocol tests and pcap replay.
- **Light and auditable.** One readable codebase, boots in seconds, small RAM and flash footprint.

### 1.2 Non-goals

- Wi-Fi (AP mode needs hostapd; post-MVP as a sidecar, if ever).
- WireGuard — the first post-MVP feature; the data model reserves a `vpn` zone.
- LAN VLANs in the panel — configurable in the file from M2 part 1 (§7.1), not in the MVP panel. Several LAN zones are configurable in the file from M2 part 1 (§7.5) and are added, removed and edited in the panel from M4 part 2.
- UPnP/PCP, mDNS reflector, DDNS, download shaping via IFB, WAN load balancing, packages and containers, gNMI/OTLP export.
- An interactive shell or SSH of any kind (permanent).
- MIPS targets (Rust tier 3) and swconfig switches (permanent).
- A general-purpose Linux distribution: no users, no PAM, no systemd userspace, no udev.

## 2. Decisions

These are settled. Change them only with an ADR.

| Area | Decision | Rationale |
|---|---|---|
| Licence | **GPL-2.0-or-later** for all project code. No dual licensing, no CLA; contributions carry a DCO `Signed-off-by`. | libnftables is GPL-2.0-only, so the shipped binary is GPLv2: no GPL-3.0 or LGPL-3.0 crates may be linked (this excludes `rustables`). "or later" keeps future options open. ADR-0002. |
| Firewall backend | **libnftables linked in-process** (FFI, static), driven through its JSON interface. The whole ruleset is regenerated and applied as one batch. | Complete coverage (flowtables, maps, interval sets, exthdr), mature, no process spawn, atomic by construction. Config-path C fed with our own JSON, never untrusted packets. ADR-0003. |
| Boot (x86) | **systemd-boot** at the ESP fallback path with **boot assessment** (`+tries` entry names) selecting between two EFI-stub kernels (slots A/B) with the initramfs built in. Hardware watchdog armed from boot; PID 1 pets it only while the router process reports healthy. | Works on firmware that mishandles `BootNext`/`BootOrder`; rollback needs no NVRAM writes; a hang or crash loop reboots into the last good slot. ADR-0004. |
| Storage layout (x86) | GPT: ESP (FAT32, 512 MiB) holding systemd-boot, entries and both slots; `openfeo-state` (ext4, 1 GiB) for config, leases, keys and persisted logs; remainder unallocated. No root filesystem partitions: the initramfs is the OS. | Update = write one file. Installer, updater and rescue share one layout. |
| Process model | The binary re-executes itself: PID 1 is a tiny supervisor (mounts, reaping, watchdog, child restart); all router logic runs in the child. Mode comes from `openfeo.mode=` on the kernel command line or `--mode`: `metal`, `vm`, `container`, `installer`, `rescue`. | A panic in PID 1 panics the kernel. Virtual and container modes exist from the first commit. |
| Interface identity | Physical ports are identified by **bus path first** (PCI path on x86, device-tree port label on DSA boards), MAC as tiebreaker only. Ports are renamed `p0…pN` in path order; logical names (`wan0`, `lan0`) live in config. | WAN MAC cloning is a standard feature and breaks MAC-first identity. |
| LAN model | A LAN is a **bridge** of one or more ports (software bridge on x86, DSA-offloaded on switch boards), with VLAN filtering on; a LAN VLAN is an 802.1Q sub-interface of a port bridged into its LAN (ADR-0017). | Any multi-port box needs it; DSA ports only switch in hardware when bridged. |
| Multi-WAN IPv6 | **Source-based routing always** (one `ip -6 rule from <prefix>` per delegated prefix), prefix **deprecation on failover**, and an `unreachable` default in a down WAN's table. NPTv6 is not used. | BCP38 at the ISP and RFC 4862's two-hour floor make source routing mandatory whichever renumbering strategy is used. |
| Multi-WAN IPv4 | One routing table per WAN, flows tagged with a per-WAN **conntrack mark**, main-table default route follows the active WAN, probes bound to their WAN. | Selective conntrack flush on failover; sticky flows for load balancing later. |
| Config | Protobuf schema is the single source of truth; **TOML** on disk using proto field names; `config_version` with forward migrations; **commit-confirmed** apply with a 120 s default (ADR-0026); a pending config never survives a reboot. | Panel, API, CLI and file share one type system. |
| Build | `x86_64-unknown-linux-musl` (and `aarch64-unknown-linux-musl`) static binary, mimalloc, Rust stable, edition 2024. `cargo-deny` in CI. **No shelling out**: everything via netlink, libnftables FFI or syscalls. | musl's allocator is slow under async load. |
| Async runtime | tokio. State via `watch`, events via `broadcast`, commands via `mpsc`. | Ecosystem fit: rtnetlink, tonic, hyper. |
| API and panel | One set of `.proto` files; Rust via `prost` plus `pbjson` for the canonical JSON mapping, TypeScript via `protobuf-es`. Vue panel embedded in the binary, served over HTTPS; protobuf over a WebSocket envelope; gRPC multiplexed on the same port by content type. | Router and dashboard cannot drift. |
| Admin auth | Argon2id password hashes (OWASP parameters), bearer tokens (never cookies), `Origin` checked on WebSocket upgrade, self-signed TLS generated on first boot with the fingerprint shown on the console. | Defeats cross-site WebSocket hijacking and DNS rebinding on a LAN without public DNS. |
| Updates | Images and manifests signed with Ed25519 (minisign format); public keys embedded; A/B with automatic rollback via boot assessment plus the health protocol in §5.3. | Without this, bugs brick routers. |
| Kernel | **Monolithic, no modules, no firmware loading** in the MVP. Current LTS upstream kernel with our own minimal config for x86; OpenWrt's build system as kernel and image factory for ARM boards. A required-options fragment is checked in and verified at boot via `/proc/config.gz`. | Two kernel sources must not drift. |
| Hardware order | x86 N100 with Intel i226-V (first), MikroTik RB5009 (second), MediaTek Filogic class ARM64 (later). QEMU/virtio throughout. | §4. |
| Web UI framework | Vue 3 + TypeScript. | Existing skill set; bundle size is irrelevant when served on the LAN. |
| Copyright notice | `Copyright (C) 2026 Andrew Newton` in every source file. | Only a notice under pure GPL, but it must be consistent. ADR-0005. |

## 3. Prior art

Nothing found as of October 2026 is a single static Rust PID 1 doing PPPoE, DHCPv6-PD, a LAN DHCP server and DNS from an initramfs. Closest projects and what to take from them:

| Project | Language | What it is | Take from it |
|---|---|---|---|
| router7 (rtr7) | Go | Home router on gokrazy; DHCPv4/v6, DNS and RA as small binaries; DHCP ISP only, no PPPoE | Facts-published / netconfigd-applies architecture; packet ring buffer streamable to Wireshark; safe updates with backups |
| rsdsl (GitHub org: `netlinkd`, `pppoe`, `ip_config`, …) | Rust | Multi-daemon Rust xDSL router stack with its own PPPoE/PPP implementation | Read their PPP state machines before writing ours; if GPL-compatible, code MAY be reused with attribution |
| odhcp6c (OpenWrt) | C | Combined RA/SLAAC/DHCPv6 (IA_NA + IA_PD) WAN client | The model for our unified WAN IPv6 client (§7.3) |
| mwan3 (OpenWrt) | shell | Multi-WAN with ct marks, per-WAN tables and bound probes | The multi-WAN mechanics in §7.4 |
| mosnet | Rust | Daemon doing DHCP client, IPv6, nftables and NAT from the kernel command line, for hypervisor hosts | Confirms the Rust netlink stack is workable |
| BRatWuRsT | Buildroot/C | OpenWrt-style firmware with PPPoE, DHCPv6-PD, nftables and runit, developed entirely in QEMU with a fake-ISP VM | Copy the harness approach: real reference daemons on the ISP side |

Blueprint: router7's architecture, odhcp6c's WAN IPv6 model, mwan3's multi-WAN mechanics, BRatWuRsT's harness.

## 4. Targets, kernel and image

### 4.1 Targets

| Target | Role | Notes |
|---|---|---|
| x86 N100 mini PC, Intel i226-V 2.5G (`igc`) | First real target and dogfood box | UEFI, RTC, USB-stick install, CPU headroom for CAKE above 1 Gbit/s. Many such boxes ship Realtek RTL8125 (`r8169`) instead or as well: build both in. |
| QEMU/KVM, virtio-net, virtio-blk, i6300esb watchdog | Development harness and virtual product | Same image. Firecracker and Cloud Hypervisor boot the kernel directly. |
| MikroTik RB5009 (mvebu, aarch64, 1 GiB NAND) | Second target, milestone M7 | OpenWrt kernel; DSA switch; netbootable without touching RouterOS; boot and update strategy decided in an M7 ADR (RouterBOOT, NAND, UBIFS). CAKE likely limited to about 1 Gbit/s. |
| MediaTek Filogic class ARM64 | Later | Hardware flow offload via nftables flowtables, same OpenWrt template. |

### 4.2 Kernel policy

- One required-options fragment, `kernel/required.config`, applies to every target. At boot the binary reads `/proc/config.gz` (`CONFIG_IKCONFIG_PROC`) and refuses to start router services on a kernel missing a required option, logging exactly which.
- x86: upstream LTS kernel with `kernel/x86_64.config`, a minimal config written from scratch (no distro defconfig). ARM boards: OpenWrt's build system with the target's packages stripped and `CONFIG_EXTERNAL_CPIO` pointing at our initramfs; the per-target OpenWrt kernel config is overlaid with `required.config` and every needed module is forced built-in.
- The initramfs contains `/init` (the binary) and empty mount points (`/dev`, `/proc`, `/sys`, `/run`, `/state`, `/boot`, `/tmp`). Nothing else: TLS roots, the panel and all assets are compiled into the binary.
- Required options (non-exhaustive; the file is authoritative): `EFI_STUB`, `EFIVAR_FS`, `BLK_DEV_INITRD`, `INITRAMFS_SOURCE` (built in), `DEVTMPFS` + `DEVTMPFS_MOUNT`, `EXT4_FS`, `VFAT_FS`, `IKCONFIG` + `IKCONFIG_PROC`, `PSTORE` with `EFI_VARS_PSTORE` (x86) or `PSTORE_RAM` (ARM), `WATCHDOG`, `ITCO_WDT`, `I6300ESB_WDT`, `WATCHDOG_HANDLE_BOOT_ENABLED`, `WATCHDOG_NOWAYOUT`; `PACKET`, `UNIX`, `INET`, `IPV6`, `IP_MULTIPLE_TABLES`, `IPV6_MULTIPLE_TABLES`, `IPV6_SUBTREES`, `IP_ADVANCED_ROUTER`, `BRIDGE`, `BRIDGE_VLAN_FILTERING`, `VLAN_8021Q`, `PPP`, `PPPOE`, `NET_DSA` (ARM boards); `NETFILTER`, `NETFILTER_NETLINK`, `NETFILTER_EGRESS`, `NF_CONNTRACK` + `NF_CONNTRACK_EVENTS`, `NF_CT_NETLINK`, `NF_TABLES`, `NF_TABLES_INET`, `NF_TABLES_NETDEV` (with `NETFILTER_EGRESS`, the per-device counters of §7.5), `NFT_CT`, `NFT_NAT`, `NFT_MASQ`, `NFT_REDIR`, `NFT_FIB_INET`, `NFT_FLOW_OFFLOAD`, `NF_FLOW_TABLE` + `NF_FLOW_TABLE_INET`, `NFT_REJECT` + `NFT_REJECT_INET`, `NFT_LOG`, `NFT_LIMIT`, `NFT_QUOTA`, `NFT_HASH`, `NFT_NUMGEN`, `NF_NAT`, `NF_NAT_MASQUERADE`; `NET_SCHED`, `NET_SCH_CAKE`, `NET_SCH_FQ_CODEL`, `DEFAULT_FQ_CODEL`; `IGC`, `R8169`, `IGB`, `E1000E`, `VIRTIO_NET`, `VIRTIO_PCI`, `VIRTIO_BLK`; `RTC_CLASS`, `RTC_DRV_CMOS`, `RTC_HCTOSYS`; `CGROUPS`, `NAMESPACES`, `SECCOMP` + `SECCOMP_FILTER`, `SECURITY_LANDLOCK` (post-MVP sidecars; cheap to keep). `MODULES` MUST be unset. Symbols that have since left the kernel (`NFT_COUNTER`, `RANDOM_TRUST_CPU`) and the gates the fragments need are recorded in ADR-0008.
- The kernel command line lives in the ESP boot entry, not in the kernel image: `console=ttyS0,115200 console=tty0 openfeo.mode=metal openfeo.slot=a panic=10 printk.devkmsg=on`.

### 4.3 Flash and memory

- A/B doubles flash needs: two kernel images (roughly 10–20 MiB each compressed, panel included) plus state. Floor: 64 MiB NOR/NAND or any eMMC/SSD. 16 MiB devices are out of scope.
- RAM: boots and routes in 64 MiB (VM); 1 GiB or more on real boxes. Conntrack table and DNS cache sizes scale with RAM (§7.5, §7.7).

## 5. Boot, storage, update and recovery (x86)

### 5.1 Boot chain

1. Firmware boots `\EFI\BOOT\BOOTX64.EFI`, which is systemd-boot installed at the removable-media fallback path, so no NVRAM boot entries are required (an `efibootmgr`-style entry is a nicety, never a dependency).
2. `loader/loader.conf`: `timeout 0`, `console-mode keep`, `editor no`.
3. Type #1 entries in `loader/entries/`, one per slot, e.g. `openfeo-b+3.conf`:

   ```
   title    OpenFeO 0.4.1 (slot B)
   sort-key openfeo
   version  0.4.1
   linux    /EFI/openfeo/slot-b.efi
   options  console=ttyS0,115200 console=tty0 openfeo.mode=metal openfeo.slot=b panic=10 printk.devkmsg=on
   ```

   systemd-boot sorts entries by `version` descending, so the newer slot is tried first and the older slot is the automatic fallback.
4. Boot assessment: `+3` means three tries left. systemd-boot renames `+3` → `+2-1` → `+1-2` → `+0-3`; an entry at `+0-N` is bad and is skipped. OpenFeO marks a slot good by renaming its entry to drop the suffix (`openfeo-b.conf`). The `LoaderBootCountPath` EFI variable tells the binary which entry file was counted this boot.
5. Each slot is one EFI-stub `bzImage` with the initramfs built in and nothing else. No sd-stub, no ukify.

### 5.2 Storage

| Mount | Device | Contents |
|---|---|---|
| `/boot` (mounted read-write only while updating or blessing) | ESP, FAT32 | systemd-boot, `loader/`, `EFI/openfeo/slot-{a,b}.efi`, update staging |
| `/state` | `openfeo-state`, ext4, `noatime,nodev,nosuid,noexec` | `config.toml`, `config.pending.toml`, `config.toml.bak.<version>`, `identity/` (DUID, DHCPv4 client-id, the IPv6 stable-privacy secret, the ULA prefix, port map; the secret and the ULA are identity a backup restores and a reinstall regenerates), `leases/` (`dhcp4-<wan>.toml`, `dhcp4-server-<lan>.toml`, `dhcp6-<wan>.toml`), `throttles.toml` (the devices held to a share of the line, §7.5), `tls/` (key, cert), `log/` (ring persisted at shutdown), `update/` (last manifest, health record), `boot-attempts` |
| `/run` | tmpfs | sockets, live state |

Every write of durable state MUST be temp-file + `fsync` + `rename` + directory `fsync`. Lease-database writes are debounced to at most once per 5 s. Files are mode 0600.

### 5.3 Health protocol and rollback

- PID 1 opens `/dev/watchdog0` immediately, sets the timeout to 60 s (clamped to the driver maximum), and from then on pets it **only** when it has received a heartbeat from the child within the last 20 s. The child heartbeats every 5 s while its internal checks pass (supervised tasks alive, no applier wedged for more than 30 s). Where no watchdog device exists (some VMs) PID 1 reboots itself in place of the watchdog.
- If the child exits, PID 1 restarts it with backoff; after 3 restarts within 10 minutes PID 1 stops petting, the watchdog reboots the box, systemd-boot decrements the entry counter, and after three failed boots the other slot boots.
- A slot is **blessed** (its entry renamed) when all of the following have held for `updates.confirm_after_secs` (default 300) since boot: the child has not restarted, the nft ruleset is applied, LAN services (DHCPv4, DNS, HTTPS) are listening, and, if `updates.require_wan` (default true), at least one WAN has reached `up` since boot. If the criteria are not met within `updates.confirm_timeout_secs` (default 900) on an unblessed boot, the binary reboots itself so the counter decrements promptly.
- An already blessed slot is never unblessed by runtime failures. If a blessed slot fails to reach health on three consecutive boots (tracked in `/state/boot-attempts`) and the other slot holds an older blessed image, PID 1 SHOULD give the other slot's entry `+3` and reboot into it.

### 5.4 Update flow

1. Fetch the channel manifest over HTTPS (rustls, embedded roots; waits for `time.synced`). The manifest is minisign-signed and lists version, per-target image URL, SHA-256, size, minimum `config_version`, and optionally the next signing key signed by the current one.
2. Download the image to `/boot/EFI/openfeo/staging.efi` (or `/state/update/` if the ESP is short), verify SHA-256 and the image signature, then `rename` it over the **inactive** slot. The running slot is never written.
3. Write the inactive slot's entry as `openfeo-<slot>+3.conf` with the new `version`, `fsync`, and reboot (or defer to a maintenance window per config).
4. Rollback is §5.3. The config file is backed up before any migration; a downgraded image refuses a config newer than it understands and says so on the console and in the panel.

### 5.5 Commit-confirmed configuration

- `ApplyConfig` writes `config.pending.toml`, applies it, and starts a timer (default 120 s, ADR-0026; a request may name 10 to 600 s). `ConfirmConfig` promotes pending to `config.toml`; timer expiry or `RevertConfig` republishes the previous config and deletes the pending file. An apply marked immediate writes `config.toml` at once, with no pending file and no timer. Either file is written whole: a temporary file beside it, synced, renamed over.
- At boot, and at any other start of the router process, a pending file is deleted and never applied; an event records that an unconfirmed change was discarded.
- Reverting is republishing the previous `Config` snapshot through the normal loop. There are no special revert code paths.
- While a change is pending, a second apply and a change of the password are refused. A router running on first-boot defaults because it refused its file takes no apply: a confirm would replace the owner's file. An apply names, by a tag, the config it was edited from, and is refused when that is no longer the one running.
- While a change is pending, the DHCPv4 server of a LAN the change touches grants no lease longer than the window, so that a revert strands no client for long; and a revert finds the leases the confirmed config had granted.

### 5.6 Recovery without a shell

- **Console menu** on serial/HDMI, offered for 3 s at boot when a key is pressed and whenever the previous boot did not reach health: reboot into the other slot, reset admin password, reset config to defaults, export support bundle to USB, show TLS fingerprint and port map. Numbered choices only; no free-form input beyond a new password.
- **Triple power-cycle**: if three consecutive boots are cut short within 30 s of start (tracked in `/state/boot-attempts`), the next boot opens the console menu and enables a temporary password-less panel on the LAN for 10 minutes, announcing it on the console.
- **USB installer in rescue mode** can do everything the console menu can, plus reinstall a slot and read or write `/state`.
- **First-boot wizard** (panel): maps ports to roles using link-up detection ("plug the ISP cable in now"), sets the admin password, shows the TLS fingerprint, picks WAN type and LAN subnet, and applies with commit-confirm. Until the wizard completes, all ports form one temporary LAN (192.168.1.1/24, DHCP on) and nothing is forwarded.

## 6. Process model and control plane

### 6.1 PID 1

Mounts `proc`, `sysfs`, `devtmpfs`, `tmpfs` on `/run`, `cgroup2`, `efivarfs` and `pstore`; mounts `/state` (creating the filesystem in `installer` mode only); sets hostname and loopback; opens the watchdog; writes core sysctls; then forks and execs itself as the router child with the same mode and supervises it (§5.3). It handles `SIGCHLD` (reap), `SIGTERM`/`SIGINT` (container-mode shutdown) and `reboot(2)` requests from the child over the control pipe. It links no async runtime: a few hundred lines of blocking code with `unsafe` confined to one `sys` module.

### 6.2 Reconciliation model

Desired-state reconciliation, not event chains.

```mermaid
flowchart LR
  subgraph facts [Fact sources]
    CFG[Config]
    D4[DHCPv4 client]
    P[PPPoE / PPP]
    W6["WAN IPv6 client<br/>RA, SLAAC, DHCPv6 NA/PD"]
    HP[Health probes]
    NLM[Netlink monitor]
    LS[Lease DB]
    TIME[Time sync]
  end
  facts --> WORLD[("World snapshot<br/>Arc, immutable, generation N")]
  WORLD --> R1[reconcile::links]
  WORLD --> R2[reconcile::routing]
  WORLD --> R3[reconcile::nft]
  WORLD --> R4[reconcile::qdisc]
  WORLD --> R5[reconcile::ra]
  WORLD --> R6[reconcile::dhcp_dns]
  R1 --> A1[apply::links]
  R2 --> A2[apply::routing]
  R3 --> A3[apply::nft via libnftables]
  R4 --> A4[apply::tc]
  R5 --> A5[RA server]
  R6 --> A6[DHCPv4 + DNS services]
  A1 & A2 & A3 & A4 --> K[(Kernel)]
  K --> NLM
  WORLD -.-> BUS[Event bus: panel, logs, telemetry]
```

1. Fact sources publish their latest state on `watch` channels.
2. Any change produces a new immutable `Arc<World>`: config plus all facts plus a monotonic generation number.
3. Reconcilers are **pure functions** `fn(&World) -> Desired`, one per subsystem: links and bridges; addresses, routes and rules; the nftables ruleset (as JSON); qdiscs; RA contents; DHCP-server and DNS settings. They are unit-tested without root or a kernel, with `insta` snapshots.
4. Appliers diff desired against observed state and make the kernel match. Observed state for links, addresses, routes and rules comes from the netlink monitor's cache, never from a one-off dump, so an applier never races its own events.

Rules:

- Appliers own only what they tag. Routes and rules carry `RTPROT_OPENFEO = 200`; nft lives in `table inet openfeo`; appliers track the addresses and qdiscs they added. Kernel-originated state (link-local addresses, connected routes, anything on interfaces we do not manage) is never deleted.
- An apply failure MUST NOT terminate a reconciler task. The applier retries with capped exponential backoff, publishes a `degraded` health fact naming the subsystem and error, and the next World generation retries immediately.
- `watch` coalesces bursts: a slow reconciler sees only the latest World.

```rust
loop {
    let world = world_rx.borrow_and_update().clone();      // Arc<World>
    let desired = reconcile::nft::ruleset(&world);          // pure
    if desired != applied {
        match applier.apply(&desired).await {
            Ok(()) => { applied = desired; health.ok(Subsystem::Nft); }
            Err(e) => { health.degraded(Subsystem::Nft, &e); backoff.sleep().await; continue; }
        }
    }
    world_rx.changed().await?; // Err only when the runtime is shutting down
}
```

Facts the API reads (M4), beside those the reconcilers need: every **address** the kernel holds, with its interface, prefix length, peer and whether it is deprecated; each physical port's **speed** (from sysfs, absent when the driver reports none); and a **status** per WAN: its phase, when it entered it (on the clock that counts from the kernel's boot) and the cause last given for leaving `UP`. Until M6's probes (§7.4) the phase is derived from the other facts:

| Kind | `UP` | `CONNECTING` | `DOWN` |
|---|---|---|---|
| static | carrier on its interface and its address there | never | no carrier |
| DHCP | carrier and a lease held | carrier, no lease | no carrier |
| PPPoE | a session with IPCP up | carrier, no such session | no carrier |

IPv6 does not enter into it. The phase and its start are stamped where the World is published: a pure function of the previous and the next World runs inside every publish, updates the status facts and names the events of that change (§10). The DHCP and PPPoE tasks publish the cause when they lose the lease or the session, in the words of their console lines. M6 tightens `UP` to "and its probes pass".

### 6.3 Concurrency building blocks

- Actors are plain tokio tasks (Alice Ryhl's pattern) under a small in-house supervisor that restarts crashed tasks with backoff and counts restarts into the health fact. No actor framework.
- `watch` for state, `broadcast` for the event bus (outside the control loop: panel pushes, logs, telemetry), `mpsc` for commands.
- **Sans-IO protocol cores**: DHCPv4, DHCPv6, NDP/RA, PPPoE discovery and each PPP control protocol are enum state machines with `fn handle(&mut self, Input) -> Vec<Output>`, where `Input` is a packet, a timer expiry or a command and `Output` is a packet to send, a fact to publish or a timer to arm. No sockets, no clocks, no async inside. Drivers in `openfeo-net` own the sockets and timers. `statig` MAY be used where a machine is hierarchical (PPP's LCP → auth → NCP phases).
- The tasks that exist once per WAN or LAN (the DHCPv4 client, PPPoE, the router-advertisement client, the DHCPv6 client, the DHCPv4 server) are kept by a manager per family. It compares, for each instance, the slice of the config that instance depends on, and stops, starts or restarts only the instances whose slice changed; everything else computes what it wants from each World it sees. A task is asked to stop and given 3 s to say goodbye (a PPP session terminated in order, a DHCPv4 lease released) before it is dropped; what it had published leaves the World with it; a stop is not a failure and counts toward nothing. A goodbye needs the link the task was using. A WAN that changes type on the same port keeps what the old task needs until that task has gone: the port's MTU for a PPPoE session (the kernel drops a session whose port changes MTU), the leased address for a DHCPv4 release (its routes go at once, so a release to a server that is not on the link may be lost). A WAN that is removed, or moved to another port or tag, loses its link at once and its goodbye with it: the peer learns from its own echoes, or from the lease running out. A DHCPv4 client stopped on purpose forgets its stored lease, so whatever runs that WAN next begins with a DISCOVER. A restart asked for through the API (`SystemService.Reboot`) first stops what has a goodbye to say: every PPPoE session and every LAN's DHCPv4 server are asked at once and given the same 3 s, nothing is started in their place, and the router then asks PID 1 to restart whether or not they finished. The DHCPv4 client is left running, so that the router comes back to the address it had. A watchdog reset, a power cut and a router process that died are as they were.
- Deterministic tests use `tokio::time::pause` plus recorded or synthesised packets; `turmoil` MAY be used for multi-node simulation.

## 7. Networking semantics

What the reconcilers and protocol cores must do. Kernel names: physical ports `p0…pN`; VLAN sub-interfaces `p1.101`; bridges `br-<lan>`; PPP interfaces `ppp-<wan>`. Logical names (`wan0`, `lan0`) exist only in config, facts and the UI.

### 7.1 Ports, identity and roles

- At boot the binary enumerates netdevs, computes each port's stable identity (`/sys/class/net/*/device` PCI path on x86; DSA port label from the device tree), sorts, renames to `p0…pN` while the interfaces are still down, and compares with `identity/portmap`. A new or missing port is reported on the console and in the panel; roles are never guessed.
- Config maps roles to ports: a WAN is one port, optionally with an 802.1Q VLAN ID and a cloned MAC; a LAN is a set of members bridged as `br-<lan>` (bridge MAC = lowest member MAC, `vlan_filtering` on, default PVID 1, STP off by default). A member is a port untagged (`p6`) or a tagged VLAN on a port (`p6.224`, id 1..4094), created as the 802.1Q sub-interface `pN.V` and enslaved to the LAN's bridge (ADR-0017). A port is untagged in at most one LAN and tagged in any number, and never both in the same LAN; a physical port is a WAN or carries LANs, not both. A tagged frame for a VLAN no LAN carries reaches the port's filtering bridge and is dropped there.
- Link state, speed and duplex are facts from the netlink monitor; they feed the panel and WAN health.

### 7.2 WAN types (IPv4)

**DHCPv4 client** (wire format shared with the server): AF_PACKET in INIT/SELECTING, UDP with `SO_BINDTODEVICE` once bound; persisted client-id (`identity/`); INIT-REBOOT with the last lease after a reboot; options requested: subnet mask, router, DNS, domain name, broadcast, MTU, classless static routes (121, plus 249 for compatibility), NTP, renewal and rebind times; honours T1/T2 and lease expiry; publishes address, gateway, DNS servers, static routes and MTU as facts. Vendor class and hostname options are configurable.

**Static**: address, gateway, DNS from config.

**PPPoE** — a full PPP client:

- *Discovery* over AF_PACKET (`ETH_P_PPP_DISC`): PADI/PADO/PADR/PADS/PADT; optional service-name and AC-name filters (`service` and `ac` in `[wans.pppoe]`, absent = any); Host-Uniq; **RFC 4638 PPP-Max-Payload** requesting `min(1500, port MTU − 8)` when the port carries 1508-byte frames (the links reconciler asks for MTU 1508 on a PPPoE WAN's port and its parent; a NIC that refuses stays at 1500 and nothing above 1492 is offered; AAISP supports 1500), falling back to 1492; a PADS without the tag means 1492.
- *Kernel plumbing*: `socket(AF_PPPOX, SOCK_STREAM, PX_PROTO_OE)` + `connect(sockaddr_pppox{session, remote MAC, device})`; `open("/dev/ppp")` → `PPPIOCNEWUNIT`; a second `/dev/ppp` fd for the channel: `PPPIOCGCHAN` on the PPPoX socket, `PPPIOCATTCHAN`, `PPPIOCCONNECT` to the unit; MRU via `PPPIOCSMRU`, MTU via netlink. LCP and the authentication protocols (every protocol `0xc000` and above) are read and written as frames on the channel fd, the network control protocols (IPCP, IPV6CP) on the unit fd once the channel is connected, both polled; IP and IPv6 flow through the `ppp-<wan>` netdev in kernel: the kernel's unit, renamed, sized and brought up by the links applier (ADR-0023).
- *LCP*: MRU, magic number, authentication-protocol negotiation, echo request/reply keepalive (default 10 s interval, 3 failures), terminate. *Auth*: PAP and CHAP-MD5 (MS-CHAP not in MVP). *IPCP*: address plus primary/secondary DNS options. *IPV6CP*: interface identifier, after which the binary adds `fe80::<local-iid>/64` to the interface and a route to the peer's link-local address.
- Reconnect with exponential backoff (1 s doubling to 60 s between attempts, back to 1 s after a minute up, at once when carrier returns; 60 s after an authentication failure, since an AC may lock the account); handle AC-initiated PADT and LCP Terminate (our own termination is two Terminate-Requests, then PADT); publish session id, the AC, addresses, DNS, MTU, the interface identifiers and up-since as facts. The console says `pppoe wan0 session 0x0001 with 52:54:00:fe:00:01 ac "isp" max payload 1500`, `pppoe wan0 lcp up mru 1500 auth chap`, `pppoe wan0 auth chap ok as openfeo@isp.example`, `pppoe wan0 ipcp up 203.0.113.100 peer 203.0.113.1 dns 203.0.113.1`, `pppoe wan0 ipv6cp up local <iid> peer <iid>`, `pppoe wan0 down: keepalive lost (3 echoes) after 1234 s; retry in 1 s`; the password never.
- MSS clamping: `tcp flags syn tcp option maxseg size set rt mtu` in the forward chain, in both directions (`oifname` and `iifname`) of every WAN whose netdev the kernel shows with an MTU below 1500, PPPoE or not.

**VLAN-tagged WAN**: `vlan = V` on a WAN runs it on the `p0.101`-style sub-interface `pN.V`, under any of the above; everything downstream (routing, the DHCP client, the firewall zone, the console) names the sub-interface.

### 7.3 IPv6

**Two ways a prefix reaches the router.** The first-class path (M2 part 2) is a prefix the ISP routes to the router statically: `[wans.ipv6].prefix` names it, nothing on the wire announces it, and each LAN names its own /64 inside it (`ipv6 = "2001:db8:1:222::1/64"`: the router's address with the LAN's prefix, /64 only, validated inside the routed prefix and disjoint from the other LANs). The second (M2 part 3) is a delegated prefix (DHCPv6 IA_PD) on a WAN with `[wans.ipv6]` and no typed `prefix`: the WAN runs the DHCPv6 client beside the RA client, asks for a delegation of `pd_hint` bits (48 to 64; absent = 56) and an address, and each LAN takes the /64 at its assignment index inside every delegated prefix (`ipv6_index`, 1 to 65535, unique; absent = the LAN's 1-based position, so an owner who inserts LANs pins indexes to keep the others' prefixes). Index 0 is the router's: `<prefix>::1/128` on loopback, the preferred source of the IPv6 default route as the routed prefix's is. A delegation that is a single /64 goes whole to the lowest-index LAN (the router at `::1` on that bridge, no loopback address); a delegation too short for an index leaves that LAN without a /64 from it, said once on the console. A LAN whose `ipv6` is the word `none` carries no IPv6 at all. One WAN runs one path: a typed `prefix` means no delegation is asked for. Both paths feed the same RA server and the same firewall. At most one WAN carries `[wans.ipv6]` until M6 says what two mean.

**WAN IPv6 client** — one core per WAN with `[wans.ipv6]` (`mode = "auto"`; `"disabled"` runs nothing and may not sit beside a prefix or a LAN `ipv6`), in the odhcp6c mould, running on the WAN netdev (Ethernet or PPP), with kernel autoconfiguration disabled on that WAN (`accept_ra=0`, `autoconf=0`; `addr_gen_mode` stable-privacy on Ethernet with a secret generated once and persisted in `identity/`, written by the links applier before the port comes up; the IPV6CP identifier on PPP). A WAN without `[wans.ipv6]` is left to the kernel's defaults and boots exactly as before:

- *RS/RA processing*: solicitations three times four seconds apart, then RFC 7559 backoff capped at an hour; an advertisement counts only with hop limit 255 from a link-local source. Default router and lifetime (several routers rank by RFC 4191 preference, then recency); PIO (A flag → SLAAC address with an RFC 7217 stable IID, for /64 prefixes only, valid lifetimes under the two-hour rule of RFC 4862 §5.5.3; L flag → on-link route); MTU option, applied as the WAN's IPv6 MTU and never above the link MTU, which DHCPv4 or PPP sets; RDNSS/DNSSL (a link-local resolver is dropped with a console line); route-information options. Publishes one fact per WAN (router, with `None` once its lifetime lapses; addresses; on-link prefixes; routes; resolvers; search names; MTU) that changes only when its content does and leaves with the WAN's carrier. The routing reconciler installs the default route and withdraws it with the fact.
- *Typed default*: `[wans.ipv6].gateway` (link-local or global) replaces the advertised router for routing; the client still runs for the link address and the resolvers, and keeps soliciting at the RFC 7559 cap when the ISP never advertises. A global gateway outside every on-link prefix first gets a host route on the port, as IPv4 does.
- *The router's own address*: with a routed prefix, `::1` of the prefix's first /64 sits on loopback as the router's IPv6 address and the preferred source of the IPv6 default route; that /64 is reserved, so no LAN may use it and the prefix is at most a /63. The whole prefix gets a blackhole route (§7.4).
- *Learned facts wait for their route* (ADR-0019): the netlink monitor publishes the kernel's default routes as a fact. Resolvers a WAN learned (DHCPv4, RDNSS; IPCP and DHCPv6 later) join the forwarder's upstreams only while a default route of their family exists through that WAN, and the RA server's router lifetime follows the same route. Typed configuration is never gated.
- *DHCPv6*: on a WAN without a typed `prefix`, started on carrier without waiting for an advertisement's M or O flag: Solicit (RFC 8415 §15 timing, SOL_MAX_RT from the server) with IA_PD (an IAPREFIX hint of `pd_hint` bits), IA_NA, Rapid Commit, an ORO for DNS servers, domain list and SOL_MAX_RT, and Elapsed Time; Advertise ranked by preference; Request; T1 and T2 from the server (0 means 0.5 and 0.8 of the shortest preferred lifetime); Renew at T1 and Rebind at T2. Status codes: NoAddrsAvail keeps the delegation and drops the address, NoPrefixAvail is said once and soliciting continues, backing off from thirty seconds to SOL_MAX_RT, NoBinding restarts with Request, UnspecFail with Solicit, UseMulticast resends to the group. Reconfigure, Release, Decline and Confirm are neither sent nor honoured. Carrier loss keeps the binding and stops the timers; carrier back sends Rebind for every IA; a binding without carrier for two hours is dropped. The last binding is persisted in `leases/dhcp6-<wan>.toml` and, when its lifetimes have not lapsed and it belongs to this WAN and port, published at boot and Rebound on carrier, so the LANs keep their prefixes through a reboot. A prefix or address whose valid lifetime runs out or is set to 0 leaves the binding, and so the port (the kernel is told no lifetimes for the router's own addresses). Publishes the delegated prefixes and addresses with their lifetimes, the resolvers and search names, and the prefixes being deprecated.
- *Identity*: one DUID per router (DUID-UUID, or DUID-LL from the lowest physical port MAC), generated once and persisted in `identity/`, never derived from a PPP interface; IAIDs are derived, not stored: the first four bytes of SHA-256 over `pd:<wan>` and `na:<wan>`. The ULA /48 is `fd00::/8` with 40 random bits, generated once and persisted beside the DUID (`identity/ula`).

**LAN IPv6**:

- Once a WAN carries `[wans.ipv6]`, each LAN carries the /64 its `ipv6` names inside the routed prefix (part 2), one /64 from every delegated prefix (by `ipv6_index`) and one /64 from the per-router **ULA** /48 (RFC 4193, generated once, persisted), unless its `ipv6` is `none`; a prefix a LAN no longer holds stays for its two-hour deprecation. The router takes `::1` in each, and `<ula>::1/128` on loopback. Without `[wans.ipv6]` there is no ULA and nothing of this: a configuration that mentions no IPv6 is untouched.
- **RA server** per LAN with a prefix, unless the LAN says `ra = false` (hosts placed by hand, a DMZ): a PIO per prefix (A=1, L=1; valid 2592000 and preferred 604800, the RFC 4861 defaults, for a routed prefix and for the ULA; the remaining lifetimes of the delegation capped at those two for a delegated prefix, RFC 7084 L-13; preferred 0 and valid 7200 for a prefix whose WAN has no carrier or no IPv6 default route and for one being deprecated), RDNSS with the router's addresses in that LAN, the ULA one first because it survives renumbering, DNSSL, the MTU option with the LAN bridge's MTU, a route information option (RFC 4191) for the ULA /48 via the router at lifetime 1800 and medium preference, M=0 and O=1 (the stateless responder answers), router lifetime 1800 while the WAN that provides the prefix has carrier and a usable IPv6 default route in the kernel and **0 when it does not**, so hosts fall back to IPv4 cleanly. Timing per RFC 4861 §6.2: unsolicited every 200 to 600 s, the first three within 16 s, any change advertised at once under the 3 s floor, a solicitation answered within 500 ms; final advertisements with lifetime 0 when a LAN's advertising is switched off. Advertisements never leave on a WAN port, and the router accepts none from a LAN.
- **Stateless DHCPv6** responder on every LAN that advertises, for clients that ignore RDNSS: an Information-Request from a link-local source is answered with the router's DUID, the client's identifier, the router's addresses in that LAN as DNS servers (ULA first), the system domain and an Information Refresh Time of 86400 s; every other message type is ignored, since the advertisement says M=0.
- A prefix that disappears, or whose WAN goes down, is advertised with preferred lifetime 0 and valid lifetime 7200 for two hours, then dropped. Hosts cannot shorten a valid lifetime below two hours from an unauthenticated RA (RFC 4862 §5.5.3), so this is the fastest correct deprecation. The WAN's DHCPv6 client owns the two-hour list: a prefix that leaves its binding (lifetime 0, replaced, expired) is deprecated from that moment, and a change in the prefix list is advertised at once, which is what renumbers a LAN within seconds of the ISP's answer.
- **Source-based routing**: `ip -6 rule from <prefix> lookup <wan-table>` (priority 2000) for every delegated prefix, so traffic from a prefix leaves via the WAN that delegated it; `ip -6 rule from <prefix> unreachable` (priority 2000) for every prefix being deprecated, so traffic from it is answered with ICMPv6 destination unreachable instead of being forwarded to an ISP that would drop it (the router keeps its address on the deprecated /64 for the two hours, so the reverse-path check still passes the packet to the lookup that answers it). A down WAN's table gets `unreachable default`, so traffic from its prefixes fails fast instead of timing out. The ULA gets no source rule: it never leaves (§7.5).
- ICMPv6 follows RFC 4890: input from a WAN accepts destination unreachable, packet too big, time exceeded and parameter problem (types 1 to 4), neighbour solicitation and advertisement, router advertisement, MLD (130 to 132, 143) and, with `wan_ping`, echo under the same limit as IPv4; everything else from a WAN, redirects included, is dropped. A LAN reaches the router with any ICMPv6. Forwarded ICMPv6 errors travel as `related` with the flow they belong to; NDP and MLD are link-scoped and never forwarded; echo through the router follows zone policy. Link-local sources skip the WAN's loose reverse-path check (§7.4), which has no interface to resolve them against. IPv6 MUST NOT be broken by the default ruleset.

### 7.4 Routing and multi-WAN

- Tables: `main` (connected routes, LAN routes, the active WAN's defaults), one table per WAN (`100 + index`: that WAN's connected and default routes, IPv4 and IPv6). Rules, lowest first: `1000` fwmark `0x100 × (index + 1)` → WAN table (M6); `1500` `from all lookup main suppress_prefixlength 0`, so traffic between LANs and to on-link destinations resolves in `main` while a default route found there is suppressed and the lookup goes on; `2000` IPv6 source-prefix rules (M2 part 3: to the WAN's table, or `unreachable` for a deprecated prefix) and IPv4 `from <WAN address>` rules (M6); `32766` main. Routes and rules the router installs carry protocol 200 (`FRA_PROTOCOL` for rules) and the applier touches nothing else. The IPv6 half of a WAN's table exists from M2 part 3: its default route, or `unreachable default` while the WAN has no IPv6 default.
- Conntrack marks: the first packet of a flow is marked after routing with its egress WAN's mark (`ct mark set meta mark`); later packets restore it (`meta mark set ct mark`), so replies and the whole flow stick to one WAN. The router's own bound sockets use `SO_MARK` to select a WAN. Bit 30 of the packet mark (`0x40000000`) is no WAN's: the router sets it on a packet it forwards from a WAN to a LAN, after routing and after the firewall's verdict, so that the LAN side's way out can tell a download (§7.5). It steers nothing, it is never saved in a conntrack mark, and the per-WAN marks are masked clear of it.
- Health probes per WAN: ICMP echo and/or DNS queries to configurable targets, sockets bound with `SO_BINDTODEVICE` and `SO_MARK` so they test that WAN rather than the default route; up/down thresholds and interval configurable; a WAN with link down is down immediately.
- Failover: the highest-priority `up` WAN is active. On change: main default routes (v4 and v6) are swapped, conntrack entries carrying the dead WAN's mark are deleted via ctnetlink (mark-filtered flush), RA and DNS upstreams are reconciled, an event is emitted. Fail-back is immediate when a higher-priority WAN returns, subject to a configurable hold-down.
- Reverse-path filtering in nft, not sysctl: strict on LAN zones (`fib saddr . iif oif missing drop`), loose on WAN zones (`fib saddr oif missing drop`). Kernel `rp_filter` stays 0.
- Public IPv4 blocks (`[[public_ipv4]]`, §7.5): every declared block gets a blackhole route in `main` (protocol 200, metric 1000), so an address nobody answers for is dropped at the router and never sent back out the default route; a LAN's connected route inside the block wins while its bridge is up. A block belongs to the ISP account that routes it; M6 pins its egress to the WANs of that account. Until then it follows the active WAN.
- IPv6 (§7.3): the default route of a WAN with `[wans.ipv6]` goes via the advertised router or the typed gateway, metric the WAN's priority, with the router's loopback address as preferred source; the on-link prefixes and route-information routes the client learned follow it; the routed prefix and every delegated prefix get the same blackhole as a public IPv4 block, so a /64 no LAN uses is dropped here (the ULA gets none). Link-local IPv6 sources are exempt from the WAN's loose reverse-path check.

### 7.5 Firewall and NAT

- Zones: one per WAN, one per LAN, `router` (local input/output), and a reserved `vpn`. A LAN whose subnet lies inside a declared `[[public_ipv4]]` block is a **public LAN** (a DMZ of hosts with their own public addresses); a LAN in global unicast space that no block declares is a configuration error, never a silently translated LAN. Policies form a zone-pair matrix, written per source LAN as `reaches` (zone names: `"wan"`, other LAN names, or `"none"` for a LAN that initiates into nothing; absent means `["wan"]`): LAN→WAN accept by default; WAN→LAN drop; within one LAN always accept; LAN→LAN only when listed; a flow a port forward translated is accepted from a WAN, and from a LAN only when that LAN reaches the destination LAN (hairpin follows the policy). **Rules** (`[[firewall.rules]]`: `from` a zone, `to` an address, `a-b` range or CIDR inside one LAN, `proto` tcp/udp/icmp/any, `ports` as strings including `"a-b"` ranges) open single holes before the policy and never translate; they are how a DMZ host's ports are opened from the WAN and how one LAN reaches one host in another. Two rules from one zone whose targets and ports partly overlap are refused by validation, since the kernel refuses such interval elements (identical holes merge). A rule's `to` may be IPv6 (an address, range or CIDR inside one LAN's /64); the rule's family is its target's, `proto = "icmp"` means ICMPv6 for an IPv6 target, and overlap is judged within a family. WAN→router drop except the DHCPv6 client (UDP 546), ICMPv6 per §7.3 and optional ping, rate limited at 50/second with a burst of 100; LAN→router: DHCP, DNS, HTTPS, NTP, ICMP and ICMPv6 for a private LAN on both families; a public LAN gets ICMP and ICMPv6 always, DHCP, DNS and NTP over IPv4 only when it runs the DHCP server, DNS over IPv6 only when it advertises, never HTTPS.
- The ruleset is one `table inet openfeo` regenerated from the World and applied as a single libnftables batch: `add table inet openfeo; delete table inet openfeo;` followed by the full definition in the same buffer (the add/delete pair makes the replace idempotent and the batch makes it atomic). Named sets and maps hold zone pairs, port-forward targets, the translated subnets, the rules (concatenated interval sets per protocol), blocklists and WAN address sets; rule counts never grow with list sizes.
- Per-device traffic (M4 part 4a): beside the firewall's table the router owns `table inet openfeo_traffic` and `table netdev openfeo_traffic`, generated from the World like it and replaced only when their own definition changes (a LAN or a WAN added, removed or moved to another interface), so that a new firewall neither empties a counter nor lifts a cap. They count what the firewall accepted and the router forwards between a LAN and a WAN, both families together, by the device's hardware address: an upload at the forward hook, in a chain that runs after the firewall's, and a download at each LAN bridge's way out (the netdev egress hook), where it is told by the mark bit of §7.4. A device is an element its own packets make, kept for five minutes after its last one; the tables hold 4096, and past that a new device is forwarded and not counted. Traffic within a LAN, between LANs and to or from the router itself is neither counted nor capped, so the panel is never held. A **throttle** holds one device to a share of the line (1 to 99 percent of the line's `download_kbit` and `upload_kbit`, §7.8, each way): a named limit in bytes a second for each direction, reached through a map from hardware address to limit, above which packets are dropped. It is a cap and not a queue. It lasts until it is lifted or for a time counted on the clock that does not jump, is kept in `/state/throttles.toml` and not in the config, survives a restart, and takes effect at once with no confirm window (§5.5 is for config). "The line" is the WAN that carries the IPv4 default route, else the one that carries the IPv6 default route, else the configured WAN of the lowest priority. What the kernel and libnftables allow of this is in ADR-0028.
- NAT: IPv4 masquerade per WAN for the private LANs' subnets only (a public LAN leaves with its own addresses); port forwards as `dnat` maps keyed on the router's own addresses, or on a public-block address the forward names (`address`), with **hairpin** (LAN clients reaching a forwarded port via that address are DNATed and SNATed to the router); no IPv6 NAT.
- ULA never crosses a WAN (RFC 4193 §4.3): a forwarded packet with a ULA source or destination leaving by a WAN is rejected with ICMPv6 no-route, so a host that picked a ULA source for a global destination fails fast and falls back; a packet arriving on a WAN with a ULA source is dropped. The WAN input accepts UDP to port 546 (the DHCPv6 client's replies arrive unicast and conntrack does not pair them with the multicast Solicit) beside port 68; UDP 547 is a service of every advertising LAN. A rule's IPv6 target may be a ULA address, placed on the LAN whose ULA /64 holds it.
- Flowtable `ft` over the physical LAN and WAN ports with software offload for established flows (kernel ≥ 5.13 handles PPPoE and VLAN encapsulation); verified in the harness. A flow it carries is still counted and still capped per device, as above; how is settled with the flowtable in M6. Hardware offload is a per-WAN choice that disables CAKE on that WAN.
- Logging rules use `log` with `limit`; the binary reads `/dev/kmsg` into the log ring, so firewall logs appear in the panel.
- Conntrack sizing: `nf_conntrack_max` from RAM (16k per 64 MiB, capped), hashsize accordingly; default timeouts.

### 7.6 DHCPv4 server

Per LAN: pool range, lease time, static leases (by MAC, optionally client-id) with hostnames, options router/DNS/domain (`home.arpa` default)/NTP (optional), classless routes optional; DHCPINFORM answered; conflict detection by ARP probe before offer (SHOULD); lease DB persisted (§5.2) and published as facts for DNS and the panel; hostnames sanitised to DNS labels. Each lease records when its device first took the address it holds (its joined time). A renewal keeps it, and so does a device that asks again for the address it still holds; a lease that ran out or was released and is taken again, or a device moved to another address, has joined anew. The joined time is in the lease database and in the published fact.

### 7.7 DNS forwarder

- Listens on every LAN address (v4 and v6), UDP and TCP 53; caches by TTL with negative caching (RFC 2308); EDNS0 with a 1232-byte UDP buffer; truncation → TCP retry; no recursion; DNSSEC bits passed through, no validation in MVP. Cache size scales with RAM.
- Upstreams: user-configured (IPv4 or IPv6 addresses), then the active WAN's learned ones (IPCP, DHCPv4, RDNSS, DHCPv6), each learned family joining only once its default route exists (§7.3); the router's own names answer AAAA for every address a LAN carries (routed, delegated, loopback, ULA last; never a deprecated one) and the forwarder listens on each; DNS-over-TLS upstreams SHOULD be supported since rustls is already linked.
- Local zone: `<hostname>.<domain>` A records from leases, `[[dns.records]]` typed by the owner (`name` a label under the domain or a full name ending in it, `address` IPv4 or IPv6, so A or AAAA; unique per name and family), PTR reverse zones for the private LANs' subnets and for public LANs that run the DHCP server (the router names their hosts; a public LAN without it leaves its reverse zone to the ISP), PTR for the router's own IPv6 addresses and for records inside a LAN's /64, the router's own name with A and AAAA (its LAN addresses and its loopback address); static leases resolve even before they are active. Nothing is learned about LAN hosts' IPv6 addresses: a client that must resolve over IPv6 gets a record.
- **Rebinding protection**: upstream answers containing RFC 1918, shared (100.64/10), link-local, ULA, loopback, broadcast, the private LANs' subnets or the router's own addresses (LAN and WAN, both families) are dropped unless the name is on a configured allow-list. A public LAN's addresses, and a LAN's /64 from a routed prefix, are valid answers.
- Blocklists (the Rustik Block design) slot in as named sets consulted before forwarding, answering NXDOMAIN or `0.0.0.0`/`::`.
- Implementation MAY use `hickory-proto` for wire format or an in-tree parser; either way the parser has a fuzz target.

### 7.8 Shaping (CAKE)

Per WAN, egress only in the MVP: a `cake` root qdisc on the WAN's egress netdev (`ppp-<wan>`, `pN.vid` or `pN`) with `bandwidth`, `overhead`/`mpu` derived from a link preset (`ethernet`, `vdsl-ptm`, `docsis`, `custom`) to which the generator adds 8 bytes for PPPoE and 4 per VLAN tag, plus `nat`, `wash`, `diffserv3`, `triple-isolate`, optional `ack-filter`, `split-gso` on. Attributes are encoded from `include/uapi/linux/pkt_sched.h` (`TCA_CAKE_*`) on top of `netlink-packet-route`; qdisc statistics are read on a timer for the panel. Download shaping via IFB is post-MVP; the data model carries both directions now. `[wans.shaping]` holds what the line carries, `download_kbit` and `upload_kbit` (each 64 kbit/s to 100 Gbit/s, either without the other), from M4 part 4a, where a per-device throttle is a share of them (§7.5) and the dashboard says how full the line is; the router cannot read them off the line. CAKE takes its bandwidth from `upload_kbit` and brings its own fields to the table in M6.

### 7.9 Performance levers the binary sets

Flowtable software offload (§7.5); IRQ affinity spreading NIC queues across cores (`/proc/irq/*/smp_affinity`) and RPS/XPS via sysfs; NIC ring sizes via ethtool netlink; conntrack sizing; `net.core` buffer sizes; `tcp_mtu_probing` on. Throughput is a kernel/NIC/CPU property; CAKE caps a WAN at roughly one core.

### 7.10 Time

SNTP client (RFC 4330) to configured servers (default `pool.ntp.org` names resolved through the forwarder) over the active WAN; steps once at boot, then slews; refuses to set a time earlier than the build timestamp; on boards without an RTC the build timestamp is the floor until sync. TLS verification and updates wait for `time.synced`.

## 8. API, configuration and web panel

### 8.1 Schema

- `proto/openfeo/v1/*.proto` is the single source of truth: `config.proto` (the whole config), `state.proto` (live facts and counters), `events.proto`, `api.proto` (services). `buf lint` and `buf breaking` run in CI; field numbers are never reused, removed fields are `reserved`, `optional` is used wherever unset differs from zero.
- Rust: `prost` + `pbjson` (canonical JSON mapping) generated in `build.rs`. TypeScript: `protobuf-es` via `buf generate` into `web/client/src/gen/`, with the plugin taken from the workspace's own `node_modules`; like the Rust types, the generated code is built and not committed.
- Semantic validation (CIDRs, overlaps, port ranges, unique names, pool inside subnet, role/port consistency) lives in `openfeo-config::validate` and is used by file load, `ApplyConfig` and the panel's preview. Errors are structured (`path`, `code`, `message`). Protobuf types alone do not validate anything.

### 8.2 Config file

`/state/config.toml`, keyed by proto field names (snake_case), parsed through `pbjson` into the `Config` type. `config_version` is a top-level integer; `migrate(n → n+1)` functions run at load and the original is kept as `config.toml.bak.<n>`. Secrets (PPPoE password, admin hash) live in the same file at mode 0600. Shape:

```toml
config_version = 1

[system]
hostname = "openfeo"
domain = "home.arpa"
timezone = "Europe/London"
ntp_servers = ["0.pool.ntp.org", "1.pool.ntp.org"]

[admin]
password_hash = "$argon2id$..."

[[ports]]                  # identity -> kernel name
id = "pci-0000:02:00.0"
name = "p0"

[[wans]]
name = "wan0"
port = "p0"
vlan = 0                   # 0 = untagged
priority = 10
# exactly one of [wans.static], [wans.dhcp], [wans.pppoe] is present and selects the WAN type
[wans.pppoe]
username = "..."
password = "..."
# service = ""             # a service name to insist on; absent = any
# ac = ""                  # an access-concentrator name to insist on; absent = any
# [wans.static]            # a static WAN instead: address = "203.0.113.10/24", gateway = "203.0.113.1", dns = ["203.0.113.1"]
# [wans.dhcp]              # a DHCP WAN instead; optional hostname = "myrouter", vendor_class = "OpenFeO" (sent only when set)
[wans.ipv6]
mode = "auto"              # auto | disabled; absent = auto
prefix = "2001:db8:1::/48"   # the block the ISP routes to this router (§7.3); each LAN names its /64 inside it
# gateway = "fe80::1"      # a typed default; absent = learned from the ISP's advertisements
pd_hint = 56               # the delegation length asked for when no prefix is typed; absent = 56
[wans.probe]
targets = ["1.1.1.1", "9.9.9.9"]
interval_secs = 5
[wans.shaping]
download_kbit = 900000     # what the line carries each way (§7.8); a throttle is a share of these
upload_kbit = 110000
link = "ethernet"          # ethernet | vdsl-ptm | docsis | custom; PPPoE/VLAN overhead added automatically

[[public_ipv4]]            # a block the ISP routes to this router (§7.4, §7.5)
prefix = "192.0.2.232/29"  # a LAN numbered from it is a public LAN: no NAT, inbound by rule
[[public_ipv4]]
prefix = "192.0.2.248/29"  # addresses for port forwards

[[lans]]
name = "lan0"
ports = ["p1", "p2", "p3"]
ipv4 = "192.168.1.1/24"
ipv6 = "2001:db8:1:222::1/64" # the router's address and the LAN's /64, inside [wans.ipv6].prefix; advertised unless ra = false
ipv6_index = 1             # this LAN's /64 in every delegated prefix and in the ULA; absent = the LAN's position
reaches = ["wan", "guest"] # zones this LAN may initiate into: "wan", LAN names, or "none"; absent = ["wan"]
[lans.dhcp]
range = ["192.168.1.100", "192.168.1.250"]
lease_secs = 43200
[[lans.dhcp.static]]
mac = "aa:bb:cc:dd:ee:ff"
ip = "192.168.1.10"
hostname = "nas"

[[lans]]
name = "guest"
ports = ["p3.223"]         # tagged VLAN 223 on p3, which carries lan0 untagged (§7.1)
ipv4 = "192.168.2.1/24"
ipv6 = "none"              # IPv4 only: no ULA, no delegated /64, no advertisements

[[lans]]
name = "dmz"
ports = ["p4"]
ipv4 = "192.0.2.233/29"    # inside a declared block: a public LAN
ipv6 = "2001:db8:1:232::1/64"
ra = false                 # hosts placed by hand: no advertisements on this LAN

[firewall]
wan_ping = false           # answer ICMP echo on WAN zones (rate limited)
[[firewall.port_forwards]]
name = "nas-ssh"
# address = "192.0.2.249"  # a public-block address to listen on; omitted = the WAN address
proto = "tcp"              # tcp | udp
port = 2222                # never one of the router's own ports (53, 67, 68, 80, 123, 443)
to = "192.168.1.10"        # inside a LAN subnet
to_port = 22               # 0 = same as port
[[firewall.rules]]         # a hole, never a translation (§7.5)
name = "dmz-web"
from = "wan"               # "wan" or a LAN name
to = "192.0.2.234-192.0.2.238"  # an address, an a-b range or a CIDR inside one LAN
proto = "tcp"              # tcp | udp | icmp | any
ports = ["80", "443"]      # tcp/udp only; "1000-1010" is a range
[[firewall.rules]]
name = "dmz-web6"
from = "wan"
to = "2001:db8:1:232::10"    # an IPv6 target: the rule's family is its target's
proto = "tcp"
ports = ["80", "443"]

[dns]
upstreams = []             # empty = learned from the active WAN; IPv4 or IPv6 addresses
blocklists = []
[[dns.records]]            # a typed name: A or AAAA by the address (§7.7)
name = "www"               # a label under [system] domain, or a full name
address = "2001:db8:1:232::10"

[updates]
channel = "stable"
auto = true
confirm_after_secs = 300
```

The TOML is the pbjson JSON mapping of `Config` spelled in TOML: enum-like choices are `oneof` tables, so a WAN's type is whichever `[wans.<kind>]` table is present, and unknown keys are rejected by name.

The admin password is set and changed by rewriting the one key `[admin] password_hash` in place, atomically, leaving the rest of the file (comments, order) as it was; with no file yet, the first-boot defaults are written out with the hash. **A refused config keeps its password**: when the file parses as TOML but is refused, its hash is honoured while the router runs on first-boot defaults, and changing the password edits the key in that file. A first password is offered when no hash is set and the file, if there is one, parses; over a file that is not TOML nobody can log in and none is offered (the way out is §5.6's console menu).

### 8.3 Transport

- One HTTPS listener (default 443, LAN addresses only): panel assets, `POST /api/login`, `GET /ws` (binary WebSocket), gRPC multiplexed by `content-type: application/grpc` for CLI, scripts and fleet tooling, and `?format=json` on the HTTP mirrors of read-only calls for debugging via the canonical JSON mapping. Port 80 redirects to HTTPS.
- WebSocket envelope:

  ```proto
  message ClientMsg {
    uint32 id = 1;
    oneof body { Auth auth = 2; Subscribe subscribe = 3; Unsubscribe unsubscribe = 4; Request request = 5; }
  }
  message ServerMsg {
    uint32 id = 1;  // 0 = unsolicited push
    oneof body { Response response = 2; Event event = 3; Telemetry telemetry = 4; Error error = 5; }
  }
  ```

  The first client frame MUST be `Auth{token}` within 5 s or the socket is closed. Subscriptions are per topic (interface counters, qdisc stats, WAN state, leases, log tail, capture stream); telemetry is coalesced per subscription so a slow browser only ever receives the latest snapshot.
- Services (gRPC and WS `Request` share message types): `Auth` (Login, Logout, ChangePassword); `Config` (Get, Validate, Apply{immediate, timeout, tag}, Confirm, Revert; Backup{passphrase} and Restore with M5); `State` (Get, Subscribe); `Diagnostics` (Ping, Traceroute, CaptureStart/Stop, DumpRoutes, DumpNeigh, DumpConntrack, DumpRuleset, SupportBundle); `System` (Reboot, CheckUpdate, InstallUpdate, FactoryReset, Logs).
- In the schema each service carries the `Service` suffix (`AuthService`, `StateService`, and so on) and each call has a request and a response message of its own, as `buf lint`'s `STANDARD` rules ask: a service and a message cannot share a name in one package. `AuthService` also has `SetInitialPassword`, allowed only while no password is set; `StateService` is `GetState` and `Subscribe` (a server stream over gRPC).
- `ConfigService` (M4 part 2a) is `GetConfig`, `ValidateConfig`, `ApplyConfig`, `ConfirmConfig` and `RevertConfig`. A config is read without its secrets (the admin's password hash, a PPPoE password) and with a tag that changes when the config does; an apply never changes the hash, and an empty PPPoE password on a WAN that is already PPPoE under that name keeps the one in force. An apply is commit-confirmed unless it says `immediate`, so that a request that says nothing gets the countdown. A validation answers the violations, or else what the change interrupts (its effects) and whether it moves the caller: whether the caller's connection will drop, whether the caller's LAN changes its IPv4 subnet, and where the router will then be found on that LAN. An apply answers once the config is published, so an apply that takes away the address it arrived at may never be answered: a client told that its connection will drop does not wait for the answer, and finds the router, the pending change and the new tag at the address the validation named. The same holds for a revert asked at an address the pending change gave the router. Each of the three (apply, confirm, revert) runs to its end once begun, whether or not its caller is still there. An API task that is restarted while a change is pending goes back to the confirmed config at once.
- HTTP calls beside `POST /api/login`: `GET /api/status` (no login: hostname, domain, whether a password is needed, whether the config was refused, the TLS fingerprint), `POST /api/password` (the first password), `GET /api/state`. Bodies are protobuf; `?format=json` on a GET or a JSON `content-type` on a POST switches that call to the canonical JSON mapping. A token travels as `Authorization: Bearer`.
- Topics in M4 part 1: `state` (the whole `State`, now and after every change) and `counters` (once a second), both coalesced: the socket's writer holds at most one unsent push per topic and a newer one replaces it; and `events`, queued 256 deep per socket, with a backlog of recent events on request; a socket that falls further behind is told so (`DATA_LOSS`) and keeps receiving. A WebSocket carries binary frames up to 1 MiB; the server pings every 20 s; at most 16 sockets and 16 subscriptions each.
- M4 part 3a: `StateService` gains `GetLeases` (every LAN's DHCPv4 leases, at most 4096, the newest by joined time when there are more, with the router's clock) and `GetHistory` (the last hour of the named links' byte counters, at most eight links a call); and the topic `leases`: the whole table when subscribed and whenever a lease in it changes, coalesced as `state` is.
- M4 part 3b: `State` says which resolvers the forwarder is asking, in the order it asks, each with the WAN it was learned from, or none when the owner typed it. `SystemService` begins with `Reboot`: it needs a session, answers, and about a second later begins the restart of §6.3. It makes no event, and is logged with the address it was asked from.
- M4 part 3c: `DiagnosticsService` begins with `DumpRoutes`: every route the kernel holds, both families and every table, each with its table by name (`main`, `local`, a WAN's name for that WAN's own), its interface by name and who installed it. `SystemService` gains `Logs`: the newest lines of the log that match a level (it and everything more serious) and a text (anywhere in the line, without regard to ASCII case; a text of more than 256 bytes is refused), at most 1000 a call, with whether older lines match and the router's two clocks; a caller reaches further back by the number of the oldest line it has. The topic `logs` sends every line written after the subscription, in batches of at most 256 lines and at most ten a second. It is queued as `events` is: a reader more than 1024 lines behind is moved up to there, is told so (`DATA_LOSS`, which now names the topic it is about) and keeps receiving. Sending the log writes no line of it.
- M4 part 4a: `TrafficService` is `GetTraffic` (the newest read of every device's counters), `ThrottleDevice` (a hardware address, a share from 1 to 99 percent, and seconds, 0 for until it is lifted and at most 720 hours; a second throttle of one device replaces the first wholly, and the router holds at most 256) and `LiftThrottle` (which succeeds for a device that is not held). Each needs a session; a throttle and a lift are logged with the address they were asked from and make the events `traffic.throttled` and `traffic.lifted`. A throttle is refused while the line's speed is not set in both directions. The topic `traffic` is every device seen in the last five minutes and every throttled one, once a second, coalesced as `counters` is: for each its hardware address, the LAN it was last seen on, the bytes to and from it through a WAN since the router started (they only grow) and when they last moved, stamped on the clock `counters` uses. Names and addresses are not in it: a reader joins it to the leases by hardware address. `State` lists every throttle with its share, when it ends, the caps the kernel holds and, when it is not in force, why (the line's speed is not set, or the kernel does not have the caps), and marks the WAN that is the line with what its config says it carries.

### 8.4 Panel

Vue 3 + TypeScript, built with Vite, embedded into the binary at build time. Pages: first-boot wizard; dashboard (per-WAN state, throughput, CAKE stats); ports and roles; WANs; LANs and DHCP (leases, static leases); firewall (zone matrix, port forwards, rules); DNS (upstreams, blocklists, local names); shaping; system (updates, backup/restore, password, time, reboot); logs; diagnostics. Every config change goes validate → apply with commit-confirm → confirm. The token is held in memory or `sessionStorage`, never a cookie.

How the panel changes config (M4 part 2b): it holds one draft of the whole config in the tab's memory and sends the whole config back, so what no page shows is carried through unchanged. A bar on every settings page counts the changes and offers Discard and Apply changes. One dialog lists every change before and after, what the router says it interrupts, and, when the change moves the address in use or the caller's subnet, where to come back to. The apply is commit-confirmed unless "Apply immediately, no confirmation countdown" is ticked, and the box is clear every time the dialog opens. While a change is pending every page of every session shows the time left, with Confirm and Revert now. A change that is reverted leaves its changes as a draft in the tab that made it. A LAN's renumbering carries along every IPv4 address in the config that lay in its subnet, each one listed in the dialog; while two LANs are in one subnet, as they are half way through being swapped, a LAN's own pool and reservations follow that LAN alone, and an address that points into the other LAN stays with it. The panel never stores a typed PPPoE password: it is in the draft, in the tab's memory, until it is applied.

Status and leases (M4 part 3a): the dashboard draws each WAN's download and upload for the last five minutes or the last hour, marks where the WAN came back, says the hour's peak, and lists the five newest leases. Leases is a page of its own: every LAN's leases, newest first, filtered by name, address or MAC, with ages counted on the router's clock; Reserve on a row adds a reservation to the draft.

The settings pages (M4 part 3b): Firewall is a grid of which LAN may start connections to the internet and to each other LAN, port forwards and rules as tables edited in place, and whether the router answers ping from the internet. DNS is the owner's resolvers and whether the WAN's are used too, with the resolvers in use now; local names; and, under Advanced, the names let through the rebinding guard. System is the hostname and domain, the time servers and whether the clock is set, the password, restarting, and the version, uptime, certificate fingerprint and notices. A change of password and a restart are not part of the draft: each is a call of its own, made at once. A LAN that a forward, a rule or another LAN's tick points into can be removed once the draft has none of them.

The views (M4 part 3c): Routes lists the main table and each WAN's own, one family at a time, each route with the WAN or LAN it belongs to, and leaves out the kernel's local table and the link-local and multicast entries every interface has. Ports is the port strip and a table of each port's link, what uses it, its MAC, its bus path and the bytes it has received and sent since the router started. Logs follows the log as it is written: a level shows itself and everything more serious, a text filters, Pause holds the view, Earlier lines reaches back and Download saves the whole log. A line's time is counted back from the router's two clocks, so a line written before the clock was set shows the time it was written. None of the three edits anything.

The web side is three npm packages in one workspace under `web/`, so that the panel is the API's first consumer and not its only description:

- `@openfeo/client` is the wire: the envelope, the session, subscriptions, reconnecting. It has no Vue in it and no DOM beyond `fetch` and `WebSocket`, and runs in a browser and in Node.
- `@openfeo/ui` is the look: the tokens, the `ofo-*` stylesheet, the fonts and Vue components that take plain props. It knows nothing of the API.
- `web/panel` is the app: the pages that join the two. It holds no protocol code, and no CSS beyond page layout.

A lint script enforces the rule between them: `web/ui` does not import the client, `web/client` does not import `vue`, and the panel reaches the generated message code only through the client.

Navigation, in this order: Dashboard; **Network**: WAN, LAN & DHCP, Leases, Traffic, Firewall, DNS, Routes; **Router**: Ports, Logs, Diagnostics, System. Reboot, the password and the notices live under System; shaping joins with M6. A page appears in the sidebar in the milestone part that builds it and not before. Traffic (M4 part 4a) lists what each device is moving through the line, heaviest first, and holds one to 10, 25, 50 or 75 percent of it in one click, for a number of hours or until lifted as the choice above the table says; a throttle is in force at the click and is no part of the apply flow. The dashboard says how full the line is and lists the busiest devices, and the WAN page takes the line's speed, which is config and goes through apply and confirm like any other.

Names on screen: a WAN or LAN is titled by its name in the config (`wan0`, `lan0`, `iot`); the kernel interface is a fact beside it, in mono (`ppp-wan0 on p0.911`, `br-lan0`); physical ports are `p0…pN`. Status is always a word with a colour, and a number always has its unit.

## 9. Security requirements

- No shell, no SSH, no debug listeners, no telnet, no serial login. The console menu is the only local interface and has no free-form command input.
- Admin password: Argon2id with OWASP-recommended parameters; login rate-limited per source address with exponential backoff; tokens are 256-bit random, stored hashed, expire after inactivity; `ChangePassword` revokes other sessions.
- In numbers: Argon2id at 19 MiB, 2 passes, 1 lane; a password is 12 to 256 characters with no other rule; one verification runs at a time; a wrong password makes its source (an IPv4 address or an IPv6 /64) wait 1 s, doubling to 5 minutes, forgotten after 15 quiet minutes, 1024 sources remembered; at most 16 sessions, kept in memory only (a restart of the router process logs everyone out), each lapsing after 30 minutes idle, where a request or a connected WebSocket is activity; these timers run on the monotonic clock.
- TLS: rustls only; ECDSA P-256 self-signed certificate and key generated at first boot (`rcgen`), persisted in `/state/tls`, fingerprint shown on the console and in the panel; regenerated when the hostname changes. ACME DNS-01 is post-MVP.
- The listener bounds what a client can hold without a password: 64 connections in all and 8 from one source; a connection's first bytes are due within 10 s of its handshake and it may not then go quiet for 60 s (HTTP/2 keep-alive and the WebSocket's pings keep a healthy long-lived one talking); a plain HTTP call must be complete within 30 s; 16 requests at once on one HTTP/2 connection. A WebSocket or a gRPC stream takes one of the 16 places only once it has authenticated, and a socket that never does is closed after 5 s. One password is checked at a time per source: a burst of attempts is one attempt, and the rest are told to wait.
- A request that carries an `Origin` from another site is refused, and a POST must be `application/json` or `application/x-protobuf`: a page on another site cannot send either without asking first, so it cannot set the first password of an unclaimed router.
- The certificate names the hostname and `<hostname>.<domain>`, carries the `serverAuth` extended key usage and is valid for 825 days (macOS refuses others outright; ADR-0024). It is reissued with the same key when its names change, when the clock is synced and fewer than 60 days remain, and once after the clock first syncs if it was issued on a guess that a correct clock calls expired or not yet valid; its not-before is a day before now, or a day before the build's epoch while the clock is unknown.
- Web: `Origin` on the WebSocket upgrade MUST match the router's own names and addresses; `Host` header validated; strict CSP; `X-Frame-Options: DENY`; no CORS allow-list; the panel is served only on LAN zones unless explicitly enabled per WAN.
- A WebSocket upgrade with no `Origin` is not from a browser and goes on to the token check. `Host` must be one of the router's two names, or an address literal the kernel holds; anything else is answered 421. Beside the firewall, the listener itself accepts a connection only from a client inside a private LAN (its IPv4 subnet, one of its IPv6 /64s, or a link-local address on its bridge).
- DNS rebinding protection as in §7.7.
- Default firewall: deny inbound on WAN, with IPv6 exactly as safe as IPv4.
- Updates: manifest and image signatures verified before anything is written; a verification failure is an event, never a silent retry loop.
- Backups are encrypted (Argon2id-derived key, XChaCha20-Poly1305, or `age`); the export dialog refuses an empty passphrase.
- Secrets are never logged; the support bundle redacts them.
- Memory safety: `#![forbid(unsafe_code)]` in every crate except `openfeo-init`, `openfeo-nft` and `openfeo-net` (ADR-0013: AF_PACKET addresses and the ICMPv6 socket options of the NDP driver), where `unsafe` is confined to small modules with `// SAFETY:` comments; every parser is fuzzed in CI.

## 10. Observability and diagnostics

- Logging through `tracing`: structured events into an in-memory ring (default 8 MiB), each line with a number that only grows, the time since the kernel booted and its level. The router's own lines are kept from DEBUG up and other crates' from INFO up; a line is at most 16 KiB and stays one line that reads as what it holds: a control character in it and one that a display does not show (the ones that reorder text, the ones with no width) are each written as their escape. The ring is exposed over the API with level filters, and its lines from INFO up are also written to `/dev/kmsg` so the serial console shows them; the ring is persisted to `/state/log` at clean shutdown; kernel panics are captured via pstore and attached to the next support bundle. Remote syslog and OTLP are post-MVP.
- Telemetry: interface counters, per-device byte counters (§7.5, read from the kernel's own tables), qdisc statistics, conntrack count, CPU/memory/temperature, WAN RTT from probes, read from netlink and sysfs on a timer. Never per packet in userspace.
- Event-bus topics (stable names, used by the panel and later by packages): `wan.{name}.{up|down|addr|prefix}`, `lan.{name}.lease.{granted|released}`, `config.{applied|confirmed|reverted|discarded}`, `traffic.{throttled|lifted}`, `update.{available|installed|rolled_back}`, `health.{ok|degraded}`.
- Events for facts are derived where the World is published (§6.2), so a change and its reversal between two looks are both reported; an event carries a topic, fields with the values, the wall time and the time since the kernel booted (the wall clock may be the build's epoch until SNTP answers). Interface counters, the per-device counters and the conntrack count are read once a second. The last hour of each link's byte counters is kept in memory, so that a chart opens with it; nothing else is kept, and the router computes no rates. To the API the router is healthy when no subsystem is degraded or wedged and no task is dead, which is stricter than what keeps the watchdog petted. The state says when a change of config is pending: its effects, when it was applied and when it reverts, both on the clock since boot.
- Diagnostics (panel and API): ping/traceroute from the router bound to a chosen WAN; **packet capture** on any interface (AF_PACKET `TPACKET_V3` ring, snaplen and rate caps, simple host/port filters) streamed as pcapng over the WebSocket and downloadable; dumps of routes, rules, neighbours, conntrack and the live ruleset (`list ruleset` through libnftables JSON); support bundle = config (redacted), identity, dumps, logs, pstore, versions, port map.

## 11. Test strategy

- **Unit**: sans-IO cores against synthesised and recorded packets (`tests/fixtures/*.pcap`; no credentials committed); property tests (`proptest`) on parsers; reconcilers against World fixtures with `insta` snapshots of desired state (ruleset JSON, route sets, RA contents).
- **Fuzzing**: `cargo fuzz` targets for every parser (DHCPv4, DHCPv6, ND/RA, PPPoE, LCP/IPCP/IPV6CP/PAP/CHAP, DNS, config TOML), run in a nightly CI job with a checked-in corpus.
- **Harness** (`harness/`): the router runs in QEMU (KVM when the runner has it, TCG otherwise; i6300esb watchdog; virtio-net ports `p0` = WAN A, `p1` = WAN B, `p2` = LAN, and `p3` = a second LAN namespace `lan1` for the scenarios that ask for two LANs) attached through tap devices to network namespaces on the CI host. ISP namespaces run **reference daemons**: Kea (DHCPv4; DHCPv6 IA_NA and IA_PD), radvd, `pppoe-server` + pppd (PAP/CHAP, IPCP, IPV6CP, RFC 4638), with radvd and Kea's DHCPv6 server started on the ISP's PPP interface once a session is up for RA and PD over PPP (the sandbox mounts a tmpfs over `/etc/ppp` for pppd's secrets, and `/dev/ppp` must be open to the user: CI grants it), plus HTTP and DNS targets. The LAN namespace runs a Rust test client (DHCPv4, SLAAC/DHCPv6, DNS, HTTP); for SLAAC the namespace's own kernel is the reference client and `rdisc6` (ndisc6) reads the advertisements' options, while radvd advertises on the ISP side; for stateless DHCPv6 busybox's `udhcpc6` is the reference client; the prefix-change scenario restarts Kea with another delegation pool, so the router's Renew meets a server with no binding. Scenarios: link flap, lease expiry, prefix change, PADT, ISP down/up, power cut during update, broken-image rollback.
- **Panel**: `@openfeo/client` has unit tests under `vitest` against a scripted socket, and integration tests that run in Node inside the harness's LAN namespace against the VM. The panel has Playwright end-to-end tests against the harness VM: Chromium inside the LAN namespace, reaching the router by its name.
- **CI matrix**: `cargo test`, `cargo clippy -D warnings`, `cargo deny check`, `buf lint` and `buf breaking`, kernel build (cached), image build, harness scenarios for every completed milestone, nightly fuzz.

## 12. Milestones

MVP = M0–M6 green in CI plus 30 days of dogfooding on the AAISP line. A milestone may not start until the previous one is green.

| # | Scope | Acceptance (in the harness unless stated) |
|---|---|---|
| **M0 Harness and skeleton** | Workspace, CI, `required.config`, x86 kernel build, initramfs, PID 1 (mounts, watchdog, supervisor, console log), harness with one ISP namespace and a LAN namespace, `openfeo.mode=vm` | VM boots to PID 1 in CI, logs version and port map; child restart observed after kill; watchdog reboot observed when heartbeats stop |
| **M1 IPv4 router** | Port identity and roles, LAN bridge, DHCPv4 client, static WAN, World/reconcile/apply loop, netlink monitor, libnftables ruleset (zones, masquerade, port forwards, hairpin), DHCPv4 server with static leases, DNS forwarder with local names and rebinding protection, SNTP, config load/validate/migrate, kernel-option check | LAN client gets a lease, resolves `nas.home.arpa`, fetches HTTP from the ISP side through NAT; port forward reachable from WAN and via hairpin; WAN lease renews; WAN link flap recovers; a child crash does not interrupt forwarding |
| **M2 IPv6** | Part 1 (IPv4 groundwork): LAN VLANs (`pN.V` members), 802.1Q WAN, routed public IPv4 blocks with public LANs, per-LAN `reaches`, firewall rules. Part 2 (a statically routed prefix, first class): WAN IPv6 link (RA, SLAAC, DUID persistence), the ISP's routed prefix (`2001:db8:1::/48` in the examples) cut into per-LAN /64s chosen in config, RA server switchable per LAN, DNS AAAA records and IPv6 upstreams, the v6 firewall mirroring the v4 zones, `reaches` and rules, ICMPv6 policy. Part 3 (other ISPs): DHCPv6 NA/PD, ULA, stateless DHCPv6, source-based rules, deprecation | Part 1: a tagged client leases from its own LAN and reaches only what its LAN reaches; a DMZ host with a public address is reached from the ISP side only through a rule and leaves untranslated; a forward on a public address reaches a LAN host. Part 2: a LAN client gets a GUA from its LAN's /64 and reaches an ISP-side v6 server through the routed prefix; a DMZ host's AAAA resolves and the host is reached from the ISP side only through a rule; WAN v6 loss → router lifetime 0 within one RA interval. Part 3: a LAN client gets a GUA from the delegation; ISP changes the prefix → LAN renumbered within 10 s, old prefix deprecated, traffic from it receives ICMPv6 unreachable |
| **M3 PPPoE** | Discovery, LCP, PAP/CHAP, IPCP, IPV6CP, kernel plumbing, keepalive, reconnect, RFC 4638, MSS clamp (the 802.1Q WAN landed in M2 part 1) | v4 and v6 over PPP against `pppoe-server`/pppd at MTU 1492 and 1500; AC-initiated PADT and LCP echo failure both recover; a wrong password backs off and is reported; prefix delegation over PPP works |
| **M4 API and panel** | Part 1 (API and a first look): 1a the schema for state, events and services, HTTPS with the router's own certificate, the first password, login and sessions, the WebSocket envelope with subscriptions, gRPC; 1b the JavaScript client, the component package, the panel embedded in the binary with three screens (set a password, log in, a read-only dashboard). Part 2 (changing config): 2a the running router takes a new config and restarts only what the change touches, validate, apply with commit-confirm or immediately, confirm, revert; 2b the client's config calls, the WAN and LAN & DHCP pages, the apply dialog and the countdown. Part 3 (the remaining pages, in three slices, each with its router work): 3a status and leases (the joined time of a lease, leases and an hour of counters over the API, the dashboard's chart and newest leases, the Leases page); 3b the settings pages (Firewall, DNS, System, restarting); 3c the views (Routes, Ports, Logs). Part 4, in three slices: 4a who is using the line (per-device traffic and throttles, the line's speed), 4b port health, 4c diagnostics and packet capture. Part 5: first boot and the wizard | Part 1: a WS upgrade with a foreign `Origin` is refused (1a); Playwright: set a password, log in, see the WAN up, cut the ISP, see it down without reloading (1b). Part 2: LAN subnet changed without confirming → reverted at the timeout; confirmed from the new address; a LAN change leaves a PPPoE session alone (2a); Playwright: edit, apply, confirm, and a window run out with the draft kept (2b). Part 3: Playwright: a device that joins appears on the dashboard and on Leases without reloading, and the chart is drawn back to before the page was opened (3a); a port forward is added, applied and confirmed, and Restart ends at the login screen (3b); the ISP is cut and its log line appears without reloading (3c). Part 4: Playwright: a device pulling through the router is on Traffic with its rate, is held to 25% of the line in one click, its rate comes down under the cap, and it is let go (4a); capture stream opens in Wireshark (4c). Part 5: Playwright: wizard → routing |
| **M5 Install, update, recovery** | USB installer, GPT layout, systemd-boot and entries, signed manifest and image, A/B write and bless, health protocol, console menu, triple power-cycle, encrypted backup/restore, factory reset | Install to a virtual disk and boot; update to a deliberately broken image → three failed boots → old slot boots and reports the rollback; update to a good image → blessed after health; power cut mid-download leaves the running slot intact |
| **M6 Multi-WAN and CAKE** | Per-WAN tables, ct marks, bound probes, failover and fail-back, mark-filtered conntrack flush, IPv6 failover semantics, CAKE per WAN, flowtable, IRQ/RPS tuning | Two ISPs: kill ISP A → traffic flows via B within the configured threshold, v6 clients move to prefix B, flows with A's mark are gone; A returns → fail-back; CAKE present with the configured parameters (netlink dump) and qdisc stats visible in the panel |
| **M7 RB5009** | OpenWrt kernel factory, `EXTERNAL_CPIO`, DSA bridge, netboot workflow, NAND/UBIFS state, boot and update ADR, `aarch64-musl` build | Netboots and passes the M1–M3 scenarios on hardware (manual) |

Post-MVP order: WireGuard, download shaping (IFB), LAN VLANs in the panel, DDNS, mDNS reflector, remote syslog and OTLP, then Appendix A.

## 13. Repository, workspace and working rules

```
openfeo/
  SPEC.md  CLAUDE.md  LICENSE (GPL-2.0-or-later)  docs/adr/
  proto/openfeo/v1/            buf.yaml
  kernel/                      required.config  x86_64.config  build.sh  openwrt/ (per-board diffconfig)
  image/                       installer, ESP layout, systemd-boot fetch/build, signing tools
  crates/
    openfeo-init               PID 1: mounts, reaper, supervisor, watchdog, console menu (no tokio)
    openfeo-world              World, facts, port naming, health types (pure: no tokio, no clocks; ADR-0009)
    openfeo-runtime            World publisher, health tracker, task supervisor, log ring (tokio; ADR-0009)
    openfeo-proto-dhcp4        sans-IO client + server cores and wire format
    openfeo-proto-dhcp6        sans-IO client (NA/PD) + stateless server (fuzz: dhcp6_message, dhcp6_differential against dhcproto, dhcp6_client, dhcp6_server)
    openfeo-proto-ndp          sans-IO RS/RA codec, RA client + RA server, RFC 7217 identifiers (fuzz: ndp_wire, ndp_differential against smoltcp, ndp_client, ndp_server; ADR-0018)
    openfeo-proto-ppp          sans-IO PPPoE discovery, LCP, PAP, CHAP, IPCP, IPV6CP
    openfeo-proto-dns          wire format + cache (or hickory-proto wrapper)
    openfeo-net                socket/timer drivers for the cores, raw sockets, ppp plumbing
    openfeo-netlink            rtnetlink monitor + cache; links, bridges, addrs, routes, rules; tc (CAKE); ethtool; ctnetlink
    openfeo-nft                libnftables FFI + JSON ruleset types
    openfeo-reconcile          pure World -> Desired for every subsystem
    openfeo-apply              appliers
    openfeo-services           DHCPv4 server, DNS forwarder, SNTP, probes, RA runtime
    openfeo-config             proto types (prost/pbjson), TOML, validation, migrations
    openfeo-api                HTTPS, auth, WebSocket, gRPC; the panel embedded (M4 part 1b)
    openfeo-platform           slots, updates, signing, storage, backup, diagnostics, capture
    openfeo                    the binary: wiring and modes
  web/                         one npm workspace, built by make and never by cargo (ADR-0025); buf.gen.yaml
    client/                    @openfeo/client: the wire (src/gen/ is generated, not committed)
    ui/                        @openfeo/ui: tokens, the ofo-* stylesheet, fonts, logos, Vue components
    panel/                     the app; e2e/ holds its Playwright tests
  harness/                     QEMU + netns orchestration, ISP configs, scenario tests
  fuzz/
```

Dependency rules (enforced by `cargo deny` bans and a CI script over `cargo metadata`):

- `openfeo-proto-*` and `openfeo-reconcile` MUST NOT depend on `tokio`, `libc`, `nix`, `socket2`, or anything that opens sockets or reads clocks.
- Only `openfeo-netlink`, `openfeo-nft`, `openfeo-net`, `openfeo-platform` and `openfeo-init` may call into the kernel.
- `std::process::Command` is banned everywhere except `harness/` and `image/` (clippy `disallowed_methods`).
- C code: libnftables and its dependencies (libmnl, libnftnl, jansson, mini-gmp) built statically in `openfeo-nft/build.rs`, configured `--with-json --with-mini-gmp --without-cli --without-xtables`; rustls with `ring`; no OpenSSL anywhere.

Coding rules (repeated in `CLAUDE.md`):

- Rust stable, edition 2024, `clippy -D warnings` with `pedantic` as warnings; no `unwrap`/`expect` outside tests; `thiserror` in libraries, `anyhow` only in the binary; `tracing` for logs.
- Every parser gets a fuzz target in the same PR that adds it.
- Every change to §2 gets an ADR (`docs/adr/NNNN-title.md`: context, decision, consequences). Kernel and protocol quirks discovered in the harness are recorded as ADRs too.
- Commits carry `Signed-off-by` (DCO). SPDX header `GPL-2.0-or-later` in every source file.
- Third-party notices are one file, `/licences.txt`, written by the panel's build and served without a login: the Rust crates in the binary (by `cargo about`, against the licences of §14), the C libraries linked into it, the npm packages the panel bundles and its fonts. System's About links to it.

## 14. Licensing

- Project code: GPL-2.0-or-later. No CLA; DCO sign-off.
- Because libnftables is GPL-2.0-only, the shipped binary is a GPLv2 work: `cargo deny` MUST reject GPL-3.0*, LGPL-3.0*, AGPL-* and any licence the project has not accepted for the binary. Accepted: MIT, Apache-2.0 (accepted knowingly against the FSF's reading that it is GPLv2-incompatible; ADR-0021), BSD-2/3-Clause, ISC, MPL-2.0, Zlib, Unicode, LGPL-2.1+, GPL-2.0(-or-later), CC0, Unlicense.
- All of `web/` is project code under the same licence. The npm packages bundled into the panel MUST pass the same accepted list, checked by a lint script over the lockfile. The panel's two fonts are SIL OFL 1.1, accepted for font files only, and ship with their licence texts.
- The kernel's GPLv2 does not affect a userspace binary (syscall exception); uapi headers are fine. systemd-boot (LGPL-2.1+) ships as a separate EFI binary. Harness tooling may use anything.
- Trademark, GitHub organisation and domains for "OpenFeO" to be checked (§15). Not legal advice.

## 15. Open items

- [x] Confirm §2: GPL-2.0-or-later, libnftables backend, systemd-boot + watchdog boot design, copyright-notice holder (Andrew Newton). Confirmed 29 October 2026; ADRs 0002–0005.
- [x] GitHub organisation: `openfeo` (github.com/openfeo), created 30 October 2026; repository `openfeo/openfeo`.
- [ ] Domains and UK IPO trademark search for OpenFeO.
- [ ] Buy the N100 box (Intel i226-V); note whether it exposes a serial header.
- [x] Write `CLAUDE.md` and the first ADRs from §2.
- [ ] Decide release signing-key custody (offline key; CI holds only a dev key) before M5.
- [x] M1: `hickory-proto` vs in-tree DNS parser: in-tree, hickory-proto as the test oracle (ADR-0015, 31 October 2026).
- [x] M2: NDP codec in-tree, smoltcp as the test oracle (ADR-0018, 3 November 2026); learned WAN facts act only once the kernel shows their route (ADR-0019, 3 November 2026).
- [ ] M3: record a sanitised AAISP PPPoE session pcap for fixtures (credentials stripped).
- [ ] M7: RB5009 boot/update ADR after studying OpenWrt's mvebu MikroTik sysupgrade path.
- [x] Harness: Kea for DHCPv6-PD over PPP, started on the ISP's PPP interface once the session is up (M3 design, 7 November 2026).

## Appendix A — Post-MVP context (do not implement)

Kept so the MVP's interfaces stay compatible. The only MVP obligations arising from this appendix are: stable event-topic names (§10), the mode enum (§2), per-zone nft chain hook points reserved in the ruleset generator, the `vpn` zone, and config sections modelled as proto messages so later features add messages rather than restructure.

**Packages** come in three tiers on one versioned internal API: build-time crates (first-party features as Cargo features, with an online image builder emitting signed per-board images); WASM modules (`wasmi`, WIT interfaces via the component model) for sandboxed third-party logic such as DDNS providers, lease webhooks, custom DHCP options and exporters; supervised sidecars (signed static binaries on squashfs, confined with namespaces, Landlock and seccomp; OCI containers on larger hardware) for software not worth rewriting: hostapd, Tailscale, a full resolver. The shared contract: each package contributes a config schema section, subscribes to events, requests resources (its own nftables chain hooked in by the core, a port, an interface) and declares capabilities in a manifest that the core enforces.

**Containers** are kernel primitives the binary drives directly: namespaces, cgroups v2 (device control via eBPF), seccomp-bpf, Landlock, capability dropping, `pivot_root` with overlayfs or squashfs, veth or macvlan over netlink; Youki's `libcontainer` and `oci-client` are candidate crates. Start with a light jail as procd-ujail does; images must match the CPU, so a per-board "containers supported" flag covers low-RAM devices.

**Virtual deployments**: full VMs (same kernel and initramfs with virtio-net; SR-IOV passthrough for speed), microVMs (Firecracker and Cloud Hypervisor direct kernel boot, sub-second), and container mode (own network namespace on a host kernel with NAT, PPPoE and WireGuard built in; no PID 1 duties). Config from cloud metadata or a Kubernetes ConfigMap becomes an additional config fact source. First proving ground: a WireGuard + NAT gateway VM on Hetzner.

**Telemetry ecosystem**: OTLP export (protobuf, nearly free), gNMI/OpenConfig later.

## Appendix B — Changes from the 29 October design document

1. Licence: GPL-2.0-or-later only; dual licensing, the CLA and the copyright-ownership question dropped; libnftables makes the binary GPLv2, so (L)GPLv3 crates are excluded.
2. Firewall backend: libnftables in-process over JSON instead of an own encoder or `rustables`.
3. Boot: systemd-boot with boot assessment and a watchdog health protocol instead of "UEFI boot counting"; EFI-stub kernels with built-in initramfs instead of a UKI with sd-stub; no root partitions.
4. New unified WAN IPv6 client (RA/SLAAC/DHCPv6): the design doc had no RA client and therefore no IPv6 default route. DUID/IAID/client-id persistence added.
5. Multi-WAN IPv6 resolved: source-based rules always, deprecation on failover, `unreachable` in down tables; NPTv6 dropped.
6. A LAN is a bridge (DSA needs it); VLAN filtering reserved.
7. PPPoE expanded into a full PPP client with kernel plumbing and RFC 4638.
8. Port identity is bus-path first, not MAC first.
9. Conntrack marks per WAN, per-WAN bound probes, ownership tagging of routes and rules.
10. Security additions: bearer tokens and `Origin` checks instead of cookies, DNS rebinding protection, `Host` validation, login rate limits, encrypted backups, signed updates.
11. Diagnostics (logs, capture, dumps, support bundle, pstore) and recovery (console menu, triple power-cycle, pending-config discard at boot) promoted into the MVP.
12. LAN IPv6 details added: ULA, stateless DHCPv6, RDNSS, router lifetime 0 on outage; static leases, hairpin NAT and `home.arpa` added.
13. Fuzzing and a reference-daemon harness made requirements; milestone ladder with acceptance tests; IPv6 at M2.
14. Packages, containers and virtual deployments moved to Appendix A as context only.
