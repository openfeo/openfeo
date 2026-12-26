# M4 part 4a: who is using the line

Design for the first slice of the fourth part of milestone M4 (SPEC §12). Parts 1 to 3 gave the
router an API, a client and a panel with every page but Diagnostics. SPEC calls part 4
"diagnostics and packet capture". The brainstorm for it began from what the maintainer does when
something is wrong, and that put two things ahead of the toolbox SPEC lists: seeing which device
is filling the line and holding it back, and seeing a port that is in trouble. Part 4 is
therefore three slices, and this document is the design of the first.

The milestone's shape, its layers and its rules are in
`docs/superpowers/specs/2026-11-10-m4-api-and-panel-design.md`; how a page changes config is in
`docs/superpowers/specs/2026-11-11-m4-part2-changing-config-design.md`; the dashboard, the
counters and the Leases page this slice builds on are in
`docs/superpowers/specs/2026-11-23-m4-part3-remaining-pages-design.md`. None is repeated here.

It comes out of a brainstorm with the maintainer that ended on 2026-12-21, with the Traffic page,
the dashboard's additions and the WAN page's new section mocked up in his design system's own
styles and approved as shown, and out of a spike that proved the kernel side before this was
written (both were throwaway and neither is in the repository). What he decided is listed first,
in his terms. Every other choice is the author's and is listed under "Calls made for the
maintainer" at the end, each with what it costs if wrong.

Nothing in this slice is in SPEC today. Its first task is the SPEC amendments listed near the
end, and approving this design approves them.

## Decided in the brainstorm

- **What he looks at when something is wrong, in this order**: is the PPPoE session up (his ISP
  usually tells him first); is the line being slammed, down or up (two game installs at once,
  something uploading flat out); then ports flapping and negotiation gone wrong. The dashboard
  answers the first since part 3. This slice answers the second and the next slice the third.
- **How he finds the culprit today**: by which port of his switch is busy. That names a socket,
  not a device, and nothing can be done about it from there.
- **What he asked for**, in his words: "some way to see overall throughput per host, and then
  click and say "throttle to 10, 25, 50, 75% of line speed"".
- **How long a throttle lasts**, in his words: "perhaps something above the table to select a
  temporary (some number of hours) or permanent throttle? then the table row throttle does
  whicher is selected?" Both kinds exist, each is one click, and the choice above the table
  decides which one a row's click gives.
- **Part 4 is three slices, in this order**: who is using the line (this one); port health; then
  the toolbox SPEC §10 lists (ping, traceroute, the dumps, the support bundle, packet capture).
  Each has its own design, plan, branch and pull request.
- **It is built in the firewall.** He chose counting and capping in nftables over counting from
  the connection table and over real shaping with a queue per device (see Approaches), knowing
  that a cap drops what is over a rate where a shaper would queue it.
- **The kernel side is proven before the design says it works.** He asked for the spike; what it
  found is under Constraints.

Approved from the mockup, as shown:

- **Traffic is a page of its own** in the sidebar, under Network between Leases and Firewall. Its
  subtitle: "What each device is moving through the internet line now, heaviest first."
- **Four tiles** at the top: Download and Upload, each with its share of the line; Devices,
  "seen in the last 5 minutes"; Throttled, with how many are temporary and how many permanent.
- **Above the table**: a filter box (name, address or MAC) and, at the right, "A new throttle is
  [Temporary | Permanent]", with "for [2] hours" beside Temporary and "until you lift it" beside
  Permanent.
- **One table**: Device (its name with its MAC beneath), Address, LAN, Down and Up (each a rate
  in Mbit/s over a bar that is its share of the line), and "Throttle to a share of the line":
  four buttons, 10%, 25%, 50% and 75%, one click each.
- **A throttled row** has an oxide edge, its percent pressed, a Lift button, and a line beneath:
  "Held to 25% · 225 down / 27.5 up at most · 1 h 42 min left", or "until lifted".
- **A throttled device stays listed** while it is quiet or away, dimmed, with "not seen for 3 h"
  beside its MAC, so that there is always a row to lift it from.
- **A throttle is in force at the click**: it does not go through apply and confirm, and a
  restart does not lift it.
- **The choice above the table changes what the next click does.** Throttles already on keep what
  they were given.
- **Rows hold their places** while the pointer is over the table, so the row aimed at does not
  move as the rates change.
- **Only what crosses the internet line is counted and capped**: not traffic between devices at
  home, and never the panel. A device is known by its hardware address, with IPv4 and IPv6
  counted together. Devices behind an access point that does its own address translation show
  as that access point. The page says all of this beneath the table.
- **The dashboard** gains "% of the line" under Download and Upload, the line's speed drawn on
  the chart, and a "Busiest devices" card of five with a link to the rest.
- **The WAN page** gains one section, "Line speed": Download and Upload in Mbit/s, "from your
  contract or a speed test. The router cannot read it off the line." Until it is typed, Traffic
  still lists every device and its rate, and only Throttle and "% of the line" are off, with a
  line saying where to set it.

## Intent

When the line is full, the person the panel is for wants to know who is filling it and to stop
them without walking to a switch or shouting up the stairs. The router is the one place every
packet to and from the internet passes, so it can say which device each belongs to, and it can
refuse to carry more than a share of the line for one of them.

It has to do both without touching what makes it a router: forwarding stays in the kernel, no
packet comes up to the binary, and a fault in the counting never costs a packet.

## Goals

- Traffic lists every device that has moved anything through a WAN in the last five minutes,
  with what it is moving down and up now, within a second or two of the truth.
- One click holds a device to 10, 25, 50 or 75% of the line, both ways, for a number of hours or
  until lifted, and the cap is in force within a second. One click lifts it.
- A cap holds IPv4 and IPv6 together, over a static, DHCP or PPPoE WAN, across a change of
  config and across a restart.
- The dashboard says how full the line is and which five devices are busiest.
- The line's speed is typed once, on the WAN page, through part 2's draft, dialog and countdown.
- Every new call is on the WebSocket and on gRPC, and in `@openfeo/client`.
- The slice is proven in the harness from the LAN side: the kernel's part with real transfers
  through the VM, the calls by the Rust client, the client's own tests under Node, and the page
  in Playwright's Chromium.

## Non-goals

- **Shaping.** A throttle is a cap: what is over the rate is dropped, and TCP slows down to fit.
  It is not a queue, it is not fair between a device's connections, and it does nothing for
  latency. CAKE on the upload is M6, and shaping the download stays after the MVP (SPEC §1.2).
- A history of a device's traffic, a chart per device, totals by day or month, quotas.
- What a device is talking to: no addresses, names, ports or connections.
- Blocking a device outright, schedules, groups of devices, a percent other than the four in the
  panel, a cap typed as a rate.
- Traffic between two devices at home, between two LANs, or to and from the router itself.
- Naming a device on this page. A name is the one its lease carries, as on Leases.
- Telling apart the devices behind another router or an access point that translates addresses.
- Throttles in the config file, in the apply dialog or in a backup.
- Anything for M6's fast path beyond the constraint written down for it below.
- Port health and the toolbox: the next two slices.

## Anti-goals

- **A throttle that locks its owner out.** Only packets forwarded between a LAN and a WAN are
  capped. The panel, DNS and DHCP are the router's own traffic and are never touched, so the
  owner can throttle the laptop they are sitting at and still lift it.
- **Counting that costs a packet.** No packet comes to userspace (SPEC §10 stands). When the
  table of devices is full a new device is not counted and is still forwarded. A read that fails
  loses a sample and nothing else.
- **A rate that lies.** A rate is worked out over the time that really passed between two reads,
  not over an assumed second. A counter that started again is not shown as a burst or as a
  negative rate, and a device's total never goes backwards for a client.
- **A throttle that leaks.** IPv4 and IPv6 share one cap. A change of config does not take a cap
  off for an instant or for good. A cap the kernel does not hold is shown as not in force, never
  as holding.
- **A throttle that is silently lost.** A restart, a new firewall and a WAN that reconnects all
  leave it as it was.
- **A click on the wrong row.** The table does not reorder under the pointer.
- **A temporary throttle that the clock ends early or never ends.** Its hours are counted on the
  clock that does not jump; setting or stepping the wall clock neither ends it nor extends it.
- **A second road for a secret.** Nothing here carries one, and nothing new is logged but who
  asked for a throttle, for which hardware address and at what share.

## Constraints

What exists on `main` today and bounds the design:

- **Nothing is per device.** `State` has ports, WANs, LANs and addresses; `Counters` has a
  record per link; the leases of each LAN's DHCPv4 server carry a name, an address and a MAC, and
  travel on the topic `leases`.
- **The firewall is one table**, `table inet openfeo`, regenerated from the World and replaced
  whole whenever it changes (`add table; delete table;` and the full definition in one batch).
  Whatever the kernel keeps inside it, a set filled by packets or a counter, is lost at every
  replacement.
- **The router speaks to nftables in JSON alone**, through `openfeo-nft` (`Nft::run`, `apply`,
  `list_ruleset`) over libnftables 1.1.7.
- **Telemetry.** `openfeo-api`'s telemetry task ticks once a second, reads the link counters
  through `CounterSource` (the binary's `RouterCounters`), stamps them with the time since the
  kernel booted and keeps an hour of them. Clients work out rates; the router computes none.
- **The router does not know a line's speed.** Nothing named shaping or kbit is in
  `config.proto`. SPEC's example config has `[wans.shaping]` with `upload_kbit` for M6's CAKE,
  and §7.8 says the data model carries both directions.
- **The kernel build** has `NETFILTER_INGRESS`, `NFT_LIMIT` and conntrack marks. It has neither
  `NETFILTER_EGRESS` nor `NF_TABLES_NETDEV`, no traffic-control classes (CAKE and fq_codel are
  its only schedulers) and no eBPF. Conntrack's byte accounting is always compiled and is
  switched by a sysctl.
- **State files** are TOML of a protobuf message, parsed and rendered in `openfeo-config`'s
  `file.rs` and written by the binary's `state::write` (a temporary file, `fsync`, `rename`, mode
  0600). The DHCPv4 server's `Wall` already keeps wall-clock times right across a step of the
  clock.
- **An action outside the config draft exists**: `SystemService.Reboot`, a button on System with
  its busy and failed states held by the page.
- **M6 is to come.** Its flowtable will carry established flows past the forward hook, and its
  per-WAN packet marks (`0x100 × (index + 1)`, SPEC §7.4) will be saved in conntrack.

What the spike showed. On the router's own kernel (Linux 6.18.59 with `NETFILTER_EGRESS` and
`NF_TABLES_NETDEV` added) in the lab VM, with a LAN host pulling from and pushing to the ISP side
at once:

- **An upload is counted at the forward hook** by the hardware address it came from
  (`ether saddr`), into a set whose elements each carry a counter and are made by the packets
  themselves.
- **A download is counted at the LAN bridge's way out** (the netdev egress hook) by the hardware
  address it goes to (`ether daddr`). At that hook the interface a packet came in by cannot be
  matched (`iifname` matches nothing) and a route lookup (`fib`) is refused, so a download is
  told by a bit of the packet's mark set at the forward hook.
- **A cap is a named limit**, in bytes a second, for each device and direction, reached through a
  map from hardware address to limit (`limit name ether daddr map @held_down drop`). A set
  element with a limit of its own works in nft's text syntax, but libnftables' JSON input reads
  only an element's value, timeout, expiry and comment and drops the statement without an error:
  every cap given that way came out at the set's default rate.
- **The caps hold**, both ways at once:

  | WAN | Cap | Down, averaged | Up, averaged |
  |---|---|---|---|
  | static | none | about 12,000 Mbit/s | about 8,000 Mbit/s |
  | static | 225 Mbit/s | 224 | 224 |
  | static | 27.5 Mbit/s | 27.5 | 27.5 |
  | PPPoE | 225 Mbit/s | 222 | 229 |
  | PPPoE | 27.5 Mbit/s | 28 | 28 |

  Second by second a transfer capped at 225 Mbit/s ran between 191 and 244. A cap is added,
  changed and lifted by one batch each while the transfer runs, and the device is free again in
  the second after a lift.
- **A limit's bucket holds one second of its rate**, so the first second after a cap goes on
  carries about twice the rate, and so does the first second of a device that was idle.
- **Reading both sets takes about a millisecond** through libnftables (0.7 to 2 ms; one read
  in the run took 205 ms).
- **A chain on a device that is not there is accepted** by this kernel, so a LAN whose bridge is
  yet to be made does not refuse the batch.
- **A busy router reads late.** Under an uncapped PPPoE load the VM's one processor was busy
  enough that a thread asked to wake each second woke seconds late.

On the development machine's kernel only (Linux 7.2.9, the same nftables), in a sandbox of
namespaces:

- One cap holds IPv4 and IPv6 together: both at once total the cap, not twice it. A second
  device stays at full speed. Traffic between two devices on the LAN, and to the router itself,
  is not counted.
- The counting and the caps work the same from **tables of their own**, with a second chain on
  the forward hook at a later priority than the firewall's. Then what the firewall refuses is not
  counted, and replacing the firewall's table while a device is capped and pulling leaves the cap
  and every counter as they were.
- A cap of 100 kbit/s still passes traffic.
- A set of a thousand devices is read, as JSON, in about 7 ms.

Not run anywhere: a LAN on a tag, more than one LAN, a table of devices that is full, and what
the extra rules cost against a build without them.

## Approaches

Three ways to count and cap per device were put to the maintainer.

1. **In the firewall** (chosen). The router already writes the kernel's rules. It adds a table of
   devices keyed by hardware address, with a byte counter each way, and for a throttled device a
   rate above which packets are dropped. One mechanism does both jobs, so what is counted is what
   is capped, and IPv4 and IPv6 are one device with no bookkeeping. It costs two kernel options;
   a throttle that drops where a shaper would queue, so a transfer settles at its cap less
   smoothly; and a constraint on M6, whose fast path will have to keep the counters and the caps
   true.
2. **Count from the connection table, cap in the firewall.** The kernel can keep bytes per
   connection, and the router would sum them per device each second. "What is it talking to"
   would come cheaply later. But counting and capping would be two mechanisms that can disagree;
   the count is by IP address, so the router would have to match addresses to devices itself,
   and IPv6 privacy addresses change daily; and the read grows with the number of connections.
3. **Real shaping, a queue per device.** The smoothest throttle. But the kernel has none of the
   pieces built but CAKE, the router has no way to drive them until M6, and it runs into M6's
   own design. It is M6's question whether download shaping moves up; the first way does not
   block it, since the page and its buttons stay as they are if a shaper replaces the cap.

He chose the first, and the spike was run to prove it before this design was written.

## The shape of part 4

| Slice | What it is |
|---|---|
| **4a, who is using the line** (this design) | Per-device counters and throttles in the kernel, the line's speed in the config, the Traffic page, the dashboard's share of the line and busiest devices. |
| **4b, port health** | Duplex, what each end of a link offers, link drops and errors on the Ports page and the dashboard's port strip. Brainstormed and mocked up; its design follows this slice. |
| **4c, the toolbox** | What SPEC §10 lists: ping and traceroute bound to a WAN, the dumps, the support bundle, packet capture, on a Diagnostics page. Not yet brainstormed. M4's acceptance line "capture stream opens in Wireshark" is this slice's. |

Each slice leaves the panel whole: a page is in the sidebar when its slice lands and not before
(SPEC §8.4).

Recorded here because the mockup is not kept: for 4b the maintainer approved, as shown, a port
marked amber when it settled on less than both ends offer, is at half duplex, dropped its link
three or more times in the last hour, or took errors in the last hour; each port's last hour as a
band with a notch where the link was down, and its drops and errors for the hour and since the
router started; a row that opens to show what each end offers, the newest link changes, the kinds
of error and a sentence on what it usually is, with MAC and hardware moved there from the table;
the same amber mark on the dashboard's port strip with the reason beneath; and a panel that shows
and does not set (no forcing of speed or duplex).

## The line's speed

- `Wan` gains an optional `shaping`, the table SPEC's example already names, with the two speeds
  and nothing else. M6 adds CAKE's own fields to it and takes its bandwidth from `upload_kbit`.

```proto
// What the line carries in each direction (SPEC §7.8). A throttle is a share of these, and
// from M6 CAKE's bandwidth is `upload_kbit`.
message Shaping {
  optional uint32 download_kbit = 1;
  optional uint32 upload_kbit = 2;
}
```

```toml
[wans.shaping]
download_kbit = 900000
upload_kbit = 110000
```

- Either speed may be given without the other. Each, when given, is between 64 kbit/s and
  100 Gbit/s; outside that is a violation at its own path (`wans[0].shaping.download_kbit`).
- Changing it interrupts nothing and restarts nothing, and the apply dialog says so.
- `State` says each WAN's two speeds, so that a page that reads no config can draw a share.
- **"The line"** of a throttle and of a share is one WAN, by one rule, worked out by the router
  alone: the WAN that carries the IPv4 default route; when none does, the one that carries the
  IPv6 default route; when none does, the configured WAN of the lowest priority (the reconcilers'
  `active_wan`). Where two qualify, the lower priority. So a line that is down, redialling or
  waiting for a lease is still the line, and its caps stay in the kernel.
- `State` marks that WAN. The panel reads the mark and works nothing out: the dashboard's
  `defaultWan`, which today is the IPv4 default or else the first WAN, becomes the marked one.
- Throttling needs both of the line's speeds.

## Counting

Two tables beside the firewall's, generated from the World as it is, and replaced only when
their own definition changes (a LAN or a WAN added, removed or moved to another interface), not
when the firewall does:

```
table inet openfeo_traffic {
  set wan_if   { type ifname; elements = { … } }      # as the firewall's
  set lan_if   { type ifname; elements = { … } }
  set dev_up   { type ether_addr; size 4096; flags dynamic,timeout; timeout 5m; counter; }
  map held_up  { type ether_addr : limit; size 4096; }
  chain forward {
    type filter hook forward priority 10; policy accept;     # after the firewall's verdict
    iifname @wan_if oifname @lan_if meta mark set meta mark | 0x40000000
    iifname @lan_if oifname @wan_if limit name ether saddr map @held_up drop
    iifname @lan_if oifname @wan_if update @dev_up { ether saddr }
  }
}
table netdev openfeo_traffic {
  set dev_down  { type ether_addr; size 4096; flags dynamic,timeout; timeout 5m; counter; }
  map held_down { type ether_addr : limit; size 4096; }
  chain lan_out {
    type filter hook egress devices = { every LAN's bridge } priority 0; policy accept;
    meta mark & 0x40000000 == 0x40000000 limit name ether daddr map @held_down drop
    meta mark & 0x40000000 == 0x40000000 update @dev_down { ether daddr }
  }
}
```

- **What is counted**: a packet the firewall accepted, forwarded between a LAN and a WAN, of
  either family. It is capped first and counted after, so the count is what got through.
- **What is not**: traffic within a LAN or between LANs, a port forward reached from inside
  (hairpin), anything to or from the router itself, and anything the firewall refused.
- **The bit.** Bit 30 of the packet mark (`0x40000000`) means "came in by a WAN and is going out
  by a LAN". It is set after routing and after the firewall's verdict, so it steers nothing. It
  is the router's, reserved in SPEC §7.4, and M6 keeps it out of the mark it saves in conntrack.
- **A device** is a hardware address seen on a LAN. Its element is made by its first packet and
  goes five minutes after its last. The table holds 4096; past that a new device is forwarded
  and not counted.
- **The kernel** gains `NETFILTER_EGRESS` and `NF_TABLES_NETDEV` in `kernel/required.config`,
  which the boot-time check then asks for.
- **A subsystem of its own.** The tables are applied after the firewall's, by an applier with its
  own place in the health record (`traffic`, beside `nft`). Forwarding waits for the firewall as
  it does today and does not wait for these: a router whose traffic tables were refused forwards,
  says it is degraded and counts nothing.
- **What the kernel holds is a fact.** Health is looked at every five seconds and `State` is
  pushed when the World changes, so health alone would tell a page late. The applier's outcome
  (not yet applied, applied, or refused) is therefore a fact in the World, published when it
  differs from the one before, and `State` reads it.
- **M6's fast path.** A flow the flowtable carries passes neither hook's rules as written. M6's
  design has to keep the counters and the caps true, by its own choice of means (keeping a
  capped device's flows off the fast path and reading the flowtable's counters, or moving the
  counting). This slice builds nothing for it.

The reader:

- **Once a second, always**, in the telemetry tick beside the link counters, the router lists
  `dev_up` and `dev_down` through libnftables on a context of its own, off the async threads,
  and stamps the read with the time since the kernel booted.
- For each device it keeps **the bytes down and up since the router started**, which only grow:
  a kernel counter lower than at the last read (its table was replaced, or its element went and
  came back) is taken as having started again and is added on. And **when its counters last
  moved**.
- A device leaves the router's list five minutes after its counters last moved, unless it is
  throttled.
- The router still computes no rates. A client makes them from two samples and their stamps.
- A read that fails gives no sample for that second, is logged once, and is logged again when
  reads come back.

## A throttle

- **What it is.** For one device, a share of the line from 1 to 99% (the panel offers four),
  applied to both directions: the cap down is that share of the line's download and the cap up
  that share of its upload, in bytes a second.
- **How long.** Until lifted, or for a number of seconds (the panel offers whole hours, 1 to
  720). One device has at most one throttle; a new one replaces the old wholly, its time
  included. The router holds at most 256.
- **When.** The call answers once the throttle is stored and published, and the kernel has the
  cap within a second. It needs a session like every other call. It makes an event and a log
  line with the address it was asked from, the hardware address and the share.
- **Kept.** `/state/throttles.toml`, the TOML of a `Throttles` message, written at every change
  by the usual atomic write and read at start before the first ruleset. For a temporary one it
  holds the seconds it was given and the wall-clock time it ends.
- **Its time.** While the router runs, a temporary throttle's end is held on the clock that does
  not jump, and a step of the wall clock moves the stored end with it, as the DHCPv4 server's
  `Wall` does for leases. After a restart what is left is the stored end less the wall clock,
  and never more than it was given: a router that restarts with its clock wrong and then has it
  set can give a temporary throttle up to its whole time again, and no more. When it runs out
  it is removed, with an event.
- **In the World.** Throttles are facts in the World. The reconciler turns each one in force
  into two named limits and two map elements; `State` lists them all.
- **In the kernel.** The applier brings the caps to what is desired by adding and removing them,
  one batch a change, and puts them all back in the same batch that replaces the tables. A
  change to one device's cap leaves every other cap and every counter alone.
- **Not in force.** A throttle whose line has no speed in one direction or the other stays
  stored and listed, and says why. So does every throttle while the applier's outcome is not
  "applied": before the first pass after a start, and for as long as a batch stays refused,
  since the router then cannot say what the kernel holds. It comes into force when the reason
  goes.
- **The moment between.** A throttle is said to be in force from its publication, and the kernel
  has its cap in the pass that follows, well under a second later. "Never shown as holding" is
  about a refusal, which the page hears of as soon as it happens, and not about that moment.
- **When the line changes.** A new speed in the config, or another WAN taking the default route,
  works the caps out again.
- **The bucket** is the kernel's default: one second of the rate. The first second of a cap, or
  of a device that was idle, carries up to twice the rate.
- **A cap never stops a device.** A packet larger than the bucket can never pass, and the least
  cap the API allows (1% of a 64 kbit/s line) is 80 bytes a second. So a small cap is given a
  burst that makes its bucket hold the largest packet the hook can be handed.

## On the wire

```proto
// state.proto
message WanState {
  // …
  // What the config says the line carries; absent when it does not say.
  optional uint32 line_download_kbit = 17;
  optional uint32 line_upload_kbit = 18;
  // This WAN is "the line": the one a throttle is a share of. One WAN at most.
  bool line = 19;
}

message State {
  // …
  // Every throttle the router holds, in force or not.
  repeated Throttle throttles = 8;
}

message Throttle {
  string mac = 1;
  uint32 percent = 2;
  // When it ends, on the clock that counts from the kernel's boot; absent for one that lasts
  // until it is lifted.
  optional uint64 ends_uptime_ms = 3;
  // The caps the kernel holds, in bits a second; both zero while it is not in force.
  uint64 down_bps = 4;
  uint64 up_bps = 5;
  // Why it is not in force; unspecified when it is.
  ThrottleIdle idle = 6;
}

enum ThrottleIdle {
  THROTTLE_IDLE_UNSPECIFIED = 0;
  // The line's speed is not known in both directions.
  THROTTLE_IDLE_NO_LINE_SPEED = 1;
  // The kernel does not have the caps: not yet since the router started, or it refused them.
  THROTTLE_IDLE_NOT_APPLIED = 2;
}

// One read of every device's counters: the topic `traffic`, and what `GetTraffic` answers.
message Traffic {
  // When they were read, on the clock of `Counters.monotonic_ms`.
  uint64 monotonic_ms = 1;
  // Every device seen in the last five minutes and every throttled one.
  repeated DeviceTraffic devices = 2;
}

message DeviceTraffic {
  string mac = 1;
  // The LAN it was last seen on, by name; empty when the router does not know.
  string lan = 2;
  // Bytes to and from the device through a WAN since the router started. They only grow while
  // the device stays listed.
  uint64 down_bytes = 3;
  uint64 up_bytes = 4;
  // When either last moved, on the same clock; absent when not since the router started.
  optional uint64 seen_monotonic_ms = 5;
}
```

```proto
// api.proto
service TrafficService {
  rpc GetTraffic(GetTrafficRequest) returns (GetTrafficResponse);
  rpc ThrottleDevice(ThrottleDeviceRequest) returns (ThrottleDeviceResponse);
  rpc LiftThrottle(LiftThrottleRequest) returns (LiftThrottleResponse);
}

message GetTrafficRequest {}
message GetTrafficResponse {
  // The newest read; absent before the first.
  Traffic traffic = 1;
}

message ThrottleDeviceRequest {
  string mac = 1;
  // 1 to 99.
  uint32 percent = 2;
  // How long it lasts; 0 for until it is lifted. At most 2,592,000 (720 hours).
  uint32 secs = 3;
}
message ThrottleDeviceResponse {
  Throttle throttle = 1;
}

message LiftThrottleRequest {
  string mac = 1;
}
message LiftThrottleResponse {}
```

- A hardware address is written as the leases write it: six pairs of lowercase hex digits
  joined by colons. A call takes either case and answers in that form.
- `ThrottleDevice` answers with the throttle as `State` will carry it once applied. It refuses a
  hardware address that is malformed or not one device's (a group address), a percent or a time
  out of range, a 257th throttle, and a line whose speeds are not both known; each with a reason
  a page can show. A device the router has never seen may be throttled.
- `LiftThrottle` on a device with no throttle succeeds.
- The topic `traffic` is pushed once a second and coalesced as `counters` is: the socket's writer
  holds at most one unsent push, and a newer one replaces it.
- Names and addresses are not in `Traffic`. A reader joins it to the leases by hardware address.
- Events: `traffic.throttled` (the hardware address, the percent, the seconds) and
  `traffic.lifted` (the hardware address, and whether it was asked for or ran out).

## The client

`@openfeo/client` gains the `traffic` subscription, `getTraffic`, `throttleDevice` and
`liftThrottle`, and device rates beside the link rates it already works out: a rate is the
difference of two totals over the difference of their stamps, and a total that fell gives no rate
for that second.

## The components

`@openfeo/ui` knows nothing of the API. It gains what the mockup drew and the package lacks:

- `OfoChart` takes level rules, each a value and a label, drawn dashed across the plot.
- `OfoDataTable` rows can be marked (the oxide edge a new lease already has) and dimmed.
- A meter for a table cell: a thin bar under a number.
- `OfoSegmented` in a size that fits a table row.

Where `ofo.css` has no rule for one of these, the rule goes in `additions.css` with its reason
and in `docs/gaps.md`, as before.

## The Traffic page

The mockup is not kept, so this is what it showed:

```
Traffic
What each device is moving through the internet line now, heaviest first.

[ Download 474.1 Mbit/s ]  [ Upload 101.1 Mbit/s ]  [ Devices 8        ]  [ Throttled 2        ]
[ 53% of the line's 900 ]  [ 92% of the line's 110 ] [ seen in the last ]  [ 1 temporary ·     ]
                                                     [ 5 minutes        ]  [ 1 permanent       ]

[ Filter by name, address or MAC ]        A new throttle is [Temporary|Permanent] for [2] hours

Device             Address        LAN    Down        Up         Throttle to a share of the line
games-pc           192.168.1.57   lan0   412.6 ====  3.1 =      [10%][25%][50%][75%]
 02:00:00:00:00:57
| nas              192.168.1.20   lan0   1.2 =       27.4 ===   [10%][25%][50%][75%]  [Lift]
|  02:00:00:00:00:20   Held to 25% · 225 down / 27.5 up at most · 1 h 42 min left
| tv (dimmed)      192.168.1.61   lan0   0           0          [10%][25%][50%][75%]  [Lift]
|  02:00:00:00:00:61 · not seen for 3 h   Held to 10% · 90 down / 11 up at most · until lifted

Down is what reaches a device from the internet, up is what it sends, in Mbit/s; the bar is its
share of the line. Only what crosses the internet line is counted, not traffic between devices
at home, and the panel itself is never throttled. A device is known by its hardware address,
with both IPv4 and IPv6 counted. Devices behind an access point that does its own address
translation show as that access point.
```

And what it left open:

- **The rows** are every device in `traffic` joined by hardware address to the leases for its
  name and address ("none given" and a dash where there is no lease), with its LAN from
  `traffic` or else from its lease. The Devices tile counts those seen in the last five
  minutes; a throttled device that is away is listed and not counted.
- **Order.** Heaviest first: by the larger of a device's two shares of the line, so that a device
  filling the upload ranks with one filling the download; by the sum of its two rates when the
  line's speed is not known. Throttled devices that are away come last.
- **Holding still.** While the pointer is over the table or the keyboard's focus is in it, the
  rows keep their order; the numbers go on changing, and a device that appears is added at the
  end. The order is taken up again when both have left, or when the table itself goes. The order
  held is one made from rates: a page that opens under the pointer takes it from the first ones.
- **The tiles.** Download and Upload are the sums of the rows, so they are what devices are
  moving; the dashboard's are the WAN's own counters and include the router's own traffic.
- **A click on a percent** calls `ThrottleDevice` with the choice above the table (Temporary and
  its hours, or Permanent). The row is busy until the answer, and shows the router's reason
  beneath it if it refuses. The pressed percent, the "Held to" line and the edge come from
  `State`, not from the click. Clicking another percent replaces the throttle; Lift calls
  `LiftThrottle`.
- **A click on the percent already pressed** makes the throttle again with the choice above the
  table as it now stands. That is the one click that turns a temporary throttle into a permanent
  one, or starts its hours again, and a double click does no harm.
- **The choice above the table** opens at Temporary, 2 hours, every time the page is opened.
  Hours are a whole number from 1 to 720.
- **Time left** is counted down by the page against the router's clock, as the confirm countdown
  is, and shown to the minute.
- **A throttle that is not in force** keeps its pressed percent and its Lift, and its line says
  why in place of the caps.
- **No line speed.** The table, the rates and the filter work. The bars and the shares on the
  tiles are absent, and one line above the table says that throttling needs the line's speed,
  with a link to the WAN page. A row with no throttle has no buttons. A row with one (the speed
  was taken out after it was made) shows its four, disabled, with its own pressed, and its Lift
  works.
- **Nothing yet.** Before the first sample, skeletons; with no device seen, one sentence saying
  that nothing has crossed the line in the last five minutes.

## The dashboard

- Under Download and Upload: "53% of the line", before the hour's peak, when the default WAN's
  speed in that direction is known. Otherwise as today.
- The chart draws a rule at the line's download speed and one at its upload speed, each drawn
  only while it falls inside the chart's own scale; the scale stays the data's.
- **Busiest devices**, beneath the chart: the five heaviest by Traffic's order, each with its
  name, address, down and up, and "Held to 25%" where it is throttled, and a link to Traffic
  that says how many devices there are. With no device seen the card is absent.

## The WAN page

One section, "Line speed", with the mockup's text, after the WAN's own settings: Download and
Upload in Mbit/s, which may carry a decimal (18.5), kept in the config in kbit/s. It is part of
the draft like every field of the page, is named in the apply dialog's list of changes, and
shows the router's violations at its fields.

## Proven

The plan turns these into tests. The kernel's part is proven with real transfers through the VM
in the `m4` harness suite, which for this gains a sender on the ISP side and a receiver on the
LAN side that the lab can pace; the calls from the LAN side; the page in Playwright against the
VM; and the rest by unit tests beside the code. The browser run leaves a screenshot of Traffic,
the dashboard and the WAN page in both themes in `$(BUILD)/panel-shots`.

- **The reconciler**: snapshots of the two tables for one LAN and for several, and with no WAN;
  the caps a World with throttles calls for; a throttle whose line lacks a speed calls for none.
- **The applier**, in the sandboxed nft suite: a cap added, changed and removed leaves the other
  caps and the counters alone; a replaced table has every cap again; a table of devices that is
  full still forwards.
- **The reader**: totals only grow across a counter that started again; a rate uses the time
  that passed; a device is forgotten five minutes on, and a throttled one is not.
- **Throttles**: the file round-trips, and has a fuzz target; a temporary one ends when its
  seconds have passed and a step of the wall clock does not move that; after a restart what is
  left is never more than was given; the 257th is refused.
- **Config**: the two speeds, their range, and that changing them restarts nothing.
- **Harness, on the router's kernel**:
  - two LAN hosts, one pulling and pushing through the WAN: `traffic` shows it with totals that
    rise and the other still; traffic between the two, and to the router, moves neither total;
  - with a line speed set, a throttle holds the busy host's rate within a tolerance of its cap
    both ways once its first seconds have passed, the other host is not held, and a lift frees
    it;
  - the same cap holds IPv4 and IPv6 pulled at once;
  - a cap of the smallest size the config allows (10% of 64 kbit/s is too small to measure, so
    10% of 1 Mbit/s) still passes traffic;
  - a config change that replaces the firewall while the host is held: still held, and no total
    went backwards;
  - a throttle of a few seconds ends by itself, with its event;
  - a throttle for good is still in force after a restart asked over the API, and the file
    holds it;
  - the line's speed taken out of the config leaves the throttle listed and not in force, and
    put back brings it into force;
  - over PPPoE, the cap holds (skipped where the lab has no concentrator, as the `m3` suite is);
  - a LAN on a tag, and two LANs at once, are counted and capped.
- **What the rules cost**: the VM's uncapped throughput with the tables against a build without
  them, measured once and written into the pull request.
- **The client under Node**: the subscription, the two calls and a rate, against the VM.
- **Playwright**: the line's speed is typed on WAN, applied and confirmed; with a host pulling,
  Traffic shows it with a rate and a bar; 25% is clicked and the row says held, with its caps and
  its time left, and its rate comes down under the cap; the dashboard shows the share of the
  line and the host among the busiest; Lift frees it.

## SPEC amendments (the slice's first task)

- **§4.2**: `NETFILTER_EGRESS` and `NF_TABLES_NETDEV` join the required options.
- **§5.2**: `/state` holds `throttles.toml`.
- **§7.4**: bit 30 of the packet mark is the router's, set on a packet forwarded from a WAN to a
  LAN, and is never saved in a conntrack mark.
- **§7.5**: beside the firewall's table the router owns `table inet openfeo_traffic` and
  `table netdev openfeo_traffic`: what they count, what a cap is, and that they are replaced
  only when their own definition changes. The flowtable's sentence gains that it keeps both
  true.
- **§7.8**: `[wans.shaping]` holds the line's `download_kbit` and `upload_kbit` from M4 part 4a;
  CAKE and its fields join it in M6.
- **§8.2**: the example config gains `download_kbit`.
- **§8.3**: `TrafficService` (`GetTraffic`, `ThrottleDevice`, `LiftThrottle`); the topic
  `traffic`; `State` lists the throttles and each WAN's line speed.
- **§8.4**: the Traffic page, between Leases and Firewall in the navigation; the dashboard's
  share of the line and busiest devices; the WAN page's line speed; and that a throttle is
  outside the apply flow.
- **§10**: per-device counters are read once a second with the interface counters; "never per
  packet in userspace" stands.
- **§12**: part 4 of the M4 row is three slices. 4a is proven by Playwright: a device pulling
  through the router is on Traffic with its rate, is held to 25% of the line in one click, its
  rate comes down under the cap, and it is let go.

## ADRs

One, in this slice's pull request: what the kernel and libnftables allow of per-device counting
and caps, as the spike found it. A device's way out cannot match the interface a packet came in
by or look a route up, hence the mark; libnftables' JSON drops a statement given with a set
element, hence named limits through a map; and the tables are their own because the firewall's
is replaced whole. Nothing here departs from SPEC §2.

## What is left to the builder

- Where the reading sits so that only `openfeo-nft` calls the kernel: a source beside
  `CounterSource`, or part of it.
- The applier's shape: how it knows what the kernel holds, and whether a cap that changes is
  replaced or deleted and added, under the rule that other caps and all counters are left alone.
  And whether the bridges share one chain or have one each.
- The task that owns the throttles, their file and their clock, and how the API reaches it,
  after `Restarter`.
- Which pages subscribe to `traffic`, so that a page that shows none of it does not carry it.
- How a device's LAN is learned when it has no lease (the sets' keys can carry the interface),
  and what `lan` says of a device seen on two.
- The size of the largest packet a hook can be handed (the kernel joins segments before it
  forwards them), and so the burst a small cap is given; the harness's small cap proves it.
- The tolerance a held rate is judged by, and how long the first seconds are.
- How the lab makes and paces traffic, what the new lab verbs are, and which hosts are the two
  devices. Runs on CI must not depend on an uncapped transfer.
- How a temporary throttle's clock is held and stored, after `Wall`.
- The words of each refusal, of each reason a throttle is not in force, and of the log lines.
- Names in Rust that do not collide with `openfeo-net`'s `throttle` (the log's rate limiter).
- How the page holds its order, and how the chart draws a rule and its label.
- The names of files, routes, models and tests, after the patterns of part 3.

## Calls made for the maintainer

Each is the author's, with what it costs if wrong.

1. **A design for each slice of part 4**, where part 3 had one for all three. Cost: three
   documents to approve; one would have had to wait for the toolbox's brainstorm.
2. **The line's speed lives in `[wans.shaping]`**, the name SPEC's example gives M6's CAKE, and
   the panel calls it "Line speed". Cost: a table named for shaping that shapes nothing until
   M6; a table of its own would mean the same number typed twice then, or a migration.
3. **Either speed may be typed without the other**, and throttling needs both. Cost: someone who
   types only the upload finds Throttle still off, with a line saying why.
4. **A throttle is state, not config**: a file of its own, no apply and confirm, no place in the
   config's backup. Cost: a restored backup does not bring throttles with it; in the config, a
   click would need the dialog and the countdown.
5. **The API takes any share from 1 to 99% and a time in seconds**; the panel offers four shares
   and whole hours. Cost: none seen; it lets a script do more than the panel and lets the
   harness use a throttle of seconds.
6. **At most 720 hours, and at most 256 throttles.** Cost: a longer temporary one has to be
   Permanent; a 257th device is refused.
7. **"The line" is the WAN with the default route, and with no default route the WAN of the
   lowest priority**, said by the router and read by the panel. Cost: with two WANs of different
   speeds a device's cap follows whichever is active, and M6 owns the better answer; the
   dashboard's own rule for its WAN gives way to the router's, which with one WAN is the same
   WAN.
8. **Counters are read every second whether or not anyone is looking**, as the interface
   counters are. Cost: about a millisecond of the router's time a second, for ever. Reading only
   while watched would let a replaced table set a device's total back unseen.
9. **No history per device**, and nothing kept across a restart but the throttles. Cost: the page
   cannot say who filled the line an hour ago.
10. **A device leaves the list five minutes after it last moved anything.** Cost: a device that
    speaks once an hour is mostly absent. It is on Leases.
11. **Tables of their own, and a second chain on the forward hook**, where the spike put the
    rules in the firewall's table. Cost: this layout is proven on the development machine's
    kernel and not yet on the router's; the harness proves it first. The other way, every
    firewall change would empty the counters and lift every cap for an instant.
12. **A download is told by a bit of the packet mark.** Cost: one of 32 bits is spent, and M6
    must mask it. The hook offers no other way that was found.
13. **The kernel's default bucket**: a second of the rate. Cost: a held device gets about a
    second at up to twice its cap when it starts, which a speed test of a few seconds will show.
14. **Heaviest first is by share of the line**, not by Mbit/s. Cost: the mockup's rows were in
    the other order; on a line with a small upload, an uploader ranks above a far larger
    download.
15. **The table holds its order under the pointer or the keyboard's focus**, and takes it up
    again when both leave. Cost: someone who parks the pointer on the table sees an order that
    grows stale.
16. **The choice above the table opens at Temporary, 2 hours, every time.** Cost: someone who
    always wants Permanent presses once more each visit; the other way a throttle meant for an
    evening lasts until someone remembers it.
17. **A throttle that cannot be in force is kept and says why**, where the call that makes one
    is refused when the line's speed is missing. Cost: two behaviours for one lack; keeping it
    means a speed taken out and put back does not lose the throttles.
18. **A device the router has never seen may be throttled** over the API. Cost: a mistyped
    address makes a throttle on nothing. The panel only offers devices it lists.
19. **Traffic's tiles are the sum of its rows; the dashboard's are the WAN's counters.** Cost:
    the two differ by the router's own traffic, which is small.
20. **A rule for the line is drawn on the chart only when it is inside the chart's scale.** Cost:
    on a quiet line the rule is not there, and the tile's share says the same thing. Stretching
    the scale to the line would flatten a quiet hour to nothing.
21. **A device with no lease shows no address.** Cost: a device with an address typed by hand is
    a name-less, address-less row with its MAC and its LAN. The toolbox's neighbour dump is
    where its address will come from.
22. **Nothing is built for M6's fast path.** Cost: M6's design starts with a constraint it did
    not choose.
23. **A service and a topic of their own** (`TrafficService`, `traffic`), where SPEC §8.3 has
    five services and five topics. Cost: a sixth of each. In `StateService` and on `counters`
    every subscriber to the interface counters would carry every device every second.
24. **While the router could not give the kernel its caps, no throttle is said to be in force**,
    though the ones from before the failure may still hold. Cost: the page understates for as
    long as the router is degraded; the other way it could say "held" of a device that is free.
    For the moment between a click and the kernel having the cap, under a second, the page does
    say "held".
25. **A click on the percent already pressed makes the throttle again** with the choice above
    the table. Cost: someone who expects a pressed button to switch off gets fresh hours and not
    a lift; Lift is beside it. Switching off there would let a double click throttle and lift.
