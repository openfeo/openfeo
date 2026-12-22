# 0028 — Per-device counting and caps in nftables: a mark for downloads, named limits through a map, tables of their own

Status: Accepted (22 December 2026)

## Context

M4 part 4a counts what each device on a LAN moves through a WAN and can hold a device to a
share of the line (SPEC §7.5). It is done in the kernel's own rules, which the router already
writes: no packet comes to userspace (SPEC §10), and one mechanism both counts and caps, so
what is counted is what is capped. A device is its hardware address, so IPv4 and IPv6 are one
device with no bookkeeping.

A spike on the router's kernel (Linux 6.18.59 in the lab VM, with `NETFILTER_EGRESS` and
`NF_TABLES_NETDEV` added) and with the pinned libnftables 1.1.7 found what the kernel and the
library allow of this. Four things were not what a reading of the manual suggests.

- **Where a download can be counted by hardware address.** An upload is easy: at the forward
  hook the packet still has the link header it arrived with, and `ether saddr` is the device.
  A download has the device's address only once it is on its way out of the LAN's bridge, and
  the one hook there is the netdev family's egress hook. At that hook the interface the packet
  came in by cannot be matched (`iifname "…"` matches nothing: 0 packets in the spike) and a
  route lookup is refused (`fib saddr oifname`: "Operation not supported"). So nothing at the
  hook itself says whether a packet came from a WAN or from another LAN.
- **A cap for each device.** nftables can keep a `limit` for each element of a set, and in its
  text syntax a set declared with a limit statement takes elements with rates of their own.
  The router speaks to libnftables in JSON alone (ADR-0012), and the JSON input of 1.1.7 reads
  only an element's value, timeout, expiry and comment (`json_parse_set_elem_expr`): a statement
  given with an element is dropped without an error. Every cap given that way came out at the
  set's default rate.
- **What the kernel keeps in a table.** The firewall's ruleset is one table replaced whole
  whenever it changes (SPEC §7.5). A set filled by packets and a limit's bucket live in their
  table: both are lost at every replacement.
- **A limit's bucket.** A byte limit's bucket holds one second of its rate. A packet larger
  than the bucket can never pass, and the kernel joins segments before it forwards them (up to
  64 KiB), so a cap of a few kilobytes a second would stop a device outright.

## Decision

- **A download is told by a bit of the packet mark.** In the forward hook a packet that came
  in by a WAN and goes out by a LAN has bit 30 (`0x40000000`) set in its mark; at the bridge's
  egress hook only marked packets are counted and capped. The bit is set after routing and
  after the firewall's verdict, so it steers nothing. It is the router's (SPEC §7.4): no WAN's
  mark uses it and it is never saved in a conntrack mark.
- **A cap is a named limit for each device and direction, reached through a map** from hardware
  address to limit (`limit name ether daddr map @held_down drop`). A cap is added, changed and
  lifted by one batch each, while traffic flows, and touches no other device's.
- **The counting and the caps live in tables of their own**, `table inet openfeo_traffic` (a
  chain on the forward hook at a later priority than the firewall's) and `table netdev
  openfeo_traffic` (a chain on each LAN bridge's egress hook). They are replaced only when
  their own definition changes. A packet the firewall drops never reaches them, so what the
  firewall refuses is not counted.
- **A small cap is given a burst** that makes its bucket hold the largest packet the kernel
  forwards, so that a cap never stops a device.
- **The kernel gains `NETFILTER_EGRESS` and `NF_TABLES_NETDEV`** (SPEC §4.2).

## Consequences

- One of the mark's 32 bits is spent. M6's per-WAN marks (`0x100 × (index + 1)`) are clear of
  it, and M6 has to mask it out where it saves a mark in conntrack.
- A flow that M6's flowtable carries passes neither hook's rules. M6's design has to keep the
  counters and the caps true, by keeping a held device's flows off the fast path and reading
  the flowtable's counters, or by other means it chooses.
- A cap drops what is over its rate where a shaper would queue it. Measured on the router's
  kernel, a transfer held to 225 Mbit/s averaged 224 both ways and ran between 191 and 244 from
  second to second; over PPPoE the same. The first second of a cap, and of a held device that
  was idle, carries up to twice the rate, since the bucket starts full.
- A device that changes its hardware address is a new device: it slips its throttle, and its
  old one stays listed until lifted.
- A table of devices that is full does not count a new device and still forwards it (the
  `update` that cannot add an element does not match, and the chain's policy accepts).
- A chain that names a device that is not there yet is accepted by the router's kernel, and
  the hook finds the device when it comes, so a LAN whose bridge is still to be made neither
  refuses the batch nor goes uncounted once it is made. That came with the name-based netdev
  hooks of Linux 6.16; an older kernel refuses the whole batch ("No such file or directory"),
  and drops a hook for good when its device goes. The x86 kernel this repo builds is past it.
  A target on an older kernel (M7's boards run OpenWrt's, SPEC §4.2) has to settle this in its
  own ADR: there the tables may name only bridges that exist, and have to be made anew when a
  bridge comes back. The sandbox scenarios run on whatever kernel the host has, so the one
  about a bridge made later holds either outcome, and the others make their bridges first.
- Reading both counter sets through libnftables took about a millisecond in the spike.
- If a later libnftables reads a statement given with a set element in JSON, the named limits
  and their maps could become one set; nothing needs it.
