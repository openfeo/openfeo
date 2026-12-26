// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// A router's state as the dashboard's tests see it: a PPPoE WAN on a tagged port, a LAN across
// three ports and a second LAN as a VLAN of one of them, with addresses of every origin.

import {
  AddressOrigin,
  ConfigSchema,
  CountersSchema,
  create,
  EventSchema,
  PortUseKind,
  StateSchema,
  ThrottleIdle,
  ThrottleSchema,
  TrafficSchema,
  WanKind,
  WanPhase,
  type Config,
  type Counters,
  type Event,
  type State,
  type Throttle,
  type Traffic,
} from '@openfeo/client'

/** 7 November 2026, 09:14:22, in whatever zone the test runs in. */
export const WAN_UP_AT = new Date(2026, 10, 7, 9, 14, 22)
/** Three days and some hours later. */
export const NOW = new Date(2026, 10, 10, 19, 42, 30)
/** How long the fixture's router has been up at NOW: `3d 4h`. */
export const UPTIME_SECS = 273_600
/** When it booted, by NOW's clock. */
export const BOOTED = new Date(NOW.getTime() - UPTIME_SECS * 1000)

export function state(): State {
  return create(StateSchema, {
    generation: 42n,
    system: {
      hostname: 'openfeo',
      domain: 'home.arpa',
      version: '0.4.0',
      uptimeSecs: BigInt(UPTIME_SECS),
      timeSynced: true,
      healthy: true,
      tlsFingerprint: '3F:9A',
    },
    ports: [
      { name: 'p0', id: 'pci-0000:01:00.0', mac: '52:54:00:12:34:00', carrier: true, speedMbps: 2500, uses: [{ kind: PortUseKind.WAN, name: 'wan0', vlan: 911 }] },
      { name: 'p1', id: 'pci-0000:02:00.0', mac: '52:54:00:12:34:01', carrier: true, speedMbps: 2500, uses: [{ kind: PortUseKind.LAN, name: 'lan0' }] },
      { name: 'p2', id: 'pci-0000:03:00.0', mac: '52:54:00:12:34:02', carrier: false, uses: [{ kind: PortUseKind.LAN, name: 'lan0' }] },
      {
        name: 'p3',
        id: 'pci-0000:04:00.0',
        mac: '52:54:00:12:34:03',
        carrier: true,
        speedMbps: 1000,
        uses: [
          { kind: PortUseKind.LAN, name: 'lan0' },
          { kind: PortUseKind.LAN, name: 'iot', vlan: 20 },
        ],
      },
    ],
    wans: [
      {
        name: 'wan0',
        kind: WanKind.PPPOE,
        port: 'p0',
        vlan: 911,
        interface: 'ppp-wan0',
        phase: WanPhase.UP,
        phaseSinceUnixMs: BigInt(WAN_UP_AT.getTime()),
        ipv4: '203.0.113.100',
        ipv4Peer: '203.0.113.1',
        mtu: 1500,
        ipv6Prefixes: ['2001:db8:1::/48'],
        default4: true,
        default6: true,
      },
    ],
    lans: [
      {
        name: 'lan0',
        interface: 'br-lan0',
        members: ['p1', 'p2', 'p3'],
        ipv4: '192.168.1.1/24',
        ipv6: ['2001:db8:1:1::1/64', 'fd12:3456:789a:1::1/64'],
        dhcp: true,
        poolSize: 150,
        leases: 11,
      },
      {
        name: 'iot',
        interface: 'br-iot',
        members: ['p3.20'],
        ipv4: '192.168.20.1/24',
        ipv6: ['2001:db8:1:2::1/64'],
        vlan: 20,
        dhcp: true,
        poolSize: 50,
        leases: 3,
      },
    ],
    addresses: [
      { interface: 'ppp-wan0', address: '203.0.113.100', peer: '203.0.113.1', origin: AddressOrigin.PPP },
      { interface: 'ppp-wan0', address: '2001:db8:0:5:a1b2:c3d4:e5f6:789a/64', origin: AddressOrigin.ROUTER_ADVERTISEMENT },
      { interface: 'ppp-wan0', address: 'fe80::a1b2:c3d4:e5f6:789a/64', origin: AddressOrigin.LINK_LOCAL },
      { interface: 'br-lan0', address: '192.168.1.1/24', origin: AddressOrigin.CONFIG },
      { interface: 'br-lan0', address: '2001:db8:1:1::1/64', origin: AddressOrigin.DELEGATED_PREFIX },
      { interface: 'br-lan0', address: '2001:db8:9:1::1/64', origin: AddressOrigin.DELEGATED_PREFIX, deprecated: true },
      { interface: 'br-lan0', address: 'fd12:3456:789a:1::1/64', origin: AddressOrigin.ULA },
      { interface: 'br-iot', address: '192.168.20.1/24', origin: AddressOrigin.CONFIG },
    ],
  })
}

/** The same router on a DHCP WAN with no VLAN, as the lab's is. */
export function dhcpState(): State {
  const base = state()
  const wan = base.wans[0]
  if (wan !== undefined) {
    wan.kind = WanKind.DHCP
    wan.vlan = 0
    wan.interface = 'p0'
    wan.ipv4 = '203.0.113.100/24'
    wan.ipv4Peer = ''
    wan.gateway4 = '203.0.113.1'
    wan.ipv6Prefixes = []
  }
  return base
}

export function counters(monotonicMs: bigint, links: [name: string, rx: bigint, tx: bigint][], conntrack = 1842): Counters {
  return create(CountersSchema, {
    monotonicMs,
    links: links.map(([name, rxBytes, txBytes]) => ({ name, rxBytes, txBytes })),
    conntrack,
    conntrackMax: 262_144,
  })
}

/**
 * An event that happened at `at`. Its uptime is what the fixture's router would have stamped
 * (the time since BOOTED) unless given: the router's two stamps agree when its clock is right.
 */
export function event(topic: string, fields: Record<string, string> = {}, at: Date = NOW, uptimeMs?: bigint): Event {
  const sinceBoot = BigInt(Math.max(0, at.getTime() - BOOTED.getTime()))
  return create(EventSchema, { topic, fields, timeUnixMs: BigInt(at.getTime()), uptimeMs: uptimeMs ?? sinceBoot })
}

/**
 * The lab's config (`harness/fixtures/vm-dhcp.toml`) as the router hands it out: a DHCP WAN
 * on p0, one LAN on p2 with a pool and a reservation, and a port forward into that LAN.
 */
export function labConfig(): Config {
  return create(ConfigSchema, {
    configVersion: 1,
    system: { hostname: 'openfeo', domain: 'home.arpa' },
    wans: [{ name: 'wan0', port: 'p0', priority: 10, kind: { case: 'dhcp', value: { hostname: 'openfeo-lab' } } }],
    lans: [
      {
        name: 'lan0',
        ports: ['p2'],
        ipv4: '192.168.1.1/24',
        dhcp: {
          range: ['192.168.1.100', '192.168.1.200'],
          leaseSecs: 43200,
          static: [{ mac: '52:54:00:fe:10:10', ip: '192.168.1.10', hostname: 'nas' }],
        },
      },
    ],
    firewall: { wanPing: true, portForwards: [{ name: 'lan-http', proto: 'tcp', port: 2222, to: '192.168.1.2', toPort: 8080 }] },
  })
}

/**
 * The fixture's state while a change of config waits to be confirmed: applied `agoSecs`
 * before the router's uptime at NOW, with `windowSecs` to confirm it in.
 */
export function pendingState(agoSecs = 13, windowSecs = 120, effects: { subject: string; kind: number }[] = []): State {
  const applied = BigInt((UPTIME_SECS - agoSecs) * 1000)
  const made = create(StateSchema, {
    system: { pendingConfig: { appliedUptimeMs: applied, revertsUptimeMs: applied + BigInt(windowSecs * 1000), windowSecs, effects } },
  })
  const base = state()
  if (base.system !== undefined && made.system?.pendingConfig !== undefined) {
    base.system.pendingConfig = made.system.pendingConfig
  }
  return base
}

/**
 * The config of the router whose state is {@link state}: a PPPoE WAN on a tagged port that
 * carries IPv6, a LAN across three ports and a second LAN as a VLAN of one of them. As the
 * router hands it out: the account's password is not in it.
 */
export function routerConfig(): Config {
  return create(ConfigSchema, {
    configVersion: 1,
    system: { hostname: 'openfeo', domain: 'home.arpa' },
    wans: [
      {
        name: 'wan0',
        port: 'p0',
        vlan: 911,
        priority: 10,
        kind: { case: 'pppoe', value: { username: 'openfeo@isp.example' } },
        ipv6: { prefix: '2001:db8:1::/48' },
      },
    ],
    lans: [
      {
        name: 'lan0',
        ports: ['p1', 'p2', 'p3'],
        ipv4: '192.168.1.1/24',
        dhcp: {
          range: ['192.168.1.100', '192.168.1.249'],
          static: [
            { mac: '52:54:00:fe:10:10', ip: '192.168.1.10', hostname: 'nas' },
            { mac: '52:54:00:fe:10:11', ip: '192.168.1.11', hostname: 'printer' },
          ],
        },
      },
      { name: 'iot', ports: ['p3.20'], ipv4: '192.168.20.1/24', dhcp: { range: ['192.168.20.100', '192.168.20.149'] }, reaches: ['wan'] },
    ],
    firewall: { portForwards: [{ name: 'lan-http', proto: 'tcp', port: 8080, to: '192.168.1.10' }] },
  })
}

// ---- Who is using the line (SPEC §7.5): the mockup's line, 900 Mbit/s down and 110 up ----

const MBIT = 1_000_000

/** The fixture's router with its WAN marked as the line, and what the config says it carries in Mbit/s. */
export function lined(down?: number, up?: number, throttles: Throttle[] = []): State {
  const made = state()
  const wan = made.wans[0]
  if (wan !== undefined) {
    wan.line = true
    if (down !== undefined) {
      wan.lineDownloadKbit = down * 1000
    }
    if (up !== undefined) {
      wan.lineUploadKbit = up * 1000
    }
  }
  made.throttles = throttles
  return made
}

/**
 * A throttle at a share of the mockup's line, with `leftMs` to go when the router has been up
 * UPTIME_SECS (absent for one with no end); one that is idle holds no caps.
 */
export function throttle(mac: string, percent: number, leftMs?: number, idle = ThrottleIdle.UNSPECIFIED): Throttle {
  const inForce = idle === ThrottleIdle.UNSPECIFIED
  return create(ThrottleSchema, {
    mac,
    percent,
    ...(leftMs === undefined ? {} : { endsUptimeMs: BigInt(UPTIME_SECS * 1000 + leftMs) }),
    downBps: inForce ? BigInt(900 * MBIT * percent) / 100n : 0n,
    upBps: inForce ? BigInt(110 * MBIT * percent) / 100n : 0n,
    idle,
  })
}

/** A device, the rates it is moving at in Mbit/s, and how long ago it last moved (`null` for never). */
export type Device = [mac: string, lan: string, down: number, up: number, seenAgoMs?: number | null]

/**
 * Two reads of the devices' counters a second apart, the later at `endMs` on the router's boot
 * clock (its uptime at NOW unless said), between which each device moved what its rate says:
 * what the router pushes, and the panel makes the rates of.
 */
export function reads(devices: Device[], endMs = UPTIME_SECS * 1000): [Traffic, Traffic] {
  const at = (ms: number, part: number) =>
    create(TrafficSchema, {
      monotonicMs: BigInt(ms),
      devices: devices.map(([mac, lan, down, up, seenAgoMs = 0]) => ({
        mac,
        lan,
        downBytes: BigInt(Math.round(1_000_000_000 + (down * MBIT * part) / 8)),
        upBytes: BigInt(Math.round(1_000_000 + (up * MBIT * part) / 8)),
        ...(seenAgoMs === null ? {} : { seenMonotonicMs: BigInt(endMs - seenAgoMs) }),
      })),
    })
  return [at(endMs - 1000, 0), at(endMs, 1)]
}
