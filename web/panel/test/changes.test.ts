// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// What the dialog lists before an apply (SPEC §8.4): every difference between the config as
// the router has it and the draft, each named as the page that edits it names it. The last
// test holds it to the schema: no leaf of the config can differ and go unlisted.

import {
  clone,
  ConfigSchema,
  create,
  PortForwardSchema,
  RecordSchema,
  RuleSchema,
  ScalarType,
  ShapingSchema,
  WanSchema,
  type Config,
  type DescField,
  type DescMessage,
  type PortForward,
  type Rule,
} from '@openfeo/client'
import { expect, test } from 'vitest'

import { changes, type Change } from '../src/model/changes'
import { renumber } from '../src/model/renumber'
import { labConfig } from './fixtures'

/** The lab's config with `edit` done to it, against the lab's config. */
function after(edit: (draft: Config) => void, base: Config = labConfig()): Change[] {
  const draft = clone(ConfigSchema, base)
  edit(draft)
  return changes(base, draft)
}

/** A config whose one WAN is PPPoE on a tagged port, carrying IPv6. */
function pppoeConfig(): Config {
  const config = labConfig()
  config.wans = create(ConfigSchema, {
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
  }).wans
  return config
}

const pppoe = (config: Config) => {
  const kind = config.wans[0]!.kind
  if (kind.case !== 'pppoe') {
    throw new Error('not PPPoE')
  }
  return kind.value
}

test('two configs that are equal have no changes', () => {
  expect(changes(labConfig(), labConfig())).toEqual([])
  expect(changes(pppoeConfig(), pppoeConfig())).toEqual([])
  // A copy is equal too.
  const config = labConfig()
  expect(changes(config, clone(ConfigSchema, config))).toEqual([])
})

test('each setting of a WAN is one change, named as the page names it', () => {
  const table: [(draft: Config) => void, Change][] = [
    [(d) => (pppoe(d).username = 'other@isp.example'), { subject: 'wan0', what: 'username', before: 'openfeo@isp.example', after: 'other@isp.example' }],
    [(d) => (pppoe(d).service = 'fibre'), { subject: 'wan0', what: 'service name', before: 'none', after: 'fibre' }],
    [(d) => (pppoe(d).ac = 'bras-1'), { subject: 'wan0', what: 'access concentrator', before: 'none', after: 'bras-1' }],
    [(d) => (d.wans[0]!.port = 'p1'), { subject: 'wan0', what: 'port', before: 'p0', after: 'p1' }],
    [(d) => (d.wans[0]!.vlan = 0), { subject: 'wan0', what: 'VLAN tag', before: '911', after: 'none' }],
    [(d) => (d.wans[0]!.priority = 20), { subject: 'wan0', what: 'priority', before: '10', after: '20' }],
    [(d) => (d.wans[0]!.ipv6 = undefined), { subject: 'wan0', what: 'IPv6', before: 'on', after: 'off' }],
    [(d) => (d.wans[0]!.ipv6!.prefix = ''), { subject: 'wan0', what: 'routed prefix', before: '2001:db8:1::/48', after: 'none' }],
    [(d) => (d.wans[0]!.ipv6!.pdHint = 60), { subject: 'wan0', what: 'prefix length to ask for', before: 'none', after: '60' }],
    [(d) => (d.wans[0]!.ipv6!.gateway = 'fe80::1'), { subject: 'wan0', what: 'IPv6 gateway', before: 'none', after: 'fe80::1' }],
  ]
  for (const [edit, change] of table) {
    expect(after(edit, pppoeConfig()), change.what).toEqual([change])
  }

  // The settings of a DHCP WAN, on the lab's.
  expect(after((d) => {
    const kind = d.wans[0]!.kind
    if (kind.case === 'dhcp') {
      kind.value.hostname = ''
      kind.value.vendorClass = 'isp-cpe'
    }
  })).toEqual([
    { subject: 'wan0', what: 'hostname sent', before: 'openfeo-lab', after: 'none' },
    { subject: 'wan0', what: 'vendor class sent', before: 'none', after: 'isp-cpe' },
  ])

  // A type changed: the type, then what was typed for the new one. What the old one had goes with it.
  expect(
    after((d) => {
      d.wans[0]!.kind = create(WanSchema, {
        kind: { case: 'static', value: { address: '203.0.113.10/24', gateway: '203.0.113.1', dns: ['203.0.113.1', '203.0.113.2'] } },
      }).kind
    }),
  ).toEqual([
    { subject: 'wan0', what: 'type', before: 'DHCP', after: 'Static' },
    { subject: 'wan0', what: 'address', before: 'none', after: '203.0.113.10/24' },
    { subject: 'wan0', what: 'gateway', before: 'none', after: '203.0.113.1' },
    { subject: 'wan0', what: 'DNS servers', before: 'none', after: '203.0.113.1, 203.0.113.2' },
  ])

  // IPv6 switched on: that, and what was typed for it.
  expect(after((d) => (d.wans[0]!.ipv6 = create(WanSchema, { ipv6: { prefix: '2001:db8:1::/48' } }).ipv6))).toEqual([
    { subject: 'wan0', what: 'IPv6', before: 'off', after: 'on' },
    { subject: 'wan0', what: 'routed prefix', before: 'none', after: '2001:db8:1::/48' },
  ])
  // "disabled" spelt out is off, as absent is: saying so is no change of IPv6, but it is a difference.
  const spelt = after((d) => (d.wans[0]!.ipv6 = create(WanSchema, { ipv6: { mode: 'disabled' } }).ipv6))
  expect(spelt).toHaveLength(1)
  expect(spelt[0]?.subject).toBe('wans[0].ipv6.mode')
})

test('each setting of a LAN is one change; a pool is one and the reservations are one', () => {
  const table: [(draft: Config) => void, Change][] = [
    [(d) => d.lans[0]!.ports.push('p1'), { subject: 'lan0', what: 'ports', before: 'p2', after: 'p2, p1' }],
    [(d) => (d.lans[0]!.ports = []), { subject: 'lan0', what: 'ports', before: 'p2', after: 'none' }],
    [
      (d) => (d.lans[0]!.dhcp!.range = ['192.168.1.50', '192.168.1.220']),
      { subject: 'lan0', what: 'pool', before: '192.168.1.100 – 192.168.1.200', after: '192.168.1.50 – 192.168.1.220' },
    ],
    [(d) => (d.lans[0]!.dhcp!.leaseSecs = 3600), { subject: 'lan0', what: 'lease time', before: '12 hours', after: '1 hour' }],
    [(d) => (d.lans[0]!.dhcp!.dns = ['192.168.1.53', '203.0.113.1']), { subject: 'lan0', what: 'DNS servers handed out', before: 'the router', after: '192.168.1.53, 203.0.113.1' }],
    [(d) => (d.lans[0]!.dhcp!.ntp = ['192.168.1.123']), { subject: 'lan0', what: 'NTP servers handed out', before: 'the router', after: '192.168.1.123' }],
    [(d) => (d.lans[0]!.ipv6 = 'none'), { subject: 'lan0', what: 'IPv6', before: 'on', after: 'off' }],
    [(d) => (d.lans[0]!.ipv6 = '2001:db8:1:1::1/64'), { subject: 'lan0', what: 'routed /64', before: 'none', after: '2001:db8:1:1::1/64' }],
    [(d) => (d.lans[0]!.ra = false), { subject: 'lan0', what: 'router advertisements', before: 'on', after: 'off' }],
    [(d) => (d.lans[0]!.ipv6Index = 7), { subject: 'lan0', what: 'subnet number', before: 'none', after: '7' }],
    [(d) => (d.lans[0]!.reaches = ['none']), { subject: 'lan0', what: 'may reach', before: 'the internet', after: 'nothing' }],
  ]
  for (const [edit, change] of table) {
    expect(after(edit), `${change.what} ${change.after}`).toEqual([change])
  }
  // IPv6 switched off takes what only an IPv6 LAN may have with it, in the one line.
  const advertising = labConfig()
  advertising.lans[0]!.ra = false
  advertising.lans[0]!.ipv6Index = 7
  expect(
    after((d) => {
      d.lans[0]!.ipv6 = 'none'
      d.lans[0]!.ra = undefined
      d.lans[0]!.ipv6Index = 0
    }, advertising),
  ).toEqual([{ subject: 'lan0', what: 'IPv6', before: 'on', after: 'off' }])

  // A lease time left to the router's default is the default, said either way.
  expect(after((d) => (d.lans[0]!.dhcp!.leaseSecs = 0))).toHaveLength(1)
  expect(after((d) => (d.lans[0]!.dhcp!.leaseSecs = 0))[0]?.subject).toBe('lans[0].dhcp.lease_secs')

  // The reservations together are one change, saying what happened to how many.
  const reserve = (d: Config, mac: string, ip: string, hostname: string) =>
    d.lans[0]!.dhcp!.static.push(create(ConfigSchema, { lans: [{ dhcp: { static: [{ mac, ip, hostname }] } }] }).lans[0]!.dhcp!.static[0]!)
  expect(after((d) => reserve(d, '02:00:00:aa:01:22', '192.168.1.20', 'printer'))).toEqual([{ subject: 'lan0', what: 'reservations', before: '', after: '1 added' }])
  expect(after((d) => (d.lans[0]!.dhcp!.static = []))).toEqual([{ subject: 'lan0', what: 'reservations', before: '', after: '1 removed' }])
  expect(after((d) => (d.lans[0]!.dhcp!.static[0]!.hostname = 'store'))).toEqual([{ subject: 'lan0', what: 'reservations', before: '', after: '1 changed' }])
  // An address alone, with the LAN where it was, is a change and not a move.
  expect(after((d) => (d.lans[0]!.dhcp!.static[0]!.ip = '192.168.1.11'))).toEqual([{ subject: 'lan0', what: 'reservations', before: '', after: '1 changed' }])
  expect(
    after((d) => {
      d.lans[0]!.dhcp!.static[0]!.hostname = 'store'
      reserve(d, '02:00:00:aa:01:22', '192.168.1.20', 'printer')
      reserve(d, '02:00:00:aa:01:23', '192.168.1.21', 'camera')
    }),
  ).toEqual([{ subject: 'lan0', what: 'reservations', before: '', after: '2 added, 1 changed' }])
  // One matched by its client identifier is the same one when the identifier is.
  const byId = labConfig()
  byId.lans[0]!.dhcp!.static[0]!.mac = ''
  byId.lans[0]!.dhcp!.static[0]!.clientId = '01020000aa0110'
  expect(after((d) => (d.lans[0]!.dhcp!.static[0]!.ip = '192.168.1.12'), byId)).toEqual([{ subject: 'lan0', what: 'reservations', before: '', after: '1 changed' }])
})

test('a password is said to have changed and never what to', () => {
  const found = after((d) => (pppoe(d).password = 'a-typed-secret'), pppoeConfig())
  expect(found).toEqual([{ subject: 'wan0', what: 'password', before: '', after: 'changed' }])
  expect(JSON.stringify(found)).not.toContain('a-typed-secret')
  // Nor on a WAN that becomes PPPoE, nor on one that is added.
  const switched = after((d) => {
    d.wans[0]!.kind = create(WanSchema, { kind: { case: 'pppoe', value: { username: 'openfeo@isp.example', password: 'a-typed-secret' } } }).kind
    d.wans.push(create(WanSchema, { name: 'wan1', port: 'p1', vlan: 911, kind: { case: 'pppoe', value: { username: 'two@isp.example', password: 'another-typed-secret' } } }))
  })
  expect(switched).toEqual([
    { subject: 'wan0', what: 'type', before: 'DHCP', after: 'PPPoE' },
    { subject: 'wan0', what: 'username', before: 'none', after: 'openfeo@isp.example' },
    { subject: 'wan0', what: 'password', before: '', after: 'changed' },
    { subject: 'wan1', what: 'WAN', before: '', after: 'added: PPPoE on p1.911' },
  ])
  expect(JSON.stringify(switched)).not.toContain('typed-secret')
})

test('a renumbered LAN lists its address, its pool, its reservations as moved, and the forward that followed', () => {
  const found = after((d) => {
    const from = d.lans[0]!.ipv4
    d.lans[0]!.ipv4 = '192.168.2.1/24'
    renumber(d, from, '192.168.2.1/24')
  })
  expect(found).toEqual([
    { subject: 'lan0', what: 'address', before: '192.168.1.1/24', after: '192.168.2.1/24' },
    { subject: 'lan0', what: 'pool', before: '192.168.1.100 – 192.168.1.200', after: '192.168.2.100 – 192.168.2.200' },
    { subject: 'lan0', what: 'reservations', before: '', after: '1 moved into the new subnet' },
    { subject: 'port forward lan-http', what: 'target', before: '192.168.1.2', after: '192.168.2.2' },
  ])
})

test('what a renumbering carried elsewhere is listed by what it is', () => {
  const base = labConfig()
  const more = create(ConfigSchema, {
    firewall: { rules: [{ name: 'cameras', from: 'wan', to: '192.168.1.64/26', proto: 'tcp', ports: ['554'] }] },
    dns: { records: [{ name: 'nas', address: '192.168.1.10' }], upstreams: ['192.168.1.53'] },
  })
  base.firewall!.rules = more.firewall!.rules
  base.dns = more.dns
  const found = after((d) => {
    d.lans[0]!.ipv4 = '192.168.2.1/24'
    renumber(d, '192.168.1.1/24', '192.168.2.1/24')
  }, base)
  expect(found.slice(3)).toEqual([
    { subject: 'port forward lan-http', what: 'target', before: '192.168.1.2', after: '192.168.2.2' },
    { subject: 'rule cameras', what: 'target', before: '192.168.1.64/26', after: '192.168.2.64/26' },
    { subject: 'DNS', what: 'your own resolvers', before: '192.168.1.53', after: '192.168.2.53' },
    { subject: 'DNS record nas', what: 'address', before: '192.168.1.10', after: '192.168.2.10' },
  ])
})

test('a WAN or a LAN added or removed is one change that says what it is', () => {
  expect(
    after((d) => {
      d.wans.push(create(WanSchema, { name: 'wan1', port: 'p1', vlan: 911, priority: 20, kind: { case: 'pppoe', value: { username: 'two@isp.example' } } }))
      d.lans.push(create(ConfigSchema, { lans: [{ name: 'guest', ports: ['p3'], ipv4: '192.168.3.1/24', dhcp: { range: ['192.168.3.100', '192.168.3.200'] } }] }).lans[0]!)
    }),
  ).toEqual([
    { subject: 'wan1', what: 'WAN', before: '', after: 'added: PPPoE on p1.911' },
    { subject: 'guest', what: 'LAN', before: '', after: 'added: 192.168.3.1/24 on p3' },
  ])
  expect(
    after((d) => {
      d.wans = []
      d.lans = []
    }),
  ).toEqual([
    { subject: 'wan0', what: 'WAN', before: 'DHCP on p0', after: 'removed' },
    { subject: 'lan0', what: 'LAN', before: '192.168.1.1/24 on p2', after: 'removed' },
  ])
  // One that is new and still empty says so.
  expect(after((d) => d.lans.push(create(ConfigSchema, { lans: [{ name: 'guest' }] }).lans[0]!))).toEqual([
    { subject: 'guest', what: 'LAN', before: '', after: 'added: no address on no ports' },
  ])
  // Those that stay come first, in the draft's order; those that went, after.
  const two = labConfig()
  two.wans.push(create(WanSchema, { name: 'wan1', port: 'p1', priority: 20, kind: { case: 'dhcp', value: {} } }))
  expect(
    after((d) => {
      d.wans.shift()
      d.wans[0]!.priority = 5
    }, two).map((change) => [change.subject, change.what]),
  ).toEqual([
    ['wan1', 'priority'],
    ['wan0', 'WAN'],
  ])
})

test('a DHCP server turned off says what goes with it', () => {
  expect(after((d) => (d.lans[0]!.dhcp = undefined))).toEqual([{ subject: 'lan0', what: 'DHCP server', before: 'on', after: 'off; its pool and 1 reservation go' }])
  const three = labConfig()
  three.lans[0]!.dhcp!.static.push(...create(ConfigSchema, { lans: [{ dhcp: { static: [{ mac: '02:00:00:aa:01:22', ip: '192.168.1.20' }] } }] }).lans[0]!.dhcp!.static)
  expect(after((d) => (d.lans[0]!.dhcp = undefined), three)[0]?.after).toBe('off; its pool and 2 reservations go')
  const bare = labConfig()
  bare.lans[0]!.dhcp!.static = []
  expect(after((d) => (d.lans[0]!.dhcp = undefined), bare)[0]?.after).toBe('off; its pool goes')

  // Turned on: that, its pool, and what else was set for it.
  const off = labConfig()
  off.lans[0]!.dhcp = undefined
  expect(changes(off, labConfig())).toEqual([
    { subject: 'lan0', what: 'DHCP server', before: 'off', after: 'on' },
    { subject: 'lan0', what: 'pool', before: 'none', after: '192.168.1.100 – 192.168.1.200' },
    { subject: 'lan0', what: 'reservations', before: '', after: '1 added' },
  ])
})

test('a difference no page shows is listed by its path', () => {
  expect(after((d) => (d.system!.timezone = 'Europe/London'))).toEqual([{ subject: 'system.timezone', what: '', before: '', after: 'Europe/London' }])
  // A whole part of the config there, with nothing in it, against not there at all.
  const bare = labConfig()
  bare.firewall = undefined
  expect(after((d) => (d.firewall = create(ConfigSchema, { firewall: {} }).firewall), bare)).toEqual([{ subject: 'firewall', what: '', before: '', after: 'empty' }])
})

// ---- The Firewall page's settings, as it names them (M4 part 3b) ----

test('a port forward added or removed is one change that says what it is', () => {
  const forward = (init: Parameters<typeof create<typeof PortForwardSchema>>[1]) => create(PortForwardSchema, init)
  expect(after((d) => d.firewall!.portForwards.push(forward({ name: 'nas-ssh', proto: 'tcp', port: 2222, to: '192.168.1.10', toPort: 22 })))).toEqual([
    { subject: 'port forward nas-ssh', what: '', before: '', after: 'added: TCP 2222 to 192.168.1.10:22' },
  ])
  // With no port of its own it leads to the same port; with an address, it says where it listens.
  expect(after((d) => d.firewall!.portForwards.push(forward({ name: 'game', proto: 'udp', port: 27_015, to: '192.168.1.131', address: '198.51.100.2' })))).toEqual([
    { subject: 'port forward game', what: '', before: '', after: 'added: UDP 27015 on 198.51.100.2 to 192.168.1.131' },
  ])
  expect(after((d) => (d.firewall!.portForwards = []))).toEqual([{ subject: 'port forward lan-http', what: '', before: 'TCP 2222 to 192.168.1.2:8080', after: 'removed' }])
  // Renamed, it is another forward: the one that was is removed.
  expect(after((d) => (d.firewall!.portForwards[0]!.name = 'web'))).toEqual([
    { subject: 'port forward web', what: '', before: '', after: 'added: TCP 2222 to 192.168.1.2:8080' },
    { subject: 'port forward lan-http', what: '', before: 'TCP 2222 to 192.168.1.2:8080', after: 'removed' },
  ])
  // A router with no firewall settings at all gains its first forward.
  const bare = labConfig()
  bare.firewall = undefined
  expect(after((d) => (d.firewall = create(ConfigSchema, { firewall: { portForwards: [{ name: 'ssh', proto: 'tcp', port: 22, to: '192.168.1.2' }] } }).firewall), bare)).toEqual([
    { subject: 'port forward ssh', what: '', before: '', after: 'added: TCP 22 to 192.168.1.2' },
  ])
})

test('each field of a port forward is named as its column is', () => {
  const edit = (change: (forward: PortForward) => void) => after((d) => change(d.firewall!.portForwards[0]!))
  expect(edit((f) => (f.proto = 'udp'))).toEqual([{ subject: 'port forward lan-http', what: 'protocol', before: 'TCP', after: 'UDP' }])
  expect(edit((f) => (f.port = 2223))).toEqual([{ subject: 'port forward lan-http', what: 'port', before: '2222', after: '2223' }])
  expect(edit((f) => (f.to = '192.168.1.3'))).toEqual([{ subject: 'port forward lan-http', what: 'target', before: '192.168.1.2', after: '192.168.1.3' }])
  expect(edit((f) => (f.toPort = 0))).toEqual([{ subject: 'port forward lan-http', what: 'target port', before: '8080', after: 'the same port' }])
  expect(edit((f) => (f.address = '198.51.100.2'))).toEqual([{ subject: 'port forward lan-http', what: 'listens on', before: 'the WAN’s address', after: '198.51.100.2' }])
})

test('a rule is named, and so is each of its fields', () => {
  const base = labConfig()
  base.firewall!.rules = create(ConfigSchema, { firewall: { rules: [{ name: 'web6', from: 'wan', to: '2001:db8:1:1::10', proto: 'tcp', ports: ['80', '443'] }] } }).firewall!.rules
  const edit = (change: (rule: Rule) => void) => after((d) => change(d.firewall!.rules[0]!), base)
  expect(edit((r) => (r.from = 'lan0'))).toEqual([{ subject: 'rule web6', what: 'from', before: 'the internet', after: 'lan0' }])
  expect(edit((r) => (r.to = '2001:db8:1:1::11'))).toEqual([{ subject: 'rule web6', what: 'target', before: '2001:db8:1:1::10', after: '2001:db8:1:1::11' }])
  expect(edit((r) => (r.proto = 'udp'))).toEqual([{ subject: 'rule web6', what: 'protocol', before: 'TCP', after: 'UDP' }])
  expect(edit((r) => (r.ports = ['443']))).toEqual([{ subject: 'rule web6', what: 'ports', before: '80, 443', after: '443' }])
  expect(edit((r) => ((r.proto = 'icmp'), (r.ports = [])))).toEqual([
    { subject: 'rule web6', what: 'protocol', before: 'TCP', after: 'ICMP' },
    { subject: 'rule web6', what: 'ports', before: '80, 443', after: 'none' },
  ])
  expect(after((d) => (d.firewall!.rules = []), base)).toEqual([{ subject: 'rule web6', what: '', before: 'from the internet to 2001:db8:1:1::10, TCP 80, 443', after: 'removed' }])
  expect(after((d) => d.firewall!.rules.push(create(RuleSchema, { name: 'cameras-to-nas', from: 'iot', to: '192.168.1.10', proto: 'any' })), base)).toEqual([
    { subject: 'rule cameras-to-nas', what: '', before: '', after: 'added: from iot to 192.168.1.10, any protocol' },
  ])
})

test('what a LAN may reach is said in words', () => {
  const base = labConfig()
  expect(after((d) => (d.lans[0]!.reaches = ['wan', 'iot']), base)).toEqual([{ subject: 'lan0', what: 'may reach', before: 'the internet', after: 'the internet, iot' }])
  expect(after((d) => (d.lans[0]!.reaches = ['none']), base)).toEqual([{ subject: 'lan0', what: 'may reach', before: 'the internet', after: 'nothing' }])
  // An empty list and one that says wan mean the same; the file differs, so it is listed.
  expect(after((d) => (d.lans[0]!.reaches = ['wan']), base)).toEqual([{ subject: 'lans[0].reaches', what: '', before: '', after: 'wan' }])
})

test('whether the router answers ping is named', () => {
  expect(after((d) => (d.firewall!.wanPing = false))).toEqual([{ subject: 'The router', what: 'answers ping from the internet', before: 'yes', after: 'no' }])
})

// ---- The System page's settings, as it names them (M4 part 3b) ----

test('the router’s name and its time servers are named', () => {
  expect(after((d) => (d.system!.hostname = 'edge'))).toEqual([{ subject: 'The router', what: 'hostname', before: 'openfeo', after: 'edge' }])
  expect(after((d) => (d.system!.domain = 'lan.example'))).toEqual([{ subject: 'The router', what: 'domain', before: 'home.arpa', after: 'lan.example' }])
  expect(after((d) => (d.system!.ntpServers = ['0.pool.ntp.org', '203.0.113.1']))).toEqual([
    { subject: 'The router', what: 'time servers', before: 'none', after: '0.pool.ntp.org, 203.0.113.1' },
  ])
  // A router with no system settings at all gains a name.
  const bare = labConfig()
  bare.system = undefined
  expect(after((d) => (d.system = create(ConfigSchema, { system: { hostname: 'edge' } }).system), bare)).toEqual([{ subject: 'The router', what: 'hostname', before: 'none', after: 'edge' }])
})

// ---- The DNS page's settings, as it names them (M4 part 3b) ----

test('the DNS page’s settings are named as it names them', () => {
  const base = labConfig()
  base.dns = create(ConfigSchema, { dns: { upstreams: ['203.0.113.53'], records: [{ name: 'www', address: '192.168.1.10' }], rebindAllow: ['plex.direct'] } }).dns
  expect(after((d) => (d.dns!.upstreams = ['9.9.9.9', '2001:db8::53']), base)).toEqual([{ subject: 'DNS', what: 'your own resolvers', before: '203.0.113.53', after: '9.9.9.9, 2001:db8::53' }])
  expect(after((d) => (d.dns!.upstreams = []), base)).toEqual([{ subject: 'DNS', what: 'your own resolvers', before: '203.0.113.53', after: 'none' }])
  expect(after((d) => (d.dns!.rebindAllow = []), base)).toEqual([{ subject: 'DNS', what: 'names let through', before: 'plex.direct', after: 'none' }])
  expect(after((d) => (d.dns!.useWanDns = false), base)).toEqual([{ subject: 'DNS', what: 'the WAN’s resolvers too', before: 'not set', after: 'no' }])
  // What no page edits is still listed, by its path.
  expect(after((d) => (d.dns!.blocklists = ['ads']), base)).toEqual([{ subject: 'dns.blocklists', what: '', before: '', after: 'ads' }])
})

test('a local name is told from another by its name and its address’s family', () => {
  const base = labConfig()
  base.dns = create(ConfigSchema, { dns: { records: [{ name: 'www', address: '192.168.1.10' }, { name: 'www', address: '2001:db8:1:1::10' }] } }).dns
  const record = (name: string, address: string) => create(RecordSchema, { name, address })
  expect(after((d) => (d.dns!.records[1]!.address = '2001:db8:1:1::11'), base)).toEqual([{ subject: 'DNS record www', what: 'address', before: '2001:db8:1:1::10', after: '2001:db8:1:1::11' }])
  expect(after((d) => d.dns!.records.push(record('media', '192.168.1.10')), base)).toEqual([{ subject: 'DNS record media', what: '', before: '', after: 'added: 192.168.1.10' }])
  expect(after((d) => d.dns!.records.splice(0, 1), base)).toEqual([{ subject: 'DNS record www', what: '', before: '192.168.1.10', after: 'removed' }])
  // Renamed, it is another name: the one that was is removed.
  expect(after((d) => (d.dns!.records[0]!.name = 'web'), base)).toEqual([
    { subject: 'DNS record web', what: '', before: '', after: 'added: 192.168.1.10' },
    { subject: 'DNS record www', what: '', before: '192.168.1.10', after: 'removed' },
  ])
  // A router with no DNS settings gains its first name.
  const bare = labConfig()
  expect(after((d) => (d.dns = create(ConfigSchema, { dns: { records: [{ name: 'nas', address: '192.168.1.10' }] } }).dns), bare)).toEqual([
    { subject: 'DNS record nas', what: '', before: '', after: 'added: 192.168.1.10' },
  ])
})

test('a flag that can be left unset is a change when it is spelt out, and when it is left unset again', () => {
  // Unset, the forwarder also uses the WAN's resolvers; `false` spelt out stops that. JSON
  // leaves an unset flag out and writes `false` when it is spelt out: the two are not the
  // same config, though both read "false" to a comparison that fills in a default.
  const flag = (config: Config, value: boolean | undefined) => {
    config.dns = create(ConfigSchema, { dns: value === undefined ? {} : { useWanDns: value } }).dns
  }
  const unset = labConfig()
  flag(unset, undefined)
  expect(after((d) => flag(d, false), unset)).toEqual([{ subject: 'DNS', what: 'the WAN’s resolvers too', before: 'not set', after: 'no' }])
  // Spelt out as yes it means what unset means, and is still another file.
  expect(after((d) => flag(d, true), unset)).toEqual([{ subject: 'DNS', what: 'the WAN’s resolvers too', before: 'not set', after: 'yes' }])
  const spelt = labConfig()
  flag(spelt, false)
  expect(after((d) => flag(d, undefined), spelt)).toEqual([{ subject: 'DNS', what: 'the WAN’s resolvers too', before: 'no', after: 'not set' }])
  expect(after((d) => flag(d, false), spelt)).toEqual([])
})

test('the admin’s hash is never listed', () => {
  // It is not sent and not taken (SPEC §8.3): a draft that carries one changes nothing.
  expect(after((d) => (d.admin = create(ConfigSchema, { admin: { passwordHash: '$argon2id$not-a-real-hash' } }).admin))).toEqual([])
})

/** A step from a message to one of its fields: by name, and into the first element of a list. */
type Step = { field: DescField }

/** Every leaf field under a message, as the steps that lead to it. */
function leaves(schema: DescMessage, under: Step[] = [], depth = 0): Step[][] {
  return schema.fields.flatMap((field) => {
    const here = [...under, { field }]
    const message = field.fieldKind === 'message' ? field.message : field.fieldKind === 'list' && field.listKind === 'message' ? field.message : undefined
    return message === undefined ? [here] : depth > 6 ? [] : leaves(message, here, depth + 1)
  })
}

/**
 * Change the one leaf the steps lead to, making whatever stands on the way that is not
 * there. `spelt` sets a flag to `false` outright: for one that can be left unset, that is a
 * change of its own.
 */
function alter(config: Config, steps: Step[], spelt = false): void {
  let holder = config as unknown as Record<string, unknown>
  for (const [at, { field }] of steps.entries()) {
    const last = at === steps.length - 1
    let owner = holder
    let slot = field.localName
    if (field.oneof !== undefined) {
      const group = holder[field.oneof.localName] as { case?: string; value?: unknown }
      if (group.case !== field.localName) {
        holder[field.oneof.localName] = { case: field.localName, value: last ? undefined : create(field.message as DescMessage) }
      }
      owner = holder[field.oneof.localName] as Record<string, unknown>
      slot = 'value'
    }
    if (!last) {
      if (field.fieldKind === 'list') {
        const list = owner[slot] as unknown[]
        if (list.length === 0) {
          list.push(create(field.message as DescMessage))
        }
        holder = list[0] as Record<string, unknown>
      } else {
        owner[slot] ??= create(field.message as DescMessage)
        holder = owner[slot] as Record<string, unknown>
      }
      continue
    }
    const scalar = field.fieldKind === 'scalar' || (field.fieldKind === 'list' && field.listKind === 'scalar') ? field.scalar : undefined
    const other = (value: unknown): unknown =>
      scalar === ScalarType.STRING ? `${String(value ?? '')}x` : scalar === ScalarType.BOOL ? (spelt ? false : value !== true) : Number(value ?? 0) + 1
    if (field.fieldKind === 'list') {
      ;(owner[slot] as unknown[]).push(other(undefined))
    } else {
      owner[slot] = other(owner[slot])
    }
  }
}

test('nothing an apply would alter is left out', () => {
  const all = leaves(ConfigSchema)
  expect(all.length).toBeGreaterThan(50)
  const name = (steps: Step[]) => steps.map((step) => step.field.name).join('.')
  // Three configs to start from; the third has the tables the other two leave out, so that a
  // leaf inside one is changed on its own and not by the table's arriving.
  const whole = pppoeConfig()
  whole.dns = create(ConfigSchema, { dns: { upstreams: ['203.0.113.1'], records: [{ name: 'nas', address: '192.168.1.10' }] } }).dns
  whole.publicIpv4 = create(ConfigSchema, { publicIpv4: [{ prefix: '198.51.100.0/29' }] }).publicIpv4
  for (const base of [labConfig(), pppoeConfig(), whole]) {
    for (const steps of all) {
      if (name(steps) === 'admin.password_hash') {
        continue
      }
      const draft = clone(ConfigSchema, base)
      alter(draft, steps)
      expect(changes(base, draft).length, name(steps)).toBeGreaterThan(0)
      // A flag that can be left unset, spelt out as `false`.
      const leaf = steps.at(-1)?.field
      if (leaf?.fieldKind === 'scalar' && leaf.scalar === ScalarType.BOOL && leaf.proto.proto3Optional) {
        const explicit = clone(ConfigSchema, base)
        alter(explicit, steps, true)
        expect(changes(base, explicit).length, `${name(steps)} = false`).toBeGreaterThan(0)
      }
    }
  }
})

test('a typed speed is named among the changes, in Mbit/s', () => {
  const base = labConfig()
  const draft = clone(ConfigSchema, base)
  draft.wans[0]!.shaping = create(ShapingSchema, { downloadKbit: 900_000, uploadKbit: 18_500 })
  expect(changes(base, draft)).toEqual([
    { subject: 'wan0', what: 'line speed, download', before: 'none', after: '900 Mbit/s' },
    { subject: 'wan0', what: 'line speed, upload', before: 'none', after: '18.5 Mbit/s' },
  ])
  // One changed and one taken out, from a config that has both.
  const slower = clone(ConfigSchema, draft)
  slower.wans[0]!.shaping = create(ShapingSchema, { downloadKbit: 450_000 })
  expect(changes(draft, slower)).toEqual([
    { subject: 'wan0', what: 'line speed, download', before: '900 Mbit/s', after: '450 Mbit/s' },
    { subject: 'wan0', what: 'line speed, upload', before: '18.5 Mbit/s', after: 'none' },
  ])
  // A table with nothing in it against no table is two configs that differ, though neither
  // names a speed: it is said by its path, as whatever no setting covers is, and not passed over.
  const empty = clone(ConfigSchema, base)
  empty.wans[0]!.shaping = create(ShapingSchema, {})
  expect(changes(base, empty)).toEqual([{ subject: 'wans[0].shaping', what: '', before: '', after: 'empty' }])
})
