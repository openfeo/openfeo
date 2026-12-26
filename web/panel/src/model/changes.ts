// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// What applying a draft would alter (SPEC §8.4): every difference between the config as the
// router has it and the draft, in the order the pages show it. A setting is named as its page
// names it; a pool is one change and a LAN's reservations are one; a forward or a rule added
// or removed is one, and so is a local name; and anything else that differs, on a page this
// panel does not have yet or in a spelling no page writes, is listed by its path. Nothing that differs goes unlisted, and a
// password is never shown: only that it changed.

import {
  ConfigSchema,
  LanSchema,
  PortForwardSchema,
  RecordSchema,
  RuleSchema,
  toJson,
  WanSchema,
  type Config,
  type Dns,
  type Lan,
  type LanDhcp,
  type PortForward,
  type Record as DnsRecord,
  type Rule,
  type StaticLease,
  type Wan,
} from '@openfeo/client'

import { durationWords } from './format'
import { LINE_PATHS, mbitText } from './wan'

/** One line of the dialog: whose setting, what it is called, what it was and what it becomes. */
export interface Change {
  subject: string
  what: string
  before: string
  after: string
}

/** A change to a WAN or a LAN, with the fields of its message that the change accounts for. */
interface Setting {
  what: string
  before: string
  after: string
  covers: string[]
}

/** The lease time the router gives when the config names none. */
const DEFAULT_LEASE_SECS = 43_200

// ---- Any two messages, leaf by leaf ----

interface Leaf {
  /** Where, as the router writes a path: `port_forwards[0].to_port`. */
  path: string
  /** Empty when it was not there. */
  before: string
  /** Empty when it is no longer there. */
  after: string
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isMessages(value: unknown): value is unknown[] {
  return Array.isArray(value) && value.some(isObject)
}

/** A value with nothing beneath it, as it is written. A list of plain values is one. */
function written(value: unknown): string {
  return Array.isArray(value) ? value.map((item) => String(item)).join(', ') : String(value)
}

/** What a value that is left out reads as, by the kind of the one it is compared with: JSON leaves a default out. */
function leftOut(like: unknown): string {
  return typeof like === 'boolean' ? 'false' : typeof like === 'number' ? '0' : ''
}

/** Every leaf under something that is on one side only. */
function under(value: unknown, path: string, found: [path: string, value: string][]): void {
  if (isObject(value)) {
    for (const [key, inner] of Object.entries(value)) {
      under(inner, path === '' ? key : `${path}.${key}`, found)
    }
  } else if (isMessages(value)) {
    value.forEach((inner, at) => under(inner, `${path}[${at}]`, found))
  } else {
    found.push([path, written(value)])
  }
}

/** The leaves that differ between two messages in their JSON form (which leaves defaults out). */
function differ(a: unknown, b: unknown, path: string, found: Leaf[]): void {
  if (a === undefined && b === undefined) {
    return
  }
  const structured = (value: unknown) => isObject(value) || isMessages(value)
  if (a === undefined || b === undefined) {
    const there = a ?? b
    if (structured(there)) {
      // A whole message or list is on one side only: each of its leaves came or went.
      const leaves: [string, string][] = []
      under(there, path, leaves)
      if (leaves.length === 0) {
        // Present with nothing set in it, against not present at all.
        leaves.push([path, 'empty'])
      }
      for (const [at, value] of leaves) {
        found.push(a === undefined ? { path: at, before: '', after: value } : { path: at, before: value, after: '' })
      }
      return
    }
    const before = a === undefined ? leftOut(b) : written(a)
    const after = b === undefined ? leftOut(a) : written(b)
    if (before !== after) {
      found.push({ path, before, after })
    } else {
      // The one that is there is its kind's default, spelt out. JSON writes a default only
      // for a field that can be left unset, and for such a field unset is not the default
      // (a flag may mean "yes" when nobody says): the two are different configs.
      found.push(a === undefined ? { path, before: 'not set', after } : { path, before, after: 'not set' })
    }
    return
  }
  if (isObject(a) && isObject(b)) {
    for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
      differ(a[key], b[key], path === '' ? key : `${path}.${key}`, found)
    }
  } else if (isMessages(a) && isMessages(b)) {
    for (let at = 0; at < Math.max(a.length, b.length); at++) {
      differ(a[at], b[at], `${path}[${at}]`, found)
    }
  } else if (written(a) !== written(b)) {
    found.push({ path, before: written(a), after: written(b) })
  }
}

/** A path without its indices: the field it is, whichever element it is in. */
function fieldOf(path: string): string {
  return path.replace(/\[\d+\]/g, '')
}

function byPath(leaf: Leaf, prefix: string): Change {
  return { subject: `${prefix}${leaf.path}`, what: '', before: leaf.before, after: leaf.after === '' ? 'none' : leaf.after }
}

// ---- A WAN ----

const TYPES = { dhcp: 'DHCP', pppoe: 'PPPoE', static: 'Static' } as const

function typeName(wan: Wan): string {
  return wan.kind.case === undefined ? 'none' : TYPES[wan.kind.case]
}

function describeWan(wan: Wan): string {
  return `${typeName(wan)} on ${wan.port === '' ? 'no port' : wan.port}${wan.vlan === 0 ? '' : `.${wan.vlan}`}`
}

/** The settings of a WAN's own type, in the page's order: what each is called, its value, and its field. */
function typeSettings(wan: Wan): { what: string; value: string; field: string; secret?: boolean }[] {
  const kind = wan.kind
  switch (kind.case) {
    case 'pppoe':
      return [
        { what: 'username', value: kind.value.username, field: 'pppoe.username' },
        { what: 'password', value: kind.value.password, field: 'pppoe.password', secret: true },
        { what: 'service name', value: kind.value.service, field: 'pppoe.service' },
        { what: 'access concentrator', value: kind.value.ac, field: 'pppoe.ac' },
      ]
    case 'static':
      return [
        { what: 'address', value: kind.value.address, field: 'static.address' },
        { what: 'gateway', value: kind.value.gateway, field: 'static.gateway' },
        { what: 'DNS servers', value: kind.value.dns.join(', '), field: 'static.dns' },
      ]
    case 'dhcp':
      return [
        { what: 'hostname sent', value: kind.value.hostname, field: 'dhcp.hostname' },
        { what: 'vendor class sent', value: kind.value.vendorClass, field: 'dhcp.vendor_class' },
      ]
    default:
      return []
  }
}

function carries6(wan: Wan): boolean {
  return wan.ipv6 !== undefined && wan.ipv6.mode !== 'disabled'
}

function v6Settings(wan: Wan): { what: string; value: string; field: string }[] {
  const ipv6 = wan.ipv6
  return [
    { what: 'routed prefix', value: ipv6?.prefix ?? '', field: 'ipv6.prefix' },
    { what: 'prefix length to ask for', value: ipv6 === undefined || ipv6.pdHint === 0 ? '' : String(ipv6.pdHint), field: 'ipv6.pd_hint' },
    { what: 'IPv6 gateway', value: ipv6?.gateway ?? '', field: 'ipv6.gateway' },
  ]
}

/** A setting that differs, an empty value reading `none`. */
function differing(found: Setting[], what: string, before: string, after: string, field: string): void {
  if (before !== after) {
    found.push({ what, before: before === '' ? 'none' : before, after: after === '' ? 'none' : after, covers: [field] })
  }
}

function wanSettings(base: Wan, draft: Wan): Setting[] {
  const found: Setting[] = []
  const typed = base.kind.case === draft.kind.case
  if (!typed) {
    // The type, then what was typed for the new one. What the old one had goes with it.
    found.push({ what: 'type', before: typeName(base), after: typeName(draft), covers: ['static', 'dhcp', 'pppoe'] })
  }
  const was = new Map(typeSettings(base).map((setting) => [setting.what, setting.value]))
  for (const setting of typeSettings(draft)) {
    if (setting.secret === true) {
      // The router hands no password out, so one that is here was typed. It is never shown.
      if (setting.value !== '') {
        found.push({ what: setting.what, before: '', after: 'changed', covers: [setting.field] })
      }
    } else {
      differing(found, setting.what, typed ? (was.get(setting.what) ?? '') : '', setting.value, setting.field)
    }
  }
  differing(found, 'port', base.port, draft.port, 'port')
  differing(found, 'VLAN tag', base.vlan === 0 ? '' : String(base.vlan), draft.vlan === 0 ? '' : String(draft.vlan), 'vlan')
  differing(found, 'priority', String(base.priority), String(draft.priority), 'priority')
  const on = carries6(draft)
  if (carries6(base) !== on) {
    found.push({ what: 'IPv6', before: on ? 'off' : 'on', after: on ? 'on' : 'off', covers: ['ipv6'] })
  }
  if (on) {
    const before = new Map(v6Settings(base).map((setting) => [setting.what, carries6(base) ? setting.value : '']))
    for (const setting of v6Settings(draft)) {
      differing(found, setting.what, before.get(setting.what) ?? '', setting.value, setting.field)
    }
  }
  // What the line carries, in the unit it is typed in.
  const speed = (kbit: number | undefined) => (kbit === undefined ? '' : `${mbitText(kbit)} Mbit/s`)
  differing(found, 'line speed, download', speed(base.shaping?.downloadKbit), speed(draft.shaping?.downloadKbit), LINE_PATHS.download)
  differing(found, 'line speed, upload', speed(base.shaping?.uploadKbit), speed(draft.shaping?.uploadKbit), LINE_PATHS.upload)
  return found
}

// ---- A LAN ----

function describeLan(lan: Lan): string {
  return `${lan.ipv4 === '' ? 'no address' : lan.ipv4} on ${lan.ports.length === 0 ? 'no ports' : lan.ports.join(', ')}`
}

function poolWords(dhcp: LanDhcp): string {
  return dhcp.range.join(' – ')
}

function leaseWords(dhcp: LanDhcp): string {
  return durationWords(dhcp.leaseSecs === 0 ? DEFAULT_LEASE_SECS : dhcp.leaseSecs)
}

function count(n: number, what: string): string {
  return `${n} ${what}${n === 1 ? '' : 's'}`
}

/** A reservation is the same one when its MAC is, or its client identifier where it has no MAC. */
function leaseKey(lease: StaticLease): string {
  return lease.mac !== '' ? lease.mac : `id:${lease.clientId}`
}

/**
 * What happened to a LAN's reservations, together: how many were added, removed, changed, or
 * (`moved`: the LAN's own address changed) differ only in an address that followed the LAN.
 * Empty when nothing did.
 */
function reservationWords(base: StaticLease[], draft: StaticLease[], moved: boolean): string {
  const was = new Map(base.map((lease) => [leaseKey(lease), lease]))
  const kept = new Set<string>()
  let added = 0
  let changed = 0
  let carried = 0
  for (const lease of draft) {
    const key = leaseKey(lease)
    const before = was.get(key)
    if (before === undefined || kept.has(key)) {
      added += 1
      continue
    }
    kept.add(key)
    const same = before.mac === lease.mac && before.clientId === lease.clientId && before.hostname === lease.hostname
    if (same && before.ip === lease.ip) {
      continue
    }
    if (same && moved) {
      carried += 1
    } else {
      changed += 1
    }
  }
  const removed = base.length - kept.size
  return [
    added > 0 ? `${added} added` : '',
    removed > 0 ? `${removed} removed` : '',
    changed > 0 ? `${changed} changed` : '',
    carried > 0 ? `${carried} moved into the new subnet` : '',
  ]
    .filter((part) => part !== '')
    .join(', ')
}

/** What goes with a DHCP server that is switched off. */
function offWords(dhcp: LanDhcp): string {
  const pool = dhcp.range.length > 0
  const held = dhcp.static.length
  if (pool && held > 0) {
    return `off; its pool and ${count(held, 'reservation')} go`
  }
  if (pool) {
    return 'off; its pool goes'
  }
  return held > 0 ? `off; its ${count(held, 'reservation')} ${held === 1 ? 'goes' : 'go'}` : 'off'
}

/** What a LAN may reach, in words: an empty list is the internet alone, and `none` is nothing. */
function reaches(lan: Lan): string {
  const word = (name: string) => (name === 'wan' ? 'the internet' : name)
  const may = lan.reaches.length === 0 ? ['wan'] : lan.reaches.filter((name) => name !== 'none')
  return may.length === 0 ? 'nothing' : may.map(word).join(', ')
}

// ---- The firewall ----

const PROTOCOLS: Record<string, string> = { tcp: 'TCP', udp: 'UDP', icmp: 'ICMP', any: 'any protocol' }

function protocol(proto: string): string {
  return PROTOCOLS[proto] ?? proto
}

function describeForward(forward: PortForward): string {
  const on = forward.address === '' ? '' : ` on ${forward.address}`
  const to = forward.toPort === 0 ? forward.to : `${forward.to}:${forward.toPort}`
  return `${protocol(forward.proto)} ${forward.port}${on} to ${to === '' ? 'nowhere yet' : to}`
}

function forwardSettings(base: PortForward, draft: PortForward): Setting[] {
  const found: Setting[] = []
  const toPort = (forward: PortForward) => (forward.toPort === 0 ? 'the same port' : String(forward.toPort))
  const listens = (forward: PortForward) => (forward.address === '' ? 'the WAN’s address' : forward.address)
  differing(found, 'protocol', protocol(base.proto), protocol(draft.proto), 'proto')
  differing(found, 'port', String(base.port), String(draft.port), 'port')
  differing(found, 'target', base.to, draft.to, 'to')
  differing(found, 'target port', toPort(base), toPort(draft), 'to_port')
  differing(found, 'listens on', listens(base), listens(draft), 'address')
  return found
}

function origin(from: string): string {
  return from === 'wan' ? 'the internet' : from
}

function describeRule(rule: Rule): string {
  const ports = rule.ports.length === 0 ? '' : ` ${rule.ports.join(', ')}`
  return `from ${origin(rule.from)} to ${rule.to === '' ? 'nowhere yet' : rule.to}, ${protocol(rule.proto)}${ports}`
}

function ruleSettings(base: Rule, draft: Rule): Setting[] {
  const found: Setting[] = []
  // On its own a protocol is named as its choice is: "Any", not "any protocol".
  const chosen = (proto: string) => (proto === 'any' ? 'Any' : protocol(proto))
  differing(found, 'from', origin(base.from), origin(draft.from), 'from')
  differing(found, 'target', base.to, draft.to, 'to')
  differing(found, 'protocol', chosen(base.proto), chosen(draft.proto), 'proto')
  differing(found, 'ports', base.ports.join(', '), draft.ports.join(', '), 'ports')
  return found
}

/** The fields of the config outside the WANs and the LANs that a page names: not listed by path. */
const NAMED = [
  'firewall.port_forwards',
  'firewall.rules',
  'firewall.wan_ping',
  'dns.upstreams',
  'dns.use_wan_dns',
  'dns.records',
  'dns.rebind_allow',
  'system.hostname',
  'system.domain',
  'system.ntp_servers',
]

function lanSettings(base: Lan, draft: Lan): Setting[] {
  const found: Setting[] = []
  differing(found, 'address', base.ipv4, draft.ipv4, 'ipv4')
  differing(found, 'ports', base.ports.join(', '), draft.ports.join(', '), 'ports')
  differing(found, 'may reach', reaches(base), reaches(draft), 'reaches')

  const [was, now] = [base.dhcp, draft.dhcp]
  if (was !== undefined && now === undefined) {
    found.push({ what: 'DHCP server', before: 'on', after: offWords(was), covers: ['dhcp'] })
  } else if (now !== undefined) {
    if (was === undefined) {
      found.push({ what: 'DHCP server', before: 'off', after: 'on', covers: ['dhcp'] })
    }
    // Against a server that was off, what is listed is what was set for the new one.
    differing(found, 'pool', was === undefined ? '' : poolWords(was), poolWords(now), 'dhcp.range')
    differing(found, 'lease time', leaseWords(was ?? now), leaseWords(now), 'dhcp.lease_secs')
    const handed = (list: string[]) => (list.length === 0 ? 'the router' : list.join(', '))
    differing(found, 'DNS servers handed out', handed(was?.dns ?? []), handed(now.dns), 'dhcp.dns')
    differing(found, 'NTP servers handed out', handed(was?.ntp ?? []), handed(now.ntp), 'dhcp.ntp')
    const reserved = reservationWords(was?.static ?? [], now.static, base.ipv4 !== draft.ipv4)
    if (reserved !== '') {
      found.push({ what: 'reservations', before: '', after: reserved, covers: ['dhcp.static'] })
    }
  }

  const on = draft.ipv6 !== 'none'
  if ((base.ipv6 !== 'none') !== on) {
    // Whether it advertises, and its number in a delegation, go with IPv6 and come with it:
    // the router takes neither on a LAN that carries none.
    found.push({ what: 'IPv6', before: on ? 'off' : 'on', after: on ? 'on' : 'off', covers: on ? ['ipv6'] : ['ipv6', 'ra', 'ipv6_index'] })
  }
  if (on) {
    differing(found, 'routed /64', base.ipv6 === 'none' ? '' : base.ipv6, draft.ipv6, 'ipv6')
    const advertises = (lan: Lan) => (lan.ra === false ? 'off' : 'on')
    differing(found, 'router advertisements', advertises(base), advertises(draft), 'ra')
    differing(found, 'subnet number', base.ipv6Index === 0 ? '' : String(base.ipv6Index), draft.ipv6Index === 0 ? '' : String(draft.ipv6Index), 'ipv6_index')
  }
  return found
}

// ---- The whole config ----

/**
 * The changes to those of a list (the WANs, the LANs) that are in both configs under one
 * name, in the draft's order; one line for each that is only in the draft; then one for each
 * that is only in the base.
 */
function named<T extends { name: string }>(
  base: T[],
  draft: T[],
  kind: {
    /** What an added or removed one is called beside its name: `WAN`. */
    word: string
    /** What a line about one is headed by, when that is more than its name: `port forward nas-ssh`. */
    subject?: (item: T) => string
    /** What tells one from another, when that is more than its name: a local name and its address's family. */
    key?: (item: T) => string
    list: string
    describe: (item: T) => string
    settings: (base: T, draft: T) => Setting[]
    json: (item: T) => unknown
    secret?: string
  },
  found: Change[],
): void {
  const subject = kind.subject ?? ((item: T) => item.name)
  const key = kind.key ?? ((item: T) => item.name)
  for (const [at, item] of draft.entries()) {
    const before = base.find((other) => key(other) === key(item))
    if (before === undefined) {
      found.push({ subject: subject(item), what: kind.word, before: '', after: `added: ${kind.describe(item)}` })
      continue
    }
    const settings = kind.settings(before, item)
    found.push(...settings.map(({ what, before: was, after }) => ({ subject: subject(item), what, before: was, after })))
    // Whatever else differs between the two, in a field no setting above accounts for (a
    // spelling no page writes, a field a later schema adds), is listed by its path.
    const leaves: Leaf[] = []
    differ(kind.json(before), kind.json(item), '', leaves)
    for (const leaf of leaves) {
      const field = fieldOf(leaf.path)
      const covered = settings.some((setting) => setting.covers.some((cover) => field === cover || field.startsWith(`${cover}.`)))
      if (!covered && field !== kind.secret) {
        found.push(byPath(leaf, `${kind.list}[${at}].`))
      }
    }
  }
  for (const item of base) {
    if (!draft.some((other) => key(other) === key(item))) {
      found.push({ subject: subject(item), what: kind.word, before: kind.describe(item), after: 'removed' })
    }
  }
}

// ---- DNS ----

/** Whether the WAN's resolvers are used too, as the config says it: unsaid means yes, and is not the same file as yes. */
function tooWords(dns: Dns | undefined): string {
  return dns?.useWanDns === undefined ? 'not set' : dns.useWanDns ? 'yes' : 'no'
}

/** A local name is the same one when its name is and its address is of the same family. */
function recordKey(record: DnsRecord): string {
  return `${record.name.toLowerCase()} ${record.address.includes(':') ? 6 : 4}`
}

function recordSettings(base: DnsRecord, draft: DnsRecord): Setting[] {
  const found: Setting[] = []
  differing(found, 'address', base.address, draft.address, 'address')
  return found
}

/** Everything applying `draft` over `base` would alter, in the order the pages show it. */
export function changes(base: Config, draft: Config): Change[] {
  const found: Change[] = []
  const json = { useProtoFieldName: true }
  named(
    base.wans,
    draft.wans,
    { word: 'WAN', list: 'wans', describe: describeWan, settings: wanSettings, json: (wan) => toJson(WanSchema, wan, json), secret: 'pppoe.password' },
    found,
  )
  named(base.lans, draft.lans, { word: 'LAN', list: 'lans', describe: describeLan, settings: lanSettings, json: (lan) => toJson(LanSchema, lan, json) }, found)

  // The firewall, as its page has it: the forwards, the rules, the router itself.
  const [was, now] = [base.firewall, draft.firewall]
  named(
    was?.portForwards ?? [],
    now?.portForwards ?? [],
    {
      word: '',
      subject: (forward) => `port forward ${forward.name}`,
      list: 'firewall.port_forwards',
      describe: describeForward,
      settings: forwardSettings,
      json: (forward) => toJson(PortForwardSchema, forward, json),
    },
    found,
  )
  named(
    was?.rules ?? [],
    now?.rules ?? [],
    { word: '', subject: (rule) => `rule ${rule.name}`, list: 'firewall.rules', describe: describeRule, settings: ruleSettings, json: (rule) => toJson(RuleSchema, rule, json) },
    found,
  )
  const pings = (config: Config) => (config.firewall?.wanPing === true ? 'yes' : 'no')
  if (pings(base) !== pings(draft)) {
    found.push({ subject: 'The router', what: 'answers ping from the internet', before: pings(base), after: pings(draft) })
  }

  // DNS, as its page has it: the resolvers, the local names, the names let through.
  const dns: Setting[] = []
  const listed = (values: readonly string[] | undefined) => (values ?? []).join(', ')
  differing(dns, 'your own resolvers', listed(base.dns?.upstreams), listed(draft.dns?.upstreams), 'upstreams')
  if (tooWords(base.dns) !== tooWords(draft.dns)) {
    dns.push({ what: 'the WAN’s resolvers too', before: tooWords(base.dns), after: tooWords(draft.dns), covers: ['use_wan_dns'] })
  }
  found.push(...dns.map(({ what, before, after }) => ({ subject: 'DNS', what, before, after })))
  named(
    base.dns?.records ?? [],
    draft.dns?.records ?? [],
    {
      word: '',
      subject: (record) => `DNS record ${record.name}`,
      key: recordKey,
      list: 'dns.records',
      describe: (record) => (record.address === '' ? 'no address yet' : record.address),
      settings: recordSettings,
      json: (record) => toJson(RecordSchema, record, json),
    },
    found,
  )
  const through: Setting[] = []
  differing(through, 'names let through', listed(base.dns?.rebindAllow), listed(draft.dns?.rebindAllow), 'rebind_allow')
  found.push(...through.map(({ what, before, after }) => ({ subject: 'DNS', what, before, after })))

  // The router's own name and its time servers, as the System page has them.
  const own: Setting[] = []
  differing(own, 'hostname', base.system?.hostname ?? '', draft.system?.hostname ?? '', 'hostname')
  differing(own, 'domain', base.system?.domain ?? '', draft.system?.domain ?? '', 'domain')
  differing(own, 'time servers', listed(base.system?.ntpServers), listed(draft.system?.ntpServers), 'ntp_servers')
  found.push(...own.map(({ what, before, after }) => ({ subject: 'The router', what, before, after })))

  // The rest of the config, leaf by leaf. The WANs and the LANs are done, and so is what a
  // page names above; the admin's hash is neither sent nor taken, so it is never a change.
  const rest = (config: Config): Record<string, unknown> => {
    const whole = toJson(ConfigSchema, config, json) as Record<string, unknown>
    return Object.fromEntries(Object.entries(whole).filter(([key]) => key !== 'wans' && key !== 'lans'))
  }
  const leaves: Leaf[] = []
  differ(rest(base), rest(draft), '', leaves)
  for (const leaf of leaves) {
    const field = fieldOf(leaf.path)
    if (field === 'admin.password_hash' || field === 'admin' || NAMED.some((name) => field === name || field.startsWith(`${name}.`))) {
      continue
    }
    found.push(byPath(leaf, ''))
  }
  return found
}
