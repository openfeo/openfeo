// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// What the dashboard shows, as pure functions of what the router said (SPEC §8.4): the page
// holds no arithmetic and no wording of its own. Things are named as the config and the
// kernel have them; a status is a word; an enum value this code has not met reads "Unknown"
// rather than being guessed at or dropped.

import {
  AddressOrigin,
  PortUseKind,
  WanKind,
  WanPhase,
  type LanState,
  type LinkRate,
  type PortState,
  type State,
  type WanState,
} from '@openfeo/client'

import { DASH, portSpeed, rate, since, unitScale, type RateUnit } from './format'
import { lineOf, ordered, type DeviceRow } from './traffic'

const UNKNOWN = 'Unknown'

/**
 * The WAN the dashboard is about: the one the router marks as the line (SPEC §7.5), which is
 * the one a throttle is a share of. A router that marks none (one from before the mark) has the
 * WAN carrying the IPv4 default route, or failing that the first.
 */
export function defaultWan(state: State): WanState | undefined {
  return state.wans.find((wan) => wan.line) ?? state.wans.find((wan) => wan.default4) ?? state.wans[0]
}

function plural(count: number, one: string): string {
  return `${count} ${one}${count === 1 ? '' : 's'}`
}

function clients(state: State): number {
  return state.lans.reduce((sum, lan) => sum + lan.leases, 0)
}

/** The line under the page's title: the default WAN and since when, and who is on the LANs. */
export function headline(state: State): string {
  const wan = defaultWan(state)
  let first = 'No WAN configured'
  if (wan !== undefined) {
    switch (wan.phase) {
      case WanPhase.UP: {
        // The time it came up is the router's wall clock, which is only true once synced.
        const dated = state.system?.timeSynced === true && wan.phaseSinceUnixMs !== undefined
        first = dated ? `${wan.name} up since ${since(wan.phaseSinceUnixMs ?? 0n)}` : `${wan.name} up`
        break
      }
      case WanPhase.CONNECTING:
        first = `${wan.name} connecting`
        break
      case WanPhase.DOWN:
        first = wan.reason === '' ? `${wan.name} down` : `${wan.name} down: ${wan.reason}`
        break
      default:
        first = `${wan.name} unknown`
    }
  }
  return `${first} · ${plural(clients(state), 'client')} on ${plural(state.lans.length, 'LAN')}`
}

export interface Tile {
  label: string
  value: string
  unit?: string
  foot?: string
  spark?: number[]
  series?: 1 | 2
}

/** What is live beside the state: the default WAN's rate, its last minute, its hour's peak, the tracked connections. */
export interface Live {
  rate?: LinkRate | undefined
  history: { rx: number[]; tx: number[] }
  /** The highest ten-second average of the last hour, each way, in bits per second. */
  peak?: { rx: number; tx: number } | undefined
  conntrack?: { count: number; max: number } | undefined
}

/**
 * The four tiles: download, upload, clients, connections. Under a rate, how full the line is
 * that way when the config says what it carries, and then the hour's peak.
 */
export function tiles(state: State, live: Live): Tile[] {
  const line = lineOf(state)
  const flow = (label: string, bitsPerSec: number | undefined, spark: number[], series: 1 | 2, most: number | undefined, carries: number | undefined): Tile => {
    const tile: Tile = { label, value: DASH, spark, series }
    const beneath: string[] = []
    if (bitsPerSec !== undefined) {
      const { value, unit } = rate(bitsPerSec)
      tile.value = value
      tile.unit = unit
      if (carries !== undefined) {
        beneath.push(`${Math.round((bitsPerSec / carries) * 100)}% of the line`)
      }
    }
    if (most !== undefined) {
      // With its own unit: a number always has one, and the peak's need not be the rate's.
      const top = rate(most)
      beneath.push(`peak ${top.value} ${top.unit} in the last hour`)
    }
    if (beneath.length > 0) {
      tile.foot = beneath.join(' · ')
    }
    return tile
  }
  const leased: Tile = { label: 'Clients', value: String(clients(state)) }
  if (state.lans.length > 0) {
    leased.foot = state.lans.map((lan) => `${lan.leases} on ${lan.name}`).join(' · ')
  }
  const tracked: Tile =
    live.conntrack === undefined
      ? { label: 'Connections', value: DASH }
      : { label: 'Connections', value: String(live.conntrack.count), foot: `of ${live.conntrack.max} tracked` }
  return [
    flow('Download', live.rate?.rxBitsPerSec, live.history.rx, 1, live.peak?.rx, line?.down),
    flow('Upload', live.rate?.txBitsPerSec, live.history.tx, 2, live.peak?.tx, line?.up),
    leased,
    tracked,
  ]
}

/**
 * What the line is said to carry, as levels for its chart, in the chart's own unit: one each
 * way where the config says, and one for both when they are the same. The chart draws a level
 * only while it lies within the scale the data set.
 */
export function lineRules(state: State, unit: RateUnit): { value: number; label: string }[] {
  const line = lineOf(state)
  if (line === undefined) {
    return []
  }
  const scale = unitScale(unit)
  const level = (bitsPerSec: number, label: string) => ({ value: Number((bitsPerSec / scale).toPrecision(12)), label })
  if (line.down !== undefined && line.down === line.up) {
    return [level(line.down, 'line down and up')]
  }
  return [...(line.down === undefined ? [] : [level(line.down, 'line down')]), ...(line.up === undefined ? [] : [level(line.up, 'line up')])]
}

/** How many of the busiest devices the dashboard lists; the Traffic page has them all. */
const BUSIEST = 5

/** The heaviest devices by Traffic's own order, leaving out a held one that is away. */
export function busiest(rows: readonly DeviceRow[]): DeviceRow[] {
  return ordered(rows)
    .filter((row) => row.away === undefined)
    .slice(0, BUSIEST)
}

/** A busy device as the dashboard's table shows it: every cell as text. */
export interface BusyRow extends Record<string, string> {
  mac: string
  /** What it is called: its name, or its hardware address where it gave none or has no lease. */
  name: string
  /** 'yes' when `name` is the device's own word. */
  named: string
  address: string
  /** What it is moving each way, each with its unit; `0` for nothing at all. */
  down: string
  up: string
  /** "Held to 25%" for a device that is throttled. */
  held: string
}

export function busyRows(devices: readonly DeviceRow[]): BusyRow[] {
  const moving = (bitsPerSec: number) => {
    if (bitsPerSec === 0) {
      return '0'
    }
    const { value, unit } = rate(bitsPerSec)
    // The number and its unit never part at a line's end.
    return `${value}\u00a0${unit}`
  }
  return devices.map((row) => ({
    mac: row.mac,
    name: row.named ? row.name : row.mac,
    named: row.named ? 'yes' : '',
    address: row.address,
    down: moving(row.downBps),
    up: moving(row.upBps),
    held: row.held === undefined ? '' : `Held to ${row.held.percent}%`,
  }))
}

interface Rate {
  value: string
  unit: string
}

export interface Card {
  name: string
  role: string
  status: { word: string; tone?: 'ok' | 'info' | 'danger' }
  facts: { key: string; value: string }[]
  rates: { rx: Rate; tx: Rate } | null
  active: boolean
}

/** The design system's limit on a card: more than this belongs on a page of its own. */
const MOST_FACTS = 5

function ratesOf(rates: Map<string, LinkRate> | null, link: string): Card['rates'] {
  const found = rates?.get(link)
  return found === undefined ? null : { rx: rate(found.rxBitsPerSec), tx: rate(found.txBitsPerSec) }
}

function facts(pairs: [key: string, value: string][]): Card['facts'] {
  return pairs
    .filter(([, value]) => value !== '')
    .slice(0, MOST_FACTS)
    .map(([key, value]) => ({ key, value }))
}

const WAN_KINDS: Partial<Record<WanKind, string>> = {
  [WanKind.STATIC]: 'Static',
  [WanKind.DHCP]: 'DHCP',
  [WanKind.PPPOE]: 'PPPoE',
}

const WAN_STATUS: Partial<Record<WanPhase, Card['status']>> = {
  [WanPhase.UP]: { word: 'Up', tone: 'ok' },
  [WanPhase.CONNECTING]: { word: 'Connecting', tone: 'info' },
  [WanPhase.DOWN]: { word: 'Down', tone: 'danger' },
}

function wanCard(wan: WanState, rates: Map<string, LinkRate> | null, active: boolean): Card {
  const under = wan.vlan === 0 ? wan.port : `${wan.port}.${wan.vlan}`
  return {
    name: wan.name,
    role: `WAN · ${WAN_KINDS[wan.kind] ?? UNKNOWN}${wan.vlan === 0 ? '' : ` · VLAN ${wan.vlan}`}`,
    status: WAN_STATUS[wan.phase] ?? { word: UNKNOWN },
    facts: facts([
      // Why it is not up, in the console's own words.
      ['Reason', wan.phase === WanPhase.UP ? '' : wan.reason],
      ['IPv4', wan.ipv4],
      ['Gateway', wan.kind === WanKind.PPPOE ? wan.ipv4Peer : wan.gateway4],
      wan.ipv6 === '' ? ['Prefix', wan.ipv6Prefixes[0] ?? ''] : ['IPv6', wan.ipv6],
      ['Interface', wan.interface === under ? wan.interface : `${wan.interface} on ${under}`],
      ['MTU', wan.mtu === 0 ? '' : String(wan.mtu)],
    ]),
    rates: ratesOf(rates, wan.interface),
    active,
  }
}

function lanCard(lan: LanState, ports: PortState[], rates: Map<string, LinkRate> | null): Card {
  // A member is a port, or a VLAN of one (`p3.20`): it has a link when the port does.
  const linked = lan.members.some((member) => ports.find((port) => port.name === member.split('.')[0])?.carrier === true)
  return {
    name: lan.name,
    role: lan.vlan === undefined ? 'LAN' : `LAN · VLAN ${lan.vlan}`,
    status: linked ? { word: 'Up', tone: 'ok' } : { word: 'No link' },
    facts: facts([
      ['IPv4', lan.ipv4],
      ['IPv6', lan.ipv6[0] ?? ''],
      ['Interface', lan.interface],
      ['Ports', lan.members.join(' ')],
      ['DHCP', lan.dhcp ? `${lan.leases} / ${lan.poolSize} leases` : 'off'],
    ]),
    rates: ratesOf(rates, lan.interface),
    active: false,
  }
}

/** A card for each WAN, in the config's order, and then for each LAN. */
export function cards(state: State, rates: Map<string, LinkRate> | null): Card[] {
  const active = defaultWan(state)
  return [
    ...state.wans.map((wan) => wanCard(wan, rates, wan === active)),
    ...state.lans.map((lan) => lanCard(lan, state.ports, rates)),
  ]
}

const USE_KINDS: Partial<Record<PortUseKind, string>> = {
  [PortUseKind.WAN]: 'WAN',
  [PortUseKind.LAN]: 'LAN',
}

/** The physical ports in their own order, each with what its tooltip says in full. */
export function ports(state: State): { name: string; speed: string; wan: boolean; up: boolean; title: string }[] {
  return state.ports.map((port) => {
    const uses = port.uses.map((use) => `${USE_KINDS[use.kind] ?? UNKNOWN} ${use.name}${use.vlan === 0 ? '' : `, VLAN ${use.vlan}`}`)
    const said = [port.name, port.mac, ...(uses.length === 0 ? ['not in use'] : uses), ...(port.carrier ? [] : ['no link'])]
    return {
      name: port.name,
      speed: portSpeed(port),
      wan: port.uses.some((use) => use.kind === PortUseKind.WAN),
      up: port.carrier,
      title: said.filter((part) => part !== '').join(' · '),
    }
  })
}

const ORIGINS: Partial<Record<AddressOrigin, string>> = {
  [AddressOrigin.CONFIG]: 'Config',
  [AddressOrigin.PPP]: 'PPP',
  [AddressOrigin.DHCP]: 'DHCP',
  [AddressOrigin.ROUTER_ADVERTISEMENT]: 'Router advertisement',
  [AddressOrigin.DELEGATED_PREFIX]: 'Delegated prefix',
  [AddressOrigin.ULA]: 'ULA',
}

export interface AddressRow {
  interface: string
  /** The first row of its interface: the one that names it. */
  first: boolean
  address: string
  from: string
  deprecated: boolean
}

/**
 * Every address the kernel holds but the link-local ones, each interface's kept together in
 * the order the router first named it, with where each came from.
 */
export function addresses(state: State): AddressRow[] {
  const byInterface = new Map<string, AddressRow[]>()
  for (const held of state.addresses) {
    if (held.origin === AddressOrigin.LINK_LOCAL) {
      continue
    }
    const rows = byInterface.get(held.interface) ?? []
    rows.push({
      interface: held.interface,
      first: rows.length === 0,
      address: held.peer === '' ? held.address : `${held.address} peer ${held.peer}`,
      from: ORIGINS[held.origin] ?? UNKNOWN,
      deprecated: held.deprecated,
    })
    byInterface.set(held.interface, rows)
  }
  return [...byInterface.values()].flat()
}
