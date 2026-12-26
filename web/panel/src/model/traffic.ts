// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// What the Traffic page works out (SPEC §7.5, §8.4): who is using the line, in what order, and
// what is said of each. Pure functions of what the router sent: the devices' counters and the
// rates the client made of them, the lease table for a name and an address, and the state for
// the line and the throttles. The page holds no arithmetic and no wording of its own.

import { ThrottleIdle, type DeviceRate, type Lease, type Leases, type State, type Throttle, type Traffic, type WanState } from '@openfeo/client'

import type { Tile } from './dashboard'
import { mbit, mbitExact } from './format'

/** The shares of the line a row offers, in percent. */
export const SHARES = [10, 25, 50, 75] as const

/** How long after it last moved anything a device is still one of those here. */
export const SEEN_MS = 300_000

const MINUTE_MS = 60_000
const HOUR_MS = 3_600_000
const DAY_MS = 86_400_000

/** The longest a temporary throttle may be asked for, in hours: the router's thirty days. */
const MOST_HOURS = 720

/**
 * The line as the router marks it (one WAN at most), with what the config says it carries in
 * bits a second, each way where it says. A throttle needs both; a share is of whichever is said.
 */
export function lineOf(state: State): { wan: WanState; down?: number; up?: number } | undefined {
  const wan = state.wans.find((each) => each.line)
  if (wan === undefined) {
    return undefined
  }
  const line: { wan: WanState; down?: number; up?: number } = { wan }
  if (wan.lineDownloadKbit !== undefined && wan.lineDownloadKbit > 0) {
    line.down = wan.lineDownloadKbit * 1000
  }
  if (wan.lineUploadKbit !== undefined && wan.lineUploadKbit > 0) {
    line.up = wan.lineUploadKbit * 1000
  }
  return line
}

/** A device as the page lists it. */
export interface DeviceRow {
  mac: string
  /** The lease's hostname; "none given" with a lease and no name; nothing with no lease. */
  name: string
  /** Whether `name` is the device's own word: "none given" is the page's. */
  named: boolean
  /** The lease's, or nothing. */
  address: string
  /** Where the router last saw it, or else where its lease is. */
  lan: string
  downBps: number
  upBps: number
  /** Its part of what the line carries that way, from 0 to 1 and above; absent when the line's speed that way is not set. */
  downShare?: number
  upShare?: number
  /** Said of a held device that has not moved anything in the last five minutes: "not seen for 3 h". */
  away?: string
  /** Its throttle: the share that is pressed, whether it is not in force, and the line beneath the row. */
  held?: { percent: number; idle: boolean; says: string }
}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()

/** The lease that names a device: one on the LAN it was seen on before any other, and of those the newest. */
function leaseOf(leases: Leases | null, mac: string, lan: string): Lease | undefined {
  const own = (leases?.leases ?? []).filter((lease) => same(lease.mac, mac))
  const there = own.filter((lease) => lan !== '' && lease.lan === lan)
  return (there.length > 0 ? there : own).reduce<Lease | undefined>((newest, lease) => (newest === undefined || lease.joinedUnix > newest.joinedUnix ? lease : newest), undefined)
}

/** How long a device has been away, by its largest unit. */
function awayFor(ms: number): string {
  if (ms >= 2 * DAY_MS) {
    return `not seen for ${Math.floor(ms / DAY_MS)} d`
  }
  if (ms >= HOUR_MS) {
    return `not seen for ${Math.floor(ms / HOUR_MS)} h`
  }
  return `not seen for ${Math.floor(ms / MINUTE_MS)} min`
}

/**
 * Every device the router listed, in the router's order, joined by its hardware address to
 * its lease, its rate and its throttle. `rates` is null until there have been two reads, and a
 * device in neither is moving nothing. `uptimeMs` is the router's boot clock as it is by now,
 * which a throttle's end is counted against.
 */
export function rows(traffic: Traffic, rates: Map<string, DeviceRate> | null, leases: Leases | null, state: State, uptimeMs: number): DeviceRow[] {
  const line = lineOf(state)
  return traffic.devices.map((device) => {
    const lease = leaseOf(leases, device.mac, device.lan)
    const moving = rates?.get(device.mac)
    const row: DeviceRow = {
      mac: device.mac,
      name: lease === undefined ? '' : lease.hostname === '' ? 'none given' : lease.hostname,
      named: lease !== undefined && lease.hostname !== '',
      address: lease?.address ?? '',
      lan: device.lan !== '' ? device.lan : (lease?.lan ?? ''),
      downBps: moving?.downBitsPerSec ?? 0,
      upBps: moving?.upBitsPerSec ?? 0,
    }
    if (line?.down !== undefined) {
      row.downShare = row.downBps / line.down
    }
    if (line?.up !== undefined) {
      row.upShare = row.upBps / line.up
    }
    const throttle = state.throttles.find((each) => same(each.mac, device.mac))
    if (throttle !== undefined) {
      row.held = { percent: throttle.percent, idle: throttle.idle !== ThrottleIdle.UNSPECIFIED, says: heldSays(throttle, uptimeMs) }
      // Only a held device is listed while it is away; the router's clock for "seen" is the read's own.
      if (device.seenMonotonicMs === undefined) {
        row.away = 'not seen since the router started'
      } else {
        const quiet = Number(traffic.monotonicMs - device.seenMonotonicMs)
        if (quiet > SEEN_MS) {
          row.away = awayFor(quiet)
        }
      }
    }
    return row
  })
}

/**
 * How heavy a row is: the larger of its two shares of the line, so that a device filling the
 * upload ranks with one filling the download; the sum of its two rates when the line's speed
 * is not set both ways.
 */
function weight(row: DeviceRow): number {
  return row.downShare !== undefined && row.upShare !== undefined ? Math.max(row.downShare, row.upShare) : row.downBps + row.upBps
}

/**
 * Heaviest first; held devices that are away, last. Rows that weigh the same are in the order
 * of their rates' sum and then of their addresses, so that quiet devices do not shuffle.
 */
export function ordered(rows: readonly DeviceRow[]): DeviceRow[] {
  return [...rows].sort((a, b) => {
    const away = Number(a.away !== undefined) - Number(b.away !== undefined)
    return away || weight(b) - weight(a) || b.downBps + b.upBps - (a.downBps + a.upBps) || a.mac.localeCompare(b.mac)
  })
}

/**
 * A row as it was, with nothing moving and held to nothing: what a device that has gone keeps
 * its place as. The router lists every held device, so one it does not list is not held: it was
 * let go, or its throttle ran out, since the row was made.
 */
function still(row: DeviceRow): DeviceRow {
  const { mac, name, named, address, lan } = row
  const stopped: DeviceRow = { mac, name, named, address, lan, downBps: 0, upBps: 0 }
  if (row.downShare !== undefined) {
    stopped.downShare = 0
  }
  if (row.upShare !== undefined) {
    stopped.upShare = 0
  }
  return stopped
}

/**
 * `rows` in the order of the hardware addresses in `order`, with any that are not in it at the
 * end, as they came. A device in `order` that has no row now keeps its place as `last` has it,
 * with nothing moving and no throttle: a row that left while the order was held would move every row beneath
 * it up by one, under the pointer. One that `last` does not have either has no place to keep.
 */
export function kept(order: readonly string[], rows: readonly DeviceRow[], last: ReadonlyMap<string, DeviceRow> = new Map()): DeviceRow[] {
  const now = new Map(rows.map((row) => [row.mac, row]))
  const placed = new Set(order)
  const held = order.flatMap((mac) => {
    const gone = last.get(mac)
    return now.get(mac) ?? (gone === undefined ? [] : still(gone))
  })
  return [...held, ...rows.filter((row) => !placed.has(row.mac))]
}

/**
 * The rows with `text` in their name, address or MAC, without regard to case. The text is
 * itself, never a pattern; none finds every row; and "none given" is not a name to find.
 */
export function filtered(rows: readonly DeviceRow[], text: string): DeviceRow[] {
  const wanted = text.trim().toLowerCase()
  return rows.filter((row) => wanted === '' || [row.named ? row.name : '', row.address, row.mac].some((field) => field.toLowerCase().includes(wanted)))
}

/**
 * The four tiles: download, upload, devices, throttled. Download and upload are the sums of
 * the rows, so they are what devices are moving (the dashboard's are the WAN's own counters),
 * in Mbit/s as the table is. A held device that is away is listed and not counted.
 */
export function tiles(rows: readonly DeviceRow[], state: State): Tile[] {
  const line = lineOf(state)
  const flow = (label: string, bitsPerSec: number, carries: number | undefined): Tile => {
    const tile: Tile = { label, value: mbit(bitsPerSec), unit: 'Mbit/s' }
    if (carries !== undefined) {
      tile.foot = `${Math.round((bitsPerSec / carries) * 100)}% of the line’s ${mbitExact(carries)}`
    }
    return tile
  }
  const sum = (of: (row: DeviceRow) => number) => rows.reduce((total, row) => total + of(row), 0)
  const temporary = state.throttles.filter((throttle) => throttle.endsUptimeMs !== undefined).length
  const permanent = state.throttles.length - temporary
  const throttled: Tile = { label: 'Throttled', value: String(state.throttles.length) }
  const kinds = [temporary > 0 ? `${temporary} temporary` : '', permanent > 0 ? `${permanent} permanent` : ''].filter((kind) => kind !== '')
  if (kinds.length > 0) {
    throttled.foot = kinds.join(' · ')
  }
  return [
    flow('Download', sum((row) => row.downBps), line?.down),
    flow('Upload', sum((row) => row.upBps), line?.up),
    { label: 'Devices', value: String(rows.filter((row) => row.away === undefined).length), foot: 'seen in the last 5 minutes' },
    throttled,
  ]
}

/**
 * The line beneath a held row: `Held to 25% · 225 down / 27.5 up at most · 1 h 42 min left`.
 * The caps are the kernel's, in Mbit/s; one not in force says why in their place; one with no
 * end is held `until lifted`. `uptimeMs` is the router's boot clock as it is by now.
 */
export function heldSays(throttle: Throttle, uptimeMs: number): string {
  let caps: string
  switch (throttle.idle) {
    case ThrottleIdle.UNSPECIFIED:
      caps = `${mbitExact(Number(throttle.downBps))} down / ${mbitExact(Number(throttle.upBps))} up at most`
      break
    case ThrottleIdle.NO_LINE_SPEED:
      caps = 'not in force: the line’s speed is not set'
      break
    case ThrottleIdle.NOT_APPLIED:
      caps = 'not in force: the router could not set it'
      break
    default:
      caps = 'not in force'
  }
  const ends = throttle.endsUptimeMs === undefined ? 'until lifted' : timeLeft(Number(throttle.endsUptimeMs) - uptimeMs)
  return `Held to ${throttle.percent}% · ${caps} · ${ends}`
}

/**
 * What is left of a throttle, to the minute and by its two largest units: `3 d 4 h left`,
 * `1 h 42 min left`, `42 min left`, and `under a minute left` for less, an end already passed
 * included. A part that is nothing is not said (`2 h left`).
 */
export function timeLeft(ms: number): string {
  const minutes = Number.isFinite(ms) && ms > 0 ? Math.floor(ms / MINUTE_MS) : 0
  if (minutes < 1) {
    return 'under a minute left'
  }
  const hours = Math.floor(minutes / 60)
  const days = Math.floor(hours / 24)
  const two = (large: number, unit: string, small: number, lesser: string) => (small === 0 ? `${large} ${unit} left` : `${large} ${unit} ${small} ${lesser} left`)
  if (days > 0) {
    return two(days, 'd', hours % 24, 'h')
  }
  if (hours > 0) {
    return two(hours, 'h', minutes % 60, 'min')
  }
  return `${minutes} min left`
}

/** What a click asks the router for: the seconds of Temporary and its hours, and 0, until lifted, for Permanent. */
export function secsOf(kind: 'temporary' | 'permanent', hours: number): number {
  return kind === 'permanent' ? 0 : hours * 3600
}

/** What is wrong with the hours typed for a temporary throttle: they are a whole number from 1 to 720, in digits alone. */
export function hoursProblem(text: string): string | undefined {
  const hours = /^[0-9]+$/.test(text) ? Number(text) : Number.NaN
  return hours >= 1 && hours <= MOST_HOURS ? undefined : `A whole number of hours, from 1 to ${MOST_HOURS}.`
}
