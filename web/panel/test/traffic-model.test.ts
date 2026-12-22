// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

import {
  create,
  LeaseSchema,
  LeasesSchema,
  ThrottleIdle,
  ThrottleSchema,
  TrafficSchema,
  type DeviceRate,
  type Lease,
  type Leases,
  type Throttle,
  type Traffic,
} from '@openfeo/client'
import { expect, test } from 'vitest'

import { filtered, heldSays, hoursProblem, kept, lineOf, ordered, rows, secsOf, SEEN_MS, SHARES, tiles, timeLeft, type DeviceRow } from '../src/model/traffic'
import { lined, state, throttle, UPTIME_SECS } from './fixtures'

// What the Traffic page works out from what the router sent: who is listed, in what order,
// what each row says and what the four tiles say. The line here is the mockup's: 900 Mbit/s
// down and 110 up.

const MBIT = 1_000_000
const MINUTE = 60_000
const HOUR = 3_600_000
/** The router's boot clock at the moment of every read here. */
const UPTIME_MS = UPTIME_SECS * 1000

const GAMES = '02:00:00:00:00:57'
const NAS = '02:00:00:00:00:20'
const TV = '02:00:00:00:00:61'
const PHONE = '02:00:00:00:00:3a'

/** One read: each device with its LAN and how long ago it last moved (`null` for never). */
function read(devices: [mac: string, lan: string, seenAgoMs?: number | null][]): Traffic {
  return create(TrafficSchema, {
    monotonicMs: BigInt(UPTIME_MS),
    devices: devices.map(([mac, lan, seenAgoMs = 0]) => ({
      mac,
      lan,
      ...(seenAgoMs === null ? {} : { seenMonotonicMs: BigInt(UPTIME_MS - seenAgoMs) }),
    })),
  })
}

/** Rates in Mbit/s, as the client makes them from two reads. */
function rated(each: [mac: string, down: number, up: number][]): Map<string, DeviceRate> {
  return new Map(each.map(([mac, down, up]) => [mac, { mac, downBitsPerSec: down * MBIT, upBitsPerSec: up * MBIT }]))
}

function lease(mac: string, address: string, hostname: string, more: Partial<Pick<Lease, 'lan' | 'joinedUnix'>> = {}): Lease {
  return create(LeaseSchema, { lan: more.lan ?? 'lan0', address, mac, hostname, joinedUnix: more.joinedUnix ?? 1n, expiresUnix: 43_200n })
}

function table(...leases: Lease[]): Leases {
  return create(LeasesSchema, { timeUnix: 1n, leases })
}

const macs = (list: DeviceRow[]) => list.map((row) => row.mac)

test('the line is the WAN the router marks, with each speed the config gives it', () => {
  expect(lineOf(state())).toBeUndefined()
  const both = lineOf(lined(900, 110))
  expect([both?.wan.name, both?.down, both?.up]).toEqual(['wan0', 900 * MBIT, 110 * MBIT])
  // A speed is said for a direction only when the config has one for it.
  const one = lineOf(lined(18.5))
  expect([one?.down, one?.up]).toEqual([18.5 * MBIT, undefined])
  const none = lineOf(lined())
  expect([none?.wan.name, none?.down, none?.up]).toEqual(['wan0', undefined, undefined])
  expect(SHARES).toEqual([10, 25, 50, 75])
  expect(SEEN_MS).toBe(300_000)
})

test('a device is joined to its lease by its hardware address', () => {
  const made = rows(
    read([[GAMES, 'lan0']]),
    rated([[GAMES, 412.6, 3.1]]),
    // The lease table writes the address in its own case, and holds others.
    table(lease(NAS, '192.168.1.20', 'nas'), lease(GAMES.toUpperCase(), '192.168.1.57', 'games-pc')),
    lined(900, 110),
    UPTIME_MS,
  )
  expect(made).toEqual([
    {
      mac: GAMES,
      name: 'games-pc',
      named: true,
      address: '192.168.1.57',
      lan: 'lan0',
      downBps: 412.6 * MBIT,
      upBps: 3.1 * MBIT,
      downShare: (412.6 * MBIT) / (900 * MBIT),
      upShare: (3.1 * MBIT) / (110 * MBIT),
    },
  ])
})

test('a device with leases on two LANs is named by the one it was seen on, and with no LAN said by the newest', () => {
  const both = table(lease(PHONE, '192.168.20.58', 'phone-guest', { lan: 'iot', joinedUnix: 900n }), lease(PHONE, '192.168.1.58', 'phone', { joinedUnix: 100n }))
  const seenOn = (lan: string) => rows(read([[PHONE, lan]]), null, both, lined(900, 110), UPTIME_MS)[0]
  expect([seenOn('lan0')?.name, seenOn('lan0')?.address, seenOn('lan0')?.lan]).toEqual(['phone', '192.168.1.58', 'lan0'])
  expect([seenOn('iot')?.name, seenOn('iot')?.address, seenOn('iot')?.lan]).toEqual(['phone-guest', '192.168.20.58', 'iot'])
  // The router does not know where it was last seen: the newest lease says, and gives its LAN.
  expect([seenOn('')?.name, seenOn('')?.address, seenOn('')?.lan]).toEqual(['phone-guest', '192.168.20.58', 'iot'])
})

test('a device with no lease has its MAC and its LAN', () => {
  const bare = { mac: TV, name: '', named: false, address: '', lan: 'iot', downBps: 0, upBps: 0, downShare: 0, upShare: 0 }
  expect(rows(read([[TV, 'iot']]), null, table(lease(NAS, '192.168.1.20', 'nas')), lined(900, 110), UPTIME_MS)).toEqual([bare])
  // And before the lease table has arrived at all.
  expect(rows(read([[TV, 'iot']]), null, null, lined(900, 110), UPTIME_MS)).toEqual([bare])
})

test('a lease with no name says none given', () => {
  const [row] = rows(read([[TV, 'lan0']]), null, table(lease(TV, '192.168.1.61', '')), lined(900, 110), UPTIME_MS)
  expect([row?.name, row?.named, row?.address]).toEqual(['none given', false, '192.168.1.61'])
})

test('heaviest first is by the larger share of the line', () => {
  // 100 up is nine tenths of the upload; 400 down is under half of the download.
  const made = rows(
    read([[GAMES, 'lan0'], [NAS, 'lan0'], [TV, 'lan0'], [PHONE, 'lan0']]),
    rated([[GAMES, 400, 2], [NAS, 1, 100], [TV, 0, 0], [PHONE, 30, 1]]),
    null,
    lined(900, 110),
    UPTIME_MS,
  )
  expect(macs(ordered(made))).toEqual([NAS, GAMES, PHONE, TV])
  // Whatever order they came in, and without changing what it was given.
  expect(macs(ordered([...made].reverse()))).toEqual([NAS, GAMES, PHONE, TV])
  expect(macs(made)).toEqual([GAMES, NAS, TV, PHONE])
})

test('devices that move the same are kept in one order', () => {
  const quiet = rows(read([[TV, 'lan0'], [GAMES, 'lan0'], [NAS, 'lan0']]), null, null, lined(900, 110), UPTIME_MS)
  expect(macs(ordered(quiet))).toEqual([NAS, GAMES, TV])
  expect(macs(ordered([...quiet].reverse()))).toEqual([NAS, GAMES, TV])
})

test('with no line speed heaviest is by the sum, and there are no shares', () => {
  const devices = read([[GAMES, 'lan0'], [NAS, 'lan0']])
  const rates = rated([[GAMES, 400, 2], [NAS, 1, 100]])
  const made = rows(devices, rates, null, lined(), UPTIME_MS)
  expect(made.map((row) => [row.downShare, row.upShare])).toEqual([[undefined, undefined], [undefined, undefined]])
  expect(made.every((row) => !('downShare' in row) && !('upShare' in row))).toBe(true)
  expect(macs(ordered(made))).toEqual([GAMES, NAS])
  // The same with no WAN marked as the line at all (a router from before the mark).
  expect(macs(ordered(rows(devices, rates, null, state(), UPTIME_MS)))).toEqual([GAMES, NAS])
  // With one speed there is that direction's share, and the order is still by the sum: a share
  // of the download alone would put a device filling the upload last.
  const half = rows(devices, rates, null, lined(900), UPTIME_MS)
  expect(half.map((row) => [row.downShare, row.upShare])).toEqual([[400 / 900, undefined], [1 / 900, undefined]])
  expect(macs(ordered(half))).toEqual([GAMES, NAS])
})

test('a held device that is away is listed last, says how long, and is not counted among the devices', () => {
  const held = lined(900, 110, [throttle(TV, 10), throttle(NAS, 25, 2 * HOUR), throttle(PHONE, 50)])
  const made = rows(
    // The tv was last seen three hours ago; the nas four minutes ago; the phone not since the
    // router started; the games pc now, moving nothing.
    read([[NAS, 'lan0', 4 * MINUTE], [PHONE, 'lan0', null], [GAMES, 'lan0'], [TV, 'lan0', 3 * HOUR + 20 * MINUTE]]),
    null,
    null,
    held,
    UPTIME_MS,
  )
  const by = new Map(made.map((row) => [row.mac, row]))
  expect(by.get(TV)?.away).toBe('not seen for 3 h')
  expect(by.get(PHONE)?.away).toBe('not seen since the router started')
  expect(by.get(NAS)?.away).toBeUndefined()
  expect(by.get(GAMES)?.away).toBeUndefined()
  // Those that are here first, though none of the four is moving anything.
  expect(macs(ordered(made))).toEqual([NAS, GAMES, PHONE, TV])
  expect(tiles(made, held)[2]).toEqual({ label: 'Devices', value: '2', foot: 'seen in the last 5 minutes' })
})

test('how long a device has been away is said by its largest unit', () => {
  const awayFor = (ms: number) => rows(read([[TV, 'lan0', ms]]), null, null, lined(900, 110, [throttle(TV, 10)]), UPTIME_MS)[0]?.away
  expect(awayFor(SEEN_MS)).toBeUndefined()
  expect(awayFor(SEEN_MS + 1)).toBe('not seen for 5 min')
  expect(awayFor(59 * MINUTE + 59_000)).toBe('not seen for 59 min')
  expect(awayFor(HOUR)).toBe('not seen for 1 h')
  expect(awayFor(47 * HOUR)).toBe('not seen for 47 h')
  expect(awayFor(48 * HOUR)).toBe('not seen for 2 d')
  // Only a held device is listed while away: one the router still lists a moment after it
  // went quiet is a device like any other.
  expect(rows(read([[TV, 'lan0', 6 * MINUTE]]), null, null, lined(900, 110), UPTIME_MS)[0]?.away).toBeUndefined()
})

test('rows keep the order they were held in, and a new device goes at the end', () => {
  const made = rows(read([[GAMES, 'lan0'], [NAS, 'lan0'], [TV, 'lan0'], [PHONE, 'lan0']]), null, null, lined(900, 110), UPTIME_MS)
  expect(macs(kept([TV, GAMES], made))).toEqual([TV, GAMES, NAS, PHONE])
  // One in the order that nobody remembers a row for has no place to keep; with nothing held the rows are as given.
  expect(macs(kept(['02:00:00:00:00:99', NAS], made))).toEqual([NAS, GAMES, TV, PHONE])
  expect(macs(kept([], made))).toEqual([GAMES, NAS, TV, PHONE])
})

test('a device that went while the order was held keeps its place, moving nothing', () => {
  const before = rows(read([[GAMES, 'lan0'], [NAS, 'lan0'], [TV, 'lan0'], [PHONE, 'lan0']]), rated([[GAMES, 412.6, 3.1], [NAS, 4, 1]]), null, lined(900, 110), UPTIME_MS)
  const last = new Map(before.map((row) => [row.mac, row]))
  const order = before.map((row) => row.mac)
  // The nas is forgotten: the rows beneath it are where they were, and it reads as nothing.
  const now = before.filter((row) => row.mac !== NAS)
  const held = kept(order, now, last)
  expect(macs(held)).toEqual([GAMES, NAS, TV, PHONE])
  const nas = held[1]!
  expect([nas.downBps, nas.upBps, nas.downShare, nas.upShare]).toEqual([0, 0, 0, 0])
  expect([nas.name, nas.lan]).toEqual([last.get(NAS)?.name, 'lan0'])
  // The others are the rows of now, not what was remembered.
  expect(held[0]).toBe(now[0])
  // With no speed for the line there was no share, and there is none.
  const plain = rows(read([[GAMES, 'lan0'], [NAS, 'lan0']]), rated([[NAS, 4, 1]]), null, lined(), UPTIME_MS)
  const gone = kept([GAMES, NAS], [plain[0]!], new Map(plain.map((row) => [row.mac, row])))[1]!
  expect([gone.downBps, 'downShare' in gone, 'upShare' in gone]).toEqual([0, false, false])
})

test('the filter reads names, addresses and MACs, in any case', () => {
  const made = rows(
    read([[GAMES, 'lan0'], [NAS, 'lan0'], [TV, 'iot'], [PHONE, 'lan0']]),
    null,
    table(lease(GAMES, '192.168.1.57', 'Games-PC'), lease(NAS, '192.168.1.20', 'nas'), lease(TV, '192.168.20.61', '', { lan: 'iot' })),
    lined(900, 110),
    UPTIME_MS,
  )
  expect(macs(filtered(made, ''))).toEqual([GAMES, NAS, TV, PHONE])
  expect(macs(filtered(made, '   '))).toEqual([GAMES, NAS, TV, PHONE])
  expect(macs(filtered(made, 'games'))).toEqual([GAMES])
  expect(macs(filtered(made, ' GAMES-pc '))).toEqual([GAMES])
  expect(macs(filtered(made, '168.20.'))).toEqual([TV])
  expect(macs(filtered(made, '00:3A'))).toEqual([PHONE])
  // "none given" is the page's word for a lease with no name, not the device's.
  expect(macs(filtered(made, 'none'))).toEqual([])
  // The filter is text, never a pattern, and it does not read the LAN.
  expect(macs(filtered(made, '.*'))).toEqual([])
  expect(macs(filtered(made, 'iot'))).toEqual([])
})

test('the tiles are the sum of the rows', () => {
  const made = rows(
    read([[GAMES, 'lan0'], [NAS, 'lan0'], [PHONE, 'lan0']]),
    rated([[GAMES, 412.6, 3.1], [NAS, 1.2, 27.4], [PHONE, 60.3, 70.6]]),
    null,
    lined(900, 110),
    UPTIME_MS,
  )
  expect(tiles(made, lined(900, 110))).toEqual([
    { label: 'Download', value: '474.1', unit: 'Mbit/s', foot: '53% of the line’s 900' },
    { label: 'Upload', value: '101.1', unit: 'Mbit/s', foot: '92% of the line’s 110' },
    { label: 'Devices', value: '3', foot: 'seen in the last 5 minutes' },
    { label: 'Throttled', value: '0' },
  ])
  // With no speed for the line there is nothing to be a share of; with one, that direction's.
  expect(tiles(made, lined()).slice(0, 2)).toEqual([
    { label: 'Download', value: '474.1', unit: 'Mbit/s' },
    { label: 'Upload', value: '101.1', unit: 'Mbit/s' },
  ])
  expect(tiles(made, lined(900)).slice(0, 2).map((tile) => tile.foot)).toEqual(['53% of the line’s 900', undefined])
  // Nothing moving is 0, and no device is none.
  expect(tiles([], lined(900, 110)).map((tile) => tile.value)).toEqual(['0', '0', '0', '0'])
})

test('throttled counts the temporary and the permanent', () => {
  const foot = (throttles: Throttle[]) => tiles([], lined(900, 110, throttles))[3]
  expect(foot([throttle(NAS, 25, 2 * HOUR), throttle(TV, 10)])).toEqual({ label: 'Throttled', value: '2', foot: '1 temporary · 1 permanent' })
  expect(foot([throttle(NAS, 25, 2 * HOUR), throttle(TV, 10, HOUR)])).toEqual({ label: 'Throttled', value: '2', foot: '2 temporary' })
  expect(foot([throttle(TV, 10)])).toEqual({ label: 'Throttled', value: '1', foot: '1 permanent' })
  expect(foot([])).toEqual({ label: 'Throttled', value: '0' })
})

test('a held line says its caps and what is left', () => {
  const nas = throttle(NAS, 25, HOUR + 42 * MINUTE + 30_000)
  expect(heldSays(nas, UPTIME_MS)).toBe('Held to 25% · 225 down / 27.5 up at most · 1 h 42 min left')
  // What is left is counted on the router's boot clock as it is by now.
  expect(heldSays(nas, UPTIME_MS + HOUR)).toBe('Held to 25% · 225 down / 27.5 up at most · 42 min left')
  // And the row carries it, with the share that is pressed.
  const [row] = rows(read([[NAS, 'lan0']]), null, null, lined(900, 110, [throttle(NAS.toUpperCase(), 25, HOUR + 42 * MINUTE)]), UPTIME_MS)
  expect(row?.held).toEqual({ percent: 25, idle: false, says: 'Held to 25% · 225 down / 27.5 up at most · 1 h 42 min left' })
  expect(rows(read([[GAMES, 'lan0']]), null, null, lined(900, 110, [nas]), UPTIME_MS)[0]?.held).toBeUndefined()
})

test('one with no end says until lifted', () => {
  expect(heldSays(throttle(TV, 10), UPTIME_MS)).toBe('Held to 10% · 90 down / 11 up at most · until lifted')
})

test('one not in force says why', () => {
  expect(heldSays(throttle(NAS, 25, undefined, ThrottleIdle.NO_LINE_SPEED), UPTIME_MS)).toBe('Held to 25% · not in force: the line’s speed is not set · until lifted')
  expect(heldSays(throttle(NAS, 25, HOUR + 42 * MINUTE, ThrottleIdle.NOT_APPLIED), UPTIME_MS)).toBe(
    'Held to 25% · not in force: the router could not set it · 1 h 42 min left',
  )
  // A reason this code has not met is still said to be one.
  expect(heldSays(throttle(NAS, 25, undefined, 9 as ThrottleIdle), UPTIME_MS)).toBe('Held to 25% · not in force · until lifted')
  const [row] = rows(read([[NAS, 'lan0']]), null, null, lined(undefined, undefined, [throttle(NAS, 25, undefined, ThrottleIdle.NO_LINE_SPEED)]), UPTIME_MS)
  expect(row?.held).toEqual({ percent: 25, idle: true, says: 'Held to 25% · not in force: the line’s speed is not set · until lifted' })
})

test('a small cap is said with the decimals it has', () => {
  // A tenth of a line of 18.5 down and 1.2 up.
  const small = create(ThrottleSchema, { mac: NAS, percent: 10, downBps: 1_850_000n, upBps: 120_000n })
  expect(heldSays(small, UPTIME_MS)).toBe('Held to 10% · 1.85 down / 0.12 up at most · until lifted')
})

test('time left is said to the minute', () => {
  expect(timeLeft(3 * 24 * HOUR + 4 * HOUR + 59 * MINUTE)).toBe('3 d 4 h left')
  expect(timeLeft(HOUR + 42 * MINUTE + 59_000)).toBe('1 h 42 min left')
  expect(timeLeft(42 * MINUTE + 59_999)).toBe('42 min left')
  expect(timeLeft(MINUTE)).toBe('1 min left')
  expect(timeLeft(59_999)).toBe('under a minute left')
  // A part that is nothing is not said; an end already passed, or no number, is the last form.
  expect(timeLeft(2 * HOUR)).toBe('2 h left')
  expect(timeLeft(3 * 24 * HOUR + 20 * MINUTE)).toBe('3 d left')
  expect(timeLeft(30 * 24 * HOUR)).toBe('30 d left')
  expect([0, -5_000, Number.NaN].map(timeLeft)).toEqual(['under a minute left', 'under a minute left', 'under a minute left'])
})

test('temporary for two hours is 7200 seconds and permanent is 0', () => {
  expect(secsOf('temporary', 2)).toBe(7200)
  expect(secsOf('temporary', 720)).toBe(2_592_000)
  expect(secsOf('permanent', 2)).toBe(0)
})

test('hours are a whole number from 1 to 720', () => {
  expect(['1', '2', '24', '720'].map(hoursProblem)).toEqual([undefined, undefined, undefined, undefined])
  for (const wrong of ['', '0', '721', '1.5', '-1', 'two', ' 2', '2h', '1e2', '٢']) {
    expect(hoursProblem(wrong), wrong).toBe('A whole number of hours, from 1 to 720.')
  }
})
