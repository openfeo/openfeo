// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

import { expect, test } from 'vitest'

import { sentence, when, type Part } from '../src/model/events'
import { event, NOW, UPTIME_SECS } from './fixtures'

const text = (parts: Part[]) => parts.map((part) => part.text).join('')
const mono = (parts: Part[]) => parts.filter((part) => part.mono === true).map((part) => part.text)
const said = (topic: string, fields: Record<string, string> = {}) => sentence({ topic, fields })

test('each topic part 1 emits has its sentence', () => {
  expect(text(said('wan.wan0.up'))).toBe('wan0 up.')
  expect(text(said('wan.wan0.down', { reason: 'no carrier' }))).toBe('wan0 down: no carrier.')
  expect(text(said('wan.wan0.down'))).toBe('wan0 down.')
  expect(text(said('wan.wan0.down', { reason: '' }))).toBe('wan0 down.')
  expect(text(said('wan.wan0.addr', { address: '203.0.113.100', change: 'added' }))).toBe('wan0 has 203.0.113.100.')
  expect(text(said('wan.wan0.addr', { address: '203.0.113.100', change: 'withdrawn' }))).toBe('wan0 lost 203.0.113.100.')
  expect(text(said('wan.wan0.prefix', { prefix: '2001:db8:1::/48', change: 'added' }))).toBe('wan0 was given 2001:db8:1::/48.')
  expect(text(said('wan.wan0.prefix', { prefix: '2001:db8:1::/48', change: 'withdrawn' }))).toBe('wan0 lost 2001:db8:1::/48.')
  expect(text(said('lan.lan0.lease.granted', { address: '192.168.1.23', host: 'pixel-8', mac: '02:00:00:00:00:0a' }))).toBe(
    'lan0 leased 192.168.1.23 to pixel-8.',
  )
  expect(text(said('lan.iot.lease.released', { address: '192.168.20.7', host: 'plug', mac: '02:00:00:00:00:0b' }))).toBe(
    'iot took back 192.168.20.7 from plug.',
  )
  expect(text(said('health.ok'))).toBe('The router is healthy again.')
  expect(text(said('health.degraded', { unhealthy: 'dns, nft' }))).toBe('The router is degraded: dns, nft.')
})

test('names and values are set apart as what a machine produced', () => {
  expect(mono(said('wan.wan0.down', { reason: 'no carrier' }))).toEqual(['wan0'])
  expect(mono(said('wan.wan0.addr', { address: '203.0.113.100', change: 'added' }))).toEqual(['wan0', '203.0.113.100'])
  expect(mono(said('lan.lan0.lease.granted', { address: '192.168.1.23', host: 'pixel-8' }))).toEqual(['lan0', '192.168.1.23', 'pixel-8'])
  expect(mono(said('health.degraded', { unhealthy: 'dns, nft' }))).toEqual(['dns, nft'])
  expect(mono(said('health.ok'))).toEqual([])
})

test('a lease with no host name names the MAC', () => {
  expect(text(said('lan.lan0.lease.granted', { address: '192.168.1.23', host: '', mac: '02:00:00:00:00:0a' }))).toBe(
    'lan0 leased 192.168.1.23 to 02:00:00:00:00:0a.',
  )
  expect(text(said('lan.lan0.lease.released', { address: '192.168.1.23', mac: '02:00:00:00:00:0a' }))).toBe(
    'lan0 took back 192.168.1.23 from 02:00:00:00:00:0a.',
  )
})

test('an unknown topic is shown as it came', () => {
  // A later part's event, or a newer router behind a page that was cached: shown, not dropped.
  expect(said('config.applied', { by: 'panel' })).toEqual([{ text: 'config.applied', mono: true }, { text: ' ' }, { text: 'by=panel', mono: true }])
  expect(said('update.staged')).toEqual([{ text: 'update.staged', mono: true }])
  expect(text(said('config.applied', { b: '2', a: '1' }))).toBe('config.applied a=1 b=2')
  // A topic of a known family with a part this code has not met is unknown too.
  expect(said('wan.wan0.probe', { loss: '3' })[0]).toEqual({ text: 'wan.wan0.probe', mono: true })
  expect(said('wan.wan0.addr', { address: '203.0.113.100', change: 'renumbered' })[0]).toEqual({ text: 'wan.wan0.addr', mono: true })
  expect(said('')).toEqual([{ text: '(no topic)', mono: true }])
})

test('an event is timed by the clock once it is synced', () => {
  expect(when(event('wan.wan0.up', {}, new Date(2026, 10, 10, 19, 42, 7)), true, NOW)).toBe('19:42:07')
  expect(when(event('wan.wan0.up', {}, new Date(2026, 10, 7, 21, 3, 0)), true, NOW)).toBe('7 Nov 21:03')
})

test('before the clock is synced an event shows the uptime', () => {
  // Until SNTP answers the wall clock is the build's; the time since boot is what is true.
  expect(when(event('wan.wan0.up', {}, NOW, 192_000n), false, NOW)).toBe('up 3m 12s')
  expect(when(event('wan.wan0.up', {}, NOW, 999n), false, NOW)).toBe('up 0s')
})

test('an event from before the clock was set is timed by how long ago it happened, not by its stamp', () => {
  // The router stamps an event when it happens, and until SNTP answers its clock is only the
  // build's. Everything at boot (the WAN coming up, the first leases) carries the build's date
  // for good. How long ago it happened is known from the boot clock, which never jumps.
  const built = new Date(2026, 9, 1, 12, 0, 0)
  const atBoot = event('wan.wan0.up', {}, built, 4_000n)
  // The router has been up a minute, so this was 56 seconds ago.
  expect(when(atBoot, true, NOW, 60_000)).toBe('19:41:34')
  // Three days into its uptime the same event is three days old.
  expect(when(atBoot, true, NOW, UPTIME_SECS * 1000)).toBe('7 Nov 15:42')
  // With no state at hand there is only the stamp to go by.
  expect(when(atBoot, true, NOW)).toBe('1 Oct 12:00')
  // An event the router stamped correctly reads the same either way.
  const later = event('wan.wan0.down', { reason: 'no carrier' }, new Date(2026, 10, 10, 19, 42, 7))
  expect(when(later, true, NOW, UPTIME_SECS * 1000)).toBe('19:42:07')
  expect(when(later, true, NOW)).toBe('19:42:07')
  // An uptime ahead of the router's own (a state that is a moment stale) is "now", not the future.
  expect(when(event('wan.wan0.up', {}, built, 61_000n), true, NOW, 60_000)).toBe('19:42:30')
})

test('a change of config is said as what became of it', () => {
  expect(text(said('config.applied', { mode: 'pending', effects: '1', window_secs: '120' }))).toBe('A change of config was applied and waits to be confirmed.')
  expect(text(said('config.applied', { mode: 'immediate', effects: '0', window_secs: '0' }))).toBe('A change of config was applied immediately.')
  expect(text(said('config.confirmed'))).toBe('The change of config was confirmed.')
  expect(text(said('config.reverted', { why: 'asked' }))).toBe('The change of config was reverted.')
  expect(text(said('config.reverted', { why: 'timeout' }))).toBe('The change of config was not confirmed in time: the router went back.')
  expect(text(said('config.reverted', { why: 'restart' }))).toBe('The change of config was reverted: the API restarted before it was confirmed.')
  expect(text(said('config.discarded'))).toBe('An unconfirmed change of config was discarded when the router started.')
  // Nothing in them is a machine's word.
  expect(mono(said('config.reverted', { why: 'timeout' }))).toEqual([])
})

test('a config event with a field it does not know is shown as it came', () => {
  expect(text(said('config.applied', { mode: 'staged' }))).toBe('config.applied mode=staged')
  expect(text(said('config.reverted', { why: 'operator' }))).toBe('config.reverted why=operator')
  expect(text(said('config.reverted'))).toBe('config.reverted')
  expect(text(said('config.exported'))).toBe('config.exported')
})

test('a throttle made, lifted and run out is said of the device it was', () => {
  const mac = '02:00:00:00:00:0a'
  expect(text(said('traffic.throttled', { mac, percent: '25', secs: '7200' }))).toBe('02:00:00:00:00:0a was throttled to 25% of the line for 2 hours.')
  expect(text(said('traffic.throttled', { mac, percent: '10', secs: '60' }))).toBe('02:00:00:00:00:0a was throttled to 10% of the line for 1 minute.')
  expect(text(said('traffic.throttled', { mac, percent: '75', secs: '0' }))).toBe('02:00:00:00:00:0a was throttled to 75% of the line until it is lifted.')
  expect(text(said('traffic.lifted', { mac, why: 'asked' }))).toBe('The throttle of 02:00:00:00:00:0a was lifted.')
  expect(text(said('traffic.lifted', { mac, why: 'ran out' }))).toBe('The throttle of 02:00:00:00:00:0a ran out.')
  // The device is what a machine produced; the rest is the panel's words.
  expect(mono(said('traffic.throttled', { mac, percent: '25', secs: '7200' }))).toEqual([mac])
  expect(mono(said('traffic.lifted', { mac, why: 'asked' }))).toEqual([mac])
})

test('a traffic event with a field it does not know is shown as it came', () => {
  const mac = '02:00:00:00:00:0a'
  expect(text(said('traffic.throttled', { mac, percent: 'most', secs: '7200' }))).toBe('traffic.throttled mac=02:00:00:00:00:0a percent=most secs=7200')
  expect(text(said('traffic.throttled', { mac, percent: '25' }))).toBe('traffic.throttled mac=02:00:00:00:00:0a percent=25')
  expect(text(said('traffic.throttled', { percent: '25', secs: '60' }))).toBe('traffic.throttled percent=25 secs=60')
  expect(text(said('traffic.lifted', { mac, why: 'replaced' }))).toBe('traffic.lifted mac=02:00:00:00:00:0a why=replaced')
  expect(text(said('traffic.lifted', { why: 'asked' }))).toBe('traffic.lifted why=asked')
  expect(text(said('traffic.counted', { mac }))).toBe('traffic.counted mac=02:00:00:00:00:0a')
})
