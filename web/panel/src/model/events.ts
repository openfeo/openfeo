// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// The router sends an event as a topic and its fields (SPEC §10); the panel writes the
// sentence. A topic this code does not know is shown as it came: a later part's event, or a
// newer router behind a page that was cached, is something that happened and is not dropped.

import type { Event } from '@openfeo/client'

import { clock, duration, durationWords } from './format'

/** A piece of a sentence; `mono` marks what a machine produced (a name, an address). */
export interface Part {
  text: string
  mono?: boolean
}

const said = (text: string): Part => ({ text })
const machine = (text: string): Part => ({ text, mono: true })

function asItCame(topic: string, fields: Record<string, string>): Part[] {
  const parts = [machine(topic === '' ? '(no topic)' : topic)]
  for (const key of Object.keys(fields).sort()) {
    parts.push(said(' '), machine(`${key}=${fields[key] ?? ''}`))
  }
  return parts
}

/** What became of a change of config (SPEC §5.5). A mode or a reason this code does not know is not guessed at. */
function configEvent(topic: string, field: (key: string) => string): Part[] | null {
  switch (topic) {
    case 'config.applied':
      if (field('mode') === 'pending') {
        return [said('A change of config was applied and waits to be confirmed.')]
      }
      return field('mode') === 'immediate' ? [said('A change of config was applied immediately.')] : null
    case 'config.confirmed':
      return [said('The change of config was confirmed.')]
    case 'config.reverted':
      switch (field('why')) {
        case 'asked':
          return [said('The change of config was reverted.')]
        case 'timeout':
          return [said('The change of config was not confirmed in time: the router went back.')]
        case 'restart':
          return [said('The change of config was reverted: the API restarted before it was confirmed.')]
        default:
          return null
      }
    case 'config.discarded':
      return [said('An unconfirmed change of config was discarded when the router started.')]
    default:
      return null
  }
}

/**
 * A device held to a share of the line, and let go (SPEC §7.5). The router names the device by
 * its hardware address, as it knows it; who asked is in the log. A share, a length or a reason
 * this code does not know is not guessed at.
 */
function trafficEvent(topic: string, field: (key: string) => string): Part[] | null {
  const mac = field('mac')
  if (mac === '') {
    return null
  }
  switch (topic) {
    case 'traffic.throttled': {
      if (!/^\d{1,2}$/.test(field('percent')) || !/^\d{1,9}$/.test(field('secs'))) {
        return null
      }
      const secs = Number(field('secs'))
      return [machine(mac), said(` was throttled to ${Number(field('percent'))}% of the line ${secs === 0 ? 'until it is lifted' : `for ${durationWords(secs)}`}.`)]
    }
    case 'traffic.lifted':
      switch (field('why')) {
        case 'asked':
          return [said('The throttle of '), machine(mac), said(' was lifted.')]
        case 'ran out':
          return [said('The throttle of '), machine(mac), said(' ran out.')]
        default:
          return null
      }
    default:
      return null
  }
}

function known(topic: string, fields: Record<string, string>): Part[] | null {
  const [family, name = '', ...rest] = topic.split('.')
  const what = rest.join('.')
  const field = (key: string) => fields[key] ?? ''
  if (family === 'health') {
    if (topic === 'health.ok') {
      return [said('The router is healthy again.')]
    }
    if (topic === 'health.degraded') {
      const unhealthy = field('unhealthy')
      return unhealthy === '' ? [said('The router is degraded.')] : [said('The router is degraded: '), machine(unhealthy), said('.')]
    }
    return null
  }
  if (family === 'config') {
    return configEvent(topic, field)
  }
  if (family === 'traffic') {
    return trafficEvent(topic, field)
  }
  if (name === '') {
    return null
  }
  if (family === 'wan') {
    switch (what) {
      case 'up':
        return [machine(name), said(' up.')]
      case 'down':
        return [machine(name), said(field('reason') === '' ? ' down.' : ` down: ${field('reason')}.`)]
      case 'addr':
      case 'prefix': {
        const value = field(what === 'addr' ? 'address' : 'prefix')
        if (value === '') {
          return null
        }
        if (field('change') === 'added') {
          return [machine(name), said(what === 'addr' ? ' has ' : ' was given '), machine(value), said('.')]
        }
        if (field('change') === 'withdrawn') {
          return [machine(name), said(' lost '), machine(value), said('.')]
        }
        return null
      }
      default:
        return null
    }
  }
  if (family === 'lan' && (what === 'lease.granted' || what === 'lease.released') && field('address') !== '') {
    // A client that gave no name is known by its hardware address.
    const who = field('host') !== '' ? field('host') : field('mac')
    const whom = who === '' ? said('a client') : machine(who)
    return what === 'lease.granted'
      ? [machine(name), said(' leased '), machine(field('address')), said(' to '), whom, said('.')]
      : [machine(name), said(' took back '), machine(field('address')), said(' from '), whom, said('.')]
  }
  return null
}

/** The sentence for an event, as parts to set in the text face or in mono. */
export function sentence(event: { topic: string; fields: Record<string, string> }): Part[] {
  return known(event.topic, event.fields) ?? asItCame(event.topic, event.fields)
}

/**
 * When an event happened, as the panel shows it: by the clock once the router's clock is
 * synced, and by the time since boot before that (until SNTP answers, the wall clock is only
 * the build's).
 *
 * The router stamps an event when it happens and never restamps it, so one from before the
 * clock was set (the WAN coming up at boot, the first leases) carries the build's date for
 * good. Both of an event's times travel for this: given how long the router has been up
 * (`sinceBootMs`, from its state), the event's own uptime says how long ago it was, and that
 * is counted back from now. With no state at hand there is only the stamp.
 */
export function when(event: Pick<Event, 'timeUnixMs' | 'uptimeMs'>, timeSynced: boolean, now: Date, sinceBootMs?: number): string {
  if (!timeSynced) {
    return `up ${duration(Number(event.uptimeMs / 1000n))}`
  }
  if (sinceBootMs === undefined) {
    return clock(event.timeUnixMs, now)
  }
  const ago = Math.max(0, sinceBootMs - Number(event.uptimeMs))
  return clock(BigInt(Math.round(now.getTime() - ago)), now)
}
