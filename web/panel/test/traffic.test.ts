// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// The Traffic page (SPEC §7.5, §8.4), in the shell at /traffic: who is using the line, and a
// click that holds one of them to a share of it. The line here is the mockup's, 900 Mbit/s
// down and 110 up.

import { create, ErrorCode, LeasesSchema, RouterError, ThrottleIdle, type Leases, type State } from '@openfeo/client'
import { flushPromises, type DOMWrapper, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'

import type { FakeRouter } from './fake-router'
import { lined, NOW, reads, throttle, UPTIME_SECS, type Device } from './fixtures'
import { panelAt, signedIn, unmountAll } from './mounting'

const MINUTE = 60_000
const HOUR = 3_600_000
/** The router's boot clock when the browser's says NOW. */
const UPTIME_MS = UPTIME_SECS * 1000

const GAMES = '02:00:00:00:00:57'
const NAS = '02:00:00:00:00:20'
const TV = '02:00:00:00:00:61'
const PHONE = '02:00:00:00:00:3a'

const HOME: Device[] = [
  [NAS, 'lan0', 1.2, 27.4],
  [TV, 'lan0', 0, 0, 3 * HOUR + 20 * MINUTE],
  [GAMES, 'lan0', 412.6, 3.1],
]

const TABLE = create(LeasesSchema, {
  timeUnix: BigInt(Math.floor(NOW.getTime() / 1000)),
  leases: [
    { lan: 'lan0', address: '192.168.1.57', mac: GAMES, hostname: 'games-pc', joinedUnix: 1n },
    { lan: 'lan0', address: '192.168.1.20', mac: NAS, hostname: 'nas', joinedUnix: 1n },
    { lan: 'lan0', address: '192.168.1.61', mac: TV, hostname: 'tv', joinedUnix: 1n },
  ],
})

/** The mockup's house: the nas held to a quarter for another 1 h 42 min, the tv to a tenth until lifted and away. */
const HELD = () => lined(900, 110, [throttle(NAS, 25, HOUR + 42 * MINUTE + 30_000), throttle(TV, 10)])

interface Script {
  state?: State
  devices?: Device[] | null
  leases?: Leases
  prepare?: (router: FakeRouter) => void
}

/** The page on a router that has said its state, its leases and two reads of the devices. */
async function page(script: Script = {}) {
  const router = signedIn()
  script.prepare?.(router)
  const made = await panelAt('/traffic', router)
  router.push('state', script.state ?? HELD())
  router.push('leases', script.leases ?? TABLE)
  if (script.devices !== null) {
    for (const read of reads(script.devices ?? HOME)) {
      router.push('traffic', read)
    }
  }
  await flushPromises()
  return made
}

const rows = (wrapper: VueWrapper) => wrapper.findAll('.traffic__table tbody tr')
/** The hardware address each row is of, in the order they stand. */
const order = (wrapper: VueWrapper) => rows(wrapper).map((row) => row.find('.traffic__mac').text().split(' ')[0])
function rowOf(wrapper: VueWrapper, mac: string): DOMWrapper<Element> {
  const found = rows(wrapper).find((row) => row.find('.traffic__mac').text().startsWith(mac))
  if (found === undefined) {
    throw new Error(`no row for ${mac}`)
  }
  return found
}
const shares = (row: DOMWrapper<Element>) => row.findAll('.ofo-seg button')
const pressed = (row: DOMWrapper<Element>) => shares(row).map((button) => button.attributes('aria-pressed'))
const share = (row: DOMWrapper<Element>, percent: number) => {
  const found = shares(row).find((button) => button.text() === `${percent}%`)
  if (found === undefined) {
    throw new Error(`no ${percent}% on the row`)
  }
  return found
}
const lift = (row: DOMWrapper<Element>) => row.findAll('button').find((button) => button.text() === 'Lift')
/** The choice above the table: Temporary or Permanent, and the hours. */
const choose = async (wrapper: VueWrapper, kind: 'Temporary' | 'Permanent') => {
  await wrapper
    .findAll('.traffic__choice .ofo-seg button')
    .find((button) => button.text() === kind)
    ?.trigger('click')
}
const hours = (wrapper: VueWrapper) => wrapper.find('.traffic__choice input')
/** The four tiles, each as its label, its number with its unit, and what is said under it. */
const tilesOf = (wrapper: VueWrapper) =>
  wrapper
    .findAll('.traffic__tiles .ofo-stat')
    .map((tile) => [tile.find('.ofo-stat__label').text(), tile.find('.ofo-stat__value').text(), tile.find('.ofo-stat__foot').exists() ? tile.find('.ofo-stat__foot').text() : ''])
/** The words of the choice, around its controls. */
const said = (wrapper: VueWrapper) => wrapper.findAll('.traffic__choice > span').map((span) => span.text())
/** What the router refused of a row, as it is said beneath it. */
const refusal = (row: DOMWrapper<Element>) => row.find('.traffic__refused [role="alert"]')

/** Whether a control says it is waiting. It is never `disabled` for that, which would drop the keyboard's focus. */
const waits = (control: DOMWrapper<Element> | undefined) => {
  expect(control?.attributes('disabled')).toBeUndefined()
  return control?.attributes('aria-disabled') === 'true'
}

/** Put the focus on something, as a key would. */
const focus = (on: DOMWrapper<Element>) => (on.element as HTMLElement).focus()

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(NOW)
})
afterEach(() => {
  unmountAll()
  vi.useRealTimers()
})

test('the page lists devices heaviest first with a rate and a bar each way', async () => {
  const { wrapper, errors } = await page()
  expect(wrapper.find('h1').text()).toBe('Traffic')
  expect(wrapper.find('.ofo-pagehead').text()).toContain('What each device is moving through the internet line now, heaviest first.')
  expect(tilesOf(wrapper)).toEqual([
    ['Download', '413.8Mbit/s', '46% of the line’s 900'],
    ['Upload', '30.5Mbit/s', '28% of the line’s 110'],
    ['Devices', '2', 'seen in the last 5 minutes'],
    ['Throttled', '2', '1 temporary · 1 permanent'],
  ])
  expect(wrapper.findAll('.traffic__table thead th').map((head) => head.text())).toEqual(['Device', 'Address', 'LAN', 'Down', 'Up', 'Throttle to a share of the line'])
  // The games pc takes 46% of the download; the nas 25% of the upload; the tv is away.
  expect(order(wrapper)).toEqual([GAMES, NAS, TV])
  const games = rowOf(wrapper, GAMES)
  expect(games.find('.traffic__name').text()).toBe('games-pc')
  expect(games.find('.traffic__mac').text()).toBe(GAMES)
  const cells = games.findAll('td')
  expect([cells[1]?.text(), cells[2]?.text()]).toEqual(['192.168.1.57', 'lan0'])
  const [down, up] = games.findAll('.ofo-meter')
  expect([down?.find('.ofo-meter__value').text(), down?.find('.ofo-meter__fill').attributes('width')]).toEqual(['412.6', '45.8'])
  expect([up?.find('.ofo-meter__value').text(), up?.find('.ofo-meter__fill').attributes('width')]).toEqual(['3.1', '2.8'])
  expect([down?.find('svg').attributes('aria-label'), up?.find('svg').attributes('aria-label')]).toEqual(['46% of the line’s download', '3% of the line’s upload'])
  // A device that is not held has the four shares, none pressed, and nothing to lift.
  expect(shares(games).map((button) => button.text())).toEqual(['10%', '25%', '50%', '75%'])
  expect(pressed(games)).toEqual(['false', 'false', 'false', 'false'])
  expect(lift(games)).toBeUndefined()
  expect(games.classes()).toEqual([])
  expect(games.find('.traffic__held').exists()).toBe(false)
  // A held one carries the edge, its share pressed, what it is held to, and Lift.
  const nas = rowOf(wrapper, NAS)
  expect(nas.classes()).toEqual(['ofo-table__row--held'])
  expect(pressed(nas)).toEqual(['false', 'true', 'false', 'false'])
  expect(nas.find('.traffic__held').text()).toBe('Held to 25% · 225 down / 27.5 up at most · 1 h 42 min left')
  expect(lift(nas)?.attributes('disabled')).toBeUndefined()
  // One that is away is dimmed and says for how long.
  const tv = rowOf(wrapper, TV)
  expect(tv.classes()).toEqual(['ofo-table__row--held', 'ofo-table__row--away'])
  expect(tv.find('.traffic__mac').text()).toBe(`${TV} · not seen for 3 h`)
  expect(tv.find('.traffic__held').text()).toBe('Held to 10% · 90 down / 11 up at most · until lifted')
  expect(tv.findAll('.ofo-meter__value').map((value) => value.text())).toEqual(['0', '0'])
  // The paragraph under the table, as the mockup has it.
  expect(wrapper.find('.traffic__help').text().replace(/\s+/g, ' ')).toBe(
    'Down is what reaches a device from the internet, up is what it sends, in Mbit/s; the bar is its share of the line. ' +
      'Only what crosses the internet line is counted, not traffic between devices at home, and the panel itself is never throttled. ' +
      'A device is known by its hardware address, with both IPv4 and IPv6 counted. ' +
      'Devices behind an access point that does its own address translation show as that access point.',
  )
  expect(wrapper.find('.traffic__noline').exists()).toBe(false)
  expect(wrapper.find('.page').html()).not.toMatch(/style=/)
  expect(errors).toEqual([])
})

test('what is left of a throttle counts down on the router’s clock', async () => {
  const { wrapper } = await page()
  expect(rowOf(wrapper, NAS).find('.traffic__held').text()).toContain('1 h 42 min left')
  await vi.advanceTimersByTimeAsync(31_000)
  expect(rowOf(wrapper, NAS).find('.traffic__held').text()).toContain('1 h 41 min left')
})

test('a click on a percent asks for a temporary throttle of the hours shown', async () => {
  const { wrapper, router, errors } = await page()
  // The choice opens at Temporary, for 2 hours.
  expect(said(wrapper)).toEqual(['A new throttle is', 'for', 'hours'])
  expect(wrapper.findAll('.traffic__choice .ofo-seg button').map((button) => [button.text(), button.attributes('aria-pressed')])).toEqual([
    ['Temporary', 'true'],
    ['Permanent', 'false'],
  ])
  expect((hours(wrapper).element as HTMLInputElement).value).toBe('2')
  await share(rowOf(wrapper, GAMES), 25).trigger('click')
  await flushPromises()
  expect(router.calls.throttled).toEqual([[GAMES, 25, 7200]])
  await hours(wrapper).setValue('5')
  await share(rowOf(wrapper, GAMES), 50).trigger('click')
  await flushPromises()
  expect(router.calls.throttled.at(-1)).toEqual([GAMES, 50, 18_000])
  await choose(wrapper, 'Permanent')
  expect(said(wrapper)).toEqual(['A new throttle is', 'until you lift it'])
  expect(hours(wrapper).exists()).toBe(false)
  await share(rowOf(wrapper, GAMES), 25).trigger('click')
  await flushPromises()
  expect(router.calls.throttled.at(-1)).toEqual([GAMES, 25, 0])
  expect(router.calls.lifted).toEqual([])
  expect(errors).toEqual([])
})

test('the row is busy until the answer, and what is pressed comes from the state', async () => {
  const { wrapper, router } = await page()
  const release = router.holdCall('throttleDevice')
  await share(rowOf(wrapper, GAMES), 25).trigger('click')
  await flushPromises()
  // Its own controls wait; the other rows' do not.
  expect(shares(rowOf(wrapper, GAMES)).map(waits)).toEqual([true, true, true, true])
  expect(shares(rowOf(wrapper, NAS)).map(waits)).toEqual([false, false, false, false])
  // A second click while it waits asks nothing more.
  await share(rowOf(wrapper, GAMES), 50).trigger('click')
  expect(router.calls.throttled).toEqual([[GAMES, 25, 7200]])
  release()
  await flushPromises()
  expect(shares(rowOf(wrapper, GAMES)).map(waits)).toEqual([false, false, false, false])
  // The router answered, and has not yet said the throttle in its state: nothing is pressed.
  expect(pressed(rowOf(wrapper, GAMES))).toEqual(['false', 'false', 'false', 'false'])
  expect(rowOf(wrapper, GAMES).classes()).toEqual([])
  const next = HELD()
  next.throttles.push(throttle(GAMES, 25, 2 * HOUR))
  router.push('state', next)
  await flushPromises()
  expect(pressed(rowOf(wrapper, GAMES))).toEqual(['false', 'true', 'false', 'false'])
  expect(rowOf(wrapper, GAMES).classes()).toEqual(['ofo-table__row--held'])
  expect(rowOf(wrapper, GAMES).find('.traffic__held').text()).toBe('Held to 25% · 225 down / 27.5 up at most · 2 h left')
})

test('a refusal is said beneath its row', async () => {
  const { wrapper, router, errors } = await page({
    prepare: (router) => {
      router.throttleAnswer = new RouterError(ErrorCode.INVALID_ARGUMENT, 'the router holds 256 throttles, which is as many as it keeps')
    },
  })
  await share(rowOf(wrapper, GAMES), 25).trigger('click')
  await flushPromises()
  expect(refusal(rowOf(wrapper, GAMES)).text()).toBe('the router holds 256 throttles, which is as many as it keeps')
  expect(refusal(rowOf(wrapper, NAS)).exists()).toBe(false)
  // The row can be asked again, and what was refused is no longer said once it is.
  router.throttleAnswer = null
  await share(rowOf(wrapper, GAMES), 25).trigger('click')
  await flushPromises()
  expect(refusal(rowOf(wrapper, GAMES)).exists()).toBe(false)
  expect(errors).toEqual([])
})

test('a click on the pressed percent asks again with the choice as it now stands', async () => {
  const { wrapper, router } = await page()
  expect(pressed(rowOf(wrapper, NAS))).toEqual(['false', 'true', 'false', 'false'])
  await choose(wrapper, 'Permanent')
  await share(rowOf(wrapper, NAS), 25).trigger('click')
  await flushPromises()
  // The one click that makes a temporary throttle a permanent one.
  expect(router.calls.throttled).toEqual([[NAS, 25, 0]])
  await choose(wrapper, 'Temporary')
  await share(rowOf(wrapper, NAS), 25).trigger('click')
  await flushPromises()
  // And the one that starts its hours again.
  expect(router.calls.throttled.at(-1)).toEqual([NAS, 25, 7200])
})

test('Lift asks for the lift', async () => {
  const { wrapper, router, errors } = await page()
  const release = router.holdCall('liftThrottle')
  await lift(rowOf(wrapper, NAS))?.trigger('click')
  await flushPromises()
  expect(router.calls.lifted).toEqual([NAS])
  // The row waits for the answer, its Lift included.
  expect(waits(lift(rowOf(wrapper, NAS)))).toBe(true)
  expect(shares(rowOf(wrapper, NAS)).map(waits)).toEqual([true, true, true, true])
  // A second click while it waits asks nothing more.
  await lift(rowOf(wrapper, NAS))?.trigger('click')
  expect(router.calls.lifted).toEqual([NAS])
  release()
  await flushPromises()
  expect(waits(lift(rowOf(wrapper, NAS)))).toBe(false)
  // It is held until the state says it is not.
  expect(rowOf(wrapper, NAS).classes()).toEqual(['ofo-table__row--held'])
  router.push('state', lined(900, 110, [throttle(TV, 10)]))
  await flushPromises()
  expect(rowOf(wrapper, NAS).classes()).toEqual([])
  expect(lift(rowOf(wrapper, NAS))).toBeUndefined()
  expect(router.calls.throttled).toEqual([])
  expect(errors).toEqual([])
})

test('a lift the router refuses is said beneath its row', async () => {
  const { wrapper, errors } = await page({
    prepare: (router) => {
      router.liftRefusal = new RouterError(ErrorCode.UNAVAILABLE, 'the router is restarting')
    },
  })
  await lift(rowOf(wrapper, TV))?.trigger('click')
  await flushPromises()
  expect(refusal(rowOf(wrapper, TV)).text()).toBe('the router is restarting')
  expect(refusal(rowOf(wrapper, NAS)).exists()).toBe(false)
  expect(errors).toEqual([])
})

test('hours that are no whole number from 1 to 720 are said and no throttle is asked', async () => {
  const { wrapper, router } = await page()
  expect(wrapper.find('.traffic__problem').exists()).toBe(false)
  for (const wrong of ['0', '721', '']) {
    await hours(wrapper).setValue(wrong)
    expect(wrapper.find('.traffic__problem [role="alert"]').text(), wrong).toBe('A whole number of hours, from 1 to 720.')
    expect(hours(wrapper).attributes('aria-invalid')).toBe('true')
    await share(rowOf(wrapper, GAMES), 25).trigger('click')
    await flushPromises()
  }
  expect(router.calls.throttled).toEqual([])
  // The click goes to where the hours are typed, which is what is in its way.
  expect(document.activeElement).toBe(hours(wrapper).element)
  // Lifting needs no hours, and neither does a throttle that lasts until it is lifted.
  await lift(rowOf(wrapper, NAS))?.trigger('click')
  await flushPromises()
  expect(router.calls.lifted).toEqual([NAS])
  await choose(wrapper, 'Permanent')
  expect(wrapper.find('.traffic__problem').exists()).toBe(false)
  await share(rowOf(wrapper, GAMES), 25).trigger('click')
  await flushPromises()
  expect(router.calls.throttled).toEqual([[GAMES, 25, 0]])
  // Put right, it is asked as typed.
  await choose(wrapper, 'Temporary')
  await hours(wrapper).setValue('720')
  expect(wrapper.find('.traffic__problem').exists()).toBe(false)
  await share(rowOf(wrapper, GAMES), 10).trigger('click')
  await flushPromises()
  expect(router.calls.throttled.at(-1)).toEqual([GAMES, 10, 2_592_000])
})

test('changing the choice changes no throttle already on', async () => {
  const { wrapper, router } = await page()
  await choose(wrapper, 'Permanent')
  await choose(wrapper, 'Temporary')
  await hours(wrapper).setValue('12')
  await flushPromises()
  expect(router.calls.throttled).toEqual([])
  expect(router.calls.lifted).toEqual([])
  expect(rowOf(wrapper, NAS).find('.traffic__held').text()).toBe('Held to 25% · 225 down / 27.5 up at most · 1 h 42 min left')
})

test('rows hold their places while the pointer is over the table or the focus is in it, and take up the order again after', async () => {
  const { wrapper, router } = await page()
  expect(order(wrapper)).toEqual([GAMES, NAS, TV])
  const table = wrapper.find('.traffic__hold')
  await table.trigger('pointerenter')
  // The nas becomes the heaviest and a phone appears: the numbers change, the places do not,
  // and the phone goes at the end.
  const busier: Device[] = [[NAS, 'lan0', 1.2, 99], [TV, 'lan0', 0, 0, 3 * HOUR + 20 * MINUTE], [GAMES, 'lan0', 100, 3.1], [PHONE, 'lan0', 500, 1]]
  for (const read of reads(busier, UPTIME_MS + 2000)) {
    router.push('traffic', read)
  }
  await flushPromises()
  expect(order(wrapper)).toEqual([GAMES, NAS, TV, PHONE])
  expect(rowOf(wrapper, NAS).findAll('.ofo-meter__value').map((value) => value.text())).toEqual(['1.2', '99.0'])
  // The keyboard's focus comes into the table and the pointer leaves: still held.
  focus(share(rowOf(wrapper, GAMES), 25))
  await table.trigger('pointerleave')
  expect(order(wrapper)).toEqual([GAMES, NAS, TV, PHONE])
  // The focus moves within the table: still held.
  focus(share(rowOf(wrapper, NAS), 25))
  await flushPromises()
  expect(order(wrapper)).toEqual([GAMES, NAS, TV, PHONE])
  // And leaves it: the order is taken up again.
  focus(wrapper.find('.traffic__filter'))
  await flushPromises()
  expect(order(wrapper)).toEqual([NAS, PHONE, GAMES, TV])
  // The pointer alone holds it too. The phone is forgotten while it does: its row keeps its
  // place with nothing moving, so that the rows beneath it are still under the pointer, and
  // goes when the order is let go.
  await table.trigger('pointerenter')
  for (const read of reads(HOME, UPTIME_MS + 4000)) {
    router.push('traffic', read)
  }
  await flushPromises()
  expect(order(wrapper)).toEqual([NAS, PHONE, GAMES, TV])
  expect(rowOf(wrapper, PHONE).findAll('.ofo-meter__value').map((value) => value.text())).toEqual(['0', '0'])
  expect(rowOf(wrapper, GAMES).findAll('.ofo-meter__value').map((value) => value.text())).toEqual(['412.6', '3.1'])
  await table.trigger('pointerleave')
  expect(order(wrapper)).toEqual([GAMES, NAS, TV])
})

test('a click does not hold the rows once the pointer has gone', async () => {
  const { wrapper, router } = await page()
  const table = wrapper.find('.traffic__hold')
  await table.trigger('pointerenter')
  // A click leaves the focus on its button, which is not the keyboard's focus being there.
  const clicked = share(rowOf(wrapper, GAMES), 25)
  const matches = clicked.element.matches.bind(clicked.element)
  vi.spyOn(clicked.element, 'matches').mockImplementation((selector: string) => selector !== ':focus-visible' && matches(selector))
  focus(clicked)
  await table.trigger('pointerleave')
  const busier: Device[] = [[NAS, 'lan0', 1.2, 99], [TV, 'lan0', 0, 0, 3 * HOUR + 20 * MINUTE], [GAMES, 'lan0', 100, 3.1]]
  for (const read of reads(busier, UPTIME_MS + 2000)) {
    router.push('traffic', read)
  }
  await flushPromises()
  expect(order(wrapper)).toEqual([NAS, GAMES, TV])
})

test('a device let go under the pointer is shown let go, though the router no longer lists it', async () => {
  const { wrapper, router } = await page()
  await wrapper.find('.traffic__hold').trigger('pointerenter')
  await lift(rowOf(wrapper, TV))?.trigger('click')
  await flushPromises()
  expect(router.calls.lifted).toEqual([TV])
  // The tv is away: the router listed it for its throttle alone, and lists it no more.
  router.push('state', lined(900, 110, [throttle(NAS, 25, HOUR + 42 * MINUTE + 30_000)]))
  for (const read of reads([[NAS, 'lan0', 1.2, 27.4], [GAMES, 'lan0', 412.6, 3.1]], UPTIME_MS + 2000)) {
    router.push('traffic', read)
  }
  await flushPromises()
  // Its row keeps its place under the pointer and says nothing of a throttle.
  expect(order(wrapper)).toEqual([GAMES, NAS, TV])
  const row = rowOf(wrapper, TV)
  expect(row.classes()).toEqual([])
  expect(row.find('.traffic__held').exists()).toBe(false)
  expect(pressed(row)).toEqual(['false', 'false', 'false', 'false'])
  expect(lift(row)).toBeUndefined()
  expect(row.find('.traffic__mac').text()).toBe(TV)
  await wrapper.find('.traffic__hold').trigger('pointerleave')
  expect(order(wrapper)).toEqual([GAMES, NAS])
})

test('a pointer already on the table as the page opens holds the rows in the order of their first rates', async () => {
  const { wrapper, router } = await page({ devices: null })
  const [first, second] = reads(HOME)
  router.push('traffic', first!)
  await flushPromises()
  // One read gives no rate: there is no order yet that is worth holding.
  await wrapper.find('.traffic__hold').trigger('pointerenter')
  router.push('traffic', second!)
  await flushPromises()
  expect(order(wrapper)).toEqual([GAMES, NAS, TV])
  // From then on they hold still.
  for (const read of reads([[NAS, 'lan0', 1.2, 99], [TV, 'lan0', 0, 0, 3 * HOUR + 20 * MINUTE], [GAMES, 'lan0', 100, 3.1]], UPTIME_MS + 2000)) {
    router.push('traffic', read)
  }
  await flushPromises()
  expect(order(wrapper)).toEqual([GAMES, NAS, TV])
  await wrapper.find('.traffic__hold').trigger('pointerleave')
  expect(order(wrapper)).toEqual([NAS, GAMES, TV])
})

test.each([
  ['the pointer', async (wrapper: VueWrapper) => wrapper.find('.traffic__hold').trigger('pointerenter')],
  ['the keyboard', async (wrapper: VueWrapper) => focus(share(rowOf(wrapper, GAMES), 25))],
])('rows held by %s are free again once the table has gone from under it', async (_, hold) => {
  const { wrapper, router } = await page()
  await hold(wrapper)
  router.setConnection('reconnecting')
  await flushPromises()
  // A table that is taken away tells nobody that the pointer has left it.
  expect(wrapper.find('.traffic__hold').exists()).toBe(false)
  router.setConnection('open')
  router.push('state', HELD())
  router.push('leases', TABLE)
  for (const read of reads([[NAS, 'lan0', 1.2, 99], [PHONE, 'lan0', 500, 1]], UPTIME_MS + MINUTE)) {
    router.push('traffic', read)
  }
  await flushPromises()
  expect(order(wrapper)).toEqual([NAS, PHONE])
})

test('a Lift that goes with its throttle leaves the keyboard in its row', async () => {
  const { wrapper, router } = await page()
  focus(lift(rowOf(wrapper, NAS))!)
  await lift(rowOf(wrapper, NAS))?.trigger('click')
  await flushPromises()
  router.push('state', lined(900, 110, [throttle(TV, 10)]))
  for (const read of reads([[NAS, 'lan0', 1.2, 99], [TV, 'lan0', 0, 0, 3 * HOUR + 20 * MINUTE], [GAMES, 'lan0', 100, 3.1]], UPTIME_MS + 2000)) {
    router.push('traffic', read)
  }
  await flushPromises()
  expect(lift(rowOf(wrapper, NAS))).toBeUndefined()
  // Not on a button: Enter pressed once more does nothing to the device. Tab goes on from here.
  expect(document.activeElement).toBe(rowOf(wrapper, NAS).find('.traffic__throttle').element)
  // The keyboard is still in the table, so the rows still hold their places.
  expect(order(wrapper)).toEqual([GAMES, NAS, TV])
  focus(wrapper.find('.traffic__filter'))
  await flushPromises()
  expect(order(wrapper)).toEqual([NAS, GAMES, TV])
})

test('a throttle that goes while the focus is somewhere else moves no focus', async () => {
  const { wrapper, router } = await page()
  for (const on of [wrapper.find('.traffic__filter'), share(rowOf(wrapper, NAS), 25), lift(rowOf(wrapper, TV))!]) {
    router.push('state', HELD())
    await flushPromises()
    focus(on)
    router.push('state', lined(900, 110, [throttle(TV, 10)]))
    await flushPromises()
    expect(document.activeElement).toBe(on.element)
  }
})

test('a device with no lease has its MAC and its LAN', async () => {
  const { wrapper } = await page({ devices: [[PHONE, 'iot', 3, 1]] })
  const phone = rowOf(wrapper, PHONE)
  // Its hardware address is all there is to call it by.
  expect(phone.find('.traffic__name').exists()).toBe(false)
  expect(phone.findAll('td')[0]?.text()).toBe(PHONE)
  expect([phone.findAll('td')[1]?.text(), phone.findAll('td')[2]?.text()]).toEqual(['—', 'iot'])
  expect(shares(phone)).toHaveLength(4)
  expect(shares(phone)[0]?.element.parentElement?.getAttribute('aria-label')).toBe(`Throttle ${PHONE} to a share of the line`)
})

test('a name is shown as text', async () => {
  const leases = create(LeasesSchema, {
    timeUnix: 1n,
    leases: [
      { lan: 'lan0', address: '192.168.1.61', mac: TV, hostname: '<b>tv</b>', joinedUnix: 1n },
      { lan: 'lan0', address: '192.168.1.20', mac: NAS, hostname: '', joinedUnix: 1n },
    ],
  })
  const { wrapper } = await page({ leases, devices: [[TV, 'lan0', 1, 1], [NAS, 'lan0', 2, 2]] })
  const name = rowOf(wrapper, TV).find('.traffic__name')
  expect(name.text()).toBe('<b>tv</b>')
  expect(name.find('b').exists()).toBe(false)
  expect(shares(rowOf(wrapper, TV))[0]?.element.parentElement?.getAttribute('aria-label')).toBe('Throttle <b>tv</b> to a share of the line')
  // A lease with no name says so, more quietly, and is called by its address.
  const unnamed = rowOf(wrapper, NAS).find('.traffic__name')
  expect([unnamed.text(), unnamed.classes()]).toEqual(['none given', ['traffic__name', 'ofo-muted']])
  expect(shares(rowOf(wrapper, NAS))[0]?.element.parentElement?.getAttribute('aria-label')).toBe(`Throttle ${NAS} to a share of the line`)
})

test('with no line speed there are rates and no bars, no buttons on a row with no throttle, a disabled four and a working Lift on a held one, and the line that says where to set it', async () => {
  const { wrapper, router, errors } = await page({ state: lined(undefined, undefined, [throttle(NAS, 25, undefined, ThrottleIdle.NO_LINE_SPEED)]) })
  expect(wrapper.find('.traffic__noline').text().replace(/\s+/g, ' ')).toBe('Throttling needs the line’s speed. Set it on the WAN page.')
  expect(wrapper.find('.traffic__noline a').text()).toBe('WAN')
  expect(wrapper.find('.traffic__noline a').attributes('href')).toBe('/wan')
  // By the sum of the rates, and with the numbers as ever.
  expect(order(wrapper)).toEqual([GAMES, NAS, TV])
  expect(rowOf(wrapper, GAMES).findAll('.ofo-meter__value').map((value) => value.text())).toEqual(['412.6', '3.1'])
  expect(wrapper.find('.ofo-meter svg').exists()).toBe(false)
  expect(tilesOf(wrapper).slice(0, 2)).toEqual([
    ['Download', '413.8Mbit/s', ''],
    ['Upload', '30.5Mbit/s', ''],
  ])
  // Nothing to press on a device that is not held.
  expect(shares(rowOf(wrapper, GAMES))).toHaveLength(0)
  expect(lift(rowOf(wrapper, GAMES))).toBeUndefined()
  // The held one shows what it was held to and cannot be held again, only let go.
  const nas = rowOf(wrapper, NAS)
  expect(pressed(nas)).toEqual(['false', 'true', 'false', 'false'])
  expect(shares(nas).every((button) => button.attributes('disabled') !== undefined)).toBe(true)
  expect(nas.find('.traffic__held').text()).toBe('Held to 25% · not in force: the line’s speed is not set · until lifted')
  await share(nas, 50).trigger('click')
  expect(router.calls.throttled).toEqual([])
  await lift(nas)?.trigger('click')
  await flushPromises()
  expect(router.calls.lifted).toEqual([NAS])
  expect(errors).toEqual([])
})

test('a line with one speed has that direction’s bars and no throttling', async () => {
  const { wrapper } = await page({ state: lined(900, undefined) })
  expect(wrapper.find('.traffic__noline').exists()).toBe(true)
  const [down, up] = rowOf(wrapper, GAMES).findAll('.ofo-meter')
  expect([down?.find('svg').exists(), up?.find('svg').exists()]).toEqual([true, false])
  expect(shares(rowOf(wrapper, GAMES))).toHaveLength(0)
})

test('a throttle not in force keeps its pressed percent and says why', async () => {
  const { wrapper, router } = await page({ state: lined(900, 110, [throttle(NAS, 25, HOUR + 42 * MINUTE + 30_000, ThrottleIdle.NOT_APPLIED)]) })
  const nas = rowOf(wrapper, NAS)
  expect(pressed(nas)).toEqual(['false', 'true', 'false', 'false'])
  expect(nas.find('.traffic__held').text()).toBe('Held to 25% · not in force: the router could not set it · 1 h 42 min left')
  expect(nas.classes()).toEqual(['ofo-table__row--held'])
  // The line has its speed, so it can be asked again, and it can be let go.
  expect(shares(nas).every((button) => button.attributes('disabled') === undefined)).toBe(true)
  await lift(nas)?.trigger('click')
  await flushPromises()
  expect(router.calls.lifted).toEqual([NAS])
})

test('the page follows traffic while it is shown and stops when it is left', async () => {
  const { wrapper, router, routes } = await page()
  expect(router.open('traffic')).toHaveLength(1)
  await routes.push('/leases')
  await flushPromises()
  expect(wrapper.find('h1').text()).toBe('Leases')
  expect(router.open('traffic')).toHaveLength(0)
  await routes.push('/traffic')
  await flushPromises()
  expect(router.open('traffic')).toHaveLength(1)
  // What was read before it was left is not shown as though it were now.
  expect(wrapper.find('.traffic__table').exists()).toBe(false)
  expect(wrapper.findAll('.traffic__waiting .ofo-skel').length).toBeGreaterThan(0)
})

test('before the first read there are skeletons, and with no device one sentence', async () => {
  const waiting = await page({ devices: null })
  expect(waiting.wrapper.findAll('.traffic__waiting .ofo-skel').length).toBeGreaterThan(0)
  expect(waiting.wrapper.find('.traffic__table').exists()).toBe(false)
  expect(waiting.wrapper.find('.traffic__tiles').exists()).toBe(false)
  const quiet = await page({ devices: [], state: lined(900, 110) })
  expect(quiet.wrapper.find('.ofo-empty').text()).toContain('Nothing has crossed the internet line in the last 5 minutes.')
  expect(quiet.wrapper.find('.traffic__table').exists()).toBe(false)
  expect(tilesOf(quiet.wrapper)).toEqual([
    ['Download', '0Mbit/s', '0% of the line’s 900'],
    ['Upload', '0Mbit/s', '0% of the line’s 110'],
    ['Devices', '0', 'seen in the last 5 minutes'],
    ['Throttled', '0', ''],
  ])
  expect(quiet.errors).toEqual([])
})

test('a filter narrows the rows and says when it finds none', async () => {
  const { wrapper } = await page()
  const filter = wrapper.find('.traffic__filter')
  expect(filter.attributes('placeholder')).toBe('Filter by name, address or MAC')
  await filter.setValue('NAS')
  expect(order(wrapper)).toEqual([NAS])
  await filter.setValue('00:61')
  expect(order(wrapper)).toEqual([TV])
  await filter.setValue('printer')
  expect(rows(wrapper)).toHaveLength(1)
  expect(rows(wrapper)[0]?.text()).toBe('No devices match printer')
  // The tiles are of every device, whatever the filter shows.
  expect(tilesOf(wrapper)[2]).toEqual(['Devices', '2', 'seen in the last 5 minutes'])
})
