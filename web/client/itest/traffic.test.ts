// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// Who is using the line, against the router in the lab (SPEC §7.5, §8.3, §11): from a LAN
// host, over the socket. This machine is the device: the lab has it pull from the ISP side at
// a pace, and the test watches its own rate on the topic, holds itself to a quarter of the
// line, sees the rate fall to the cap, and lets itself go.

import { networkInterfaces } from 'node:os'

import { afterAll, expect, test } from 'vitest'

import { ask } from '../../scripts/labctl.mjs'
import { clone, ConfigSchema, create, deviceRates, memoryTokenStore, Router, ShapingSchema, ThrottleIdle, type Traffic } from '../src/index.js'
import { waitFor } from './support.js'

const BASE = process.env.OPENFEO_ROUTER ?? ''
const PASSWORD = process.env.OPENFEO_PASSWORD ?? ''
/** The lab's line, in kbit/s: a quarter of it is 10 Mbit/s down and 2 up. */
const LINE = { downloadKbit: 40_000, uploadKbit: 8_000 }

const router = new Router({ baseUrl: BASE, tokenStore: memoryTokenStore() })

afterAll(() => {
  router.close()
})

/** This machine's hardware address on the LAN, as the router will write it. */
function ownAddress(): string {
  const mac = networkInterfaces().lan0?.[0]?.mac
  if (mac === undefined) {
    throw new Error('this machine has no lan0: the test runs in the lab\'s LAN namespace')
  }
  return mac.toLowerCase()
}

/** Wait for a second in which this device's download rate is as `wanted`, in bits per second. */
function downloadRate(what: string, ms: number, mac: string, wanted: (bitsPerSec: number) => boolean): Promise<number> {
  return waitFor<number>(what, ms, (done) => {
    let previous: Traffic | undefined
    const subscription = router.subscribe('traffic', (read) => {
      const rate = previous === undefined ? undefined : deviceRates(previous, read).find((each) => each.mac === mac)
      previous = read
      if (rate !== undefined && wanted(rate.downBitsPerSec)) {
        done(rate.downBitsPerSec)
      }
    })
    return () => subscription.close()
  })
}

test('the line is given its speed', async () => {
  expect(BASE, 'OPENFEO_ROUTER').not.toBe('')
  expect(PASSWORD, 'OPENFEO_PASSWORD').not.toBe('')
  await router.setInitialPassword(PASSWORD)
  const view = await router.config()
  const next = clone(ConfigSchema, view.config)
  const wan = next.wans[0]
  expect(wan).toBeDefined()
  if (wan !== undefined) {
    wan.shaping = create(ShapingSchema, LINE)
  }
  const applied = await router.apply(next, view.tag, { timeoutSecs: 30 })
  expect(applied.answered).toBe(true)
  await router.confirm()
  const wans = (await router.state()).wans
  expect([wans[0]?.line, wans[0]?.lineDownloadKbit, wans[0]?.lineUploadKbit]).toEqual([true, 40_000, 8_000])
})

test('a device is seen pulling, held to a quarter of the line, and let go', async () => {
  const mac = ownAddress()
  // Offered at 30 Mbit/s for 20 s: under the line, over the cap.
  await ask('pull 30 20')
  const free = await downloadRate('this device pulling at over 15 Mbit/s', 10_000, mac, (rate) => rate > 15_000_000)
  expect(free).toBeLessThan(45_000_000)
  const asked = await router.getTraffic()
  expect(asked?.devices.find((device) => device.mac === mac)?.lan).toBe('lan0')

  const throttle = await router.throttleDevice(mac, 25, 60)
  expect([throttle.mac, throttle.percent, throttle.downBps, throttle.upBps, throttle.idle]).toEqual([
    mac,
    25,
    10_000_000n,
    2_000_000n,
    ThrottleIdle.UNSPECIFIED,
  ])
  expect(throttle.endsUptimeMs).toBeDefined()
  const held = (await router.state()).throttles
  expect(held.map((each) => [each.mac, each.percent, each.downBps, each.upBps])).toEqual([[mac, 25, 10_000_000n, 2_000_000n]])
  // The bucket's burst passes first, and the second in which the cap first bites may be one
  // the sender falls back in. A second at the cap, held and still pulling, comes within a few.
  await downloadRate('a second at the cap, over 5 and under 12.5 Mbit/s', 10_000, mac, (rate) => rate > 5_000_000 && rate < 12_500_000)

  await router.liftThrottle(mac)
  expect((await router.state()).throttles).toEqual([])
  // Lifting what is not held is nothing.
  await router.liftThrottle(mac)
})
