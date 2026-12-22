// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'vitest'

import { deviceRates, ErrorCode, memoryTokenStore, Router, RouterError, ThrottleIdle, TrafficSchema, type Traffic } from '../src/index.js'
import { ManualTimers, scripted } from './scripted.js'

const A = '02:00:00:00:00:a1'
const B = '02:00:00:00:00:b1'

function read(monotonicMs: bigint, devices: [mac: string, down: bigint, up: bigint][]): Traffic {
  return create(TrafficSchema, {
    monotonicMs,
    devices: devices.map(([mac, downBytes, upBytes]) => ({ mac, lan: 'lan0', downBytes, upBytes })),
  })
}

function setup() {
  const { factory, sockets } = scripted()
  const store = memoryTokenStore()
  store.set('tok')
  const router = new Router({
    baseUrl: 'https://openfeo.home.arpa',
    tokenStore: store,
    webSocket: factory,
    timers: new ManualTimers(),
    fetch: () => Promise.reject(new Error('no plain call is made here')),
  })
  const socket = () => {
    const last = sockets.at(-1)
    if (last === undefined) {
      throw new Error('no socket was opened')
    }
    return last
  }
  /** What the last frame asked, when it is a request. */
  const asked = () => {
    const frame = socket().last()
    return frame.body.case === 'request' ? frame.body.value.body : undefined
  }
  return { router, socket, asked }
}

async function refusal(work: Promise<unknown>): Promise<RouterError> {
  const error: unknown = await work.then(
    () => undefined,
    (thrown: unknown) => thrown,
  )
  expect(error).toBeInstanceOf(RouterError)
  return error as RouterError
}

test('a rate is over the time between the two reads', () => {
  // The router computes no rates (SPEC §10): two reads and their own clock give one.
  const before = read(10_000n, [[A, 5_000_000n, 1_000_000n]])
  expect(deviceRates(before, read(11_000n, [[A, 6_250_000n, 1_125_000n]]))).toEqual([
    { mac: A, downBitsPerSec: 10_000_000, upBitsPerSec: 1_000_000 },
  ])
  // A slow reader is sent only the newest read, so two may be any time apart.
  expect(deviceRates(before, read(14_000n, [[A, 6_250_000n, 1_000_000n]]))).toEqual([{ mac: A, downBitsPerSec: 2_500_000, upBitsPerSec: 0 }])
})

test('a total that fell gives no rate', () => {
  // The router started again and counts from nothing: no rate for that second, that way.
  const found = deviceRates(read(10_000n, [[A, 9_000_000n, 500n]]), read(11_000n, [[A, 1_000n, 1_500n]]))
  expect(found).toEqual([{ mac: A, downBitsPerSec: 0, upBitsPerSec: 8_000 }])
})

test('a device in only one read has no rate', () => {
  const found = deviceRates(
    read(10_000n, [
      [A, 0n, 0n],
      [B, 5n, 5n],
    ]),
    read(11_000n, [
      [A, 1_000n, 1_000n],
      ['02:00:00:00:00:c1', 7n, 7n],
    ]),
  )
  expect(found.map((rate) => rate.mac)).toEqual([A])
})

test('reads of one instant give nothing', () => {
  const one = read(10_000n, [[A, 0n, 0n]])
  expect(deviceRates(one, read(10_000n, [[A, 1_000n, 1_000n]]))).toEqual([])
  // Nor do reads out of order.
  expect(deviceRates(read(11_000n, [[A, 1_000n, 1_000n]]), one)).toEqual([])
})

test('throttleDevice answers the throttle and a refusal is the router’s error', async () => {
  const { router, socket, asked } = setup()
  const held = router.throttleDevice(A, 25, 3600)
  socket().accept()
  expect(asked()).toMatchObject({ case: 'throttleDevice', value: { mac: A, percent: 25, secs: 3600 } })
  socket().receive({
    id: socket().last().id,
    body: {
      case: 'response',
      value: {
        body: {
          case: 'throttleDevice',
          value: { throttle: { mac: A, percent: 25, endsUptimeMs: 3_700_000n, downBps: 10_000_000n, upBps: 2_000_000n } },
        },
      },
    },
  })
  const throttle = await held
  expect([throttle.mac, throttle.percent, throttle.endsUptimeMs, throttle.downBps, throttle.upBps, throttle.idle]).toEqual([
    A,
    25,
    3_700_000n,
    10_000_000n,
    2_000_000n,
    ThrottleIdle.UNSPECIFIED,
  ])

  const refused = router.throttleDevice(A, 25, 0)
  socket().receive({
    id: socket().last().id,
    body: { case: 'error', value: { code: ErrorCode.FAILED_PRECONDITION, message: "the line's speed is not set in both directions" } },
  })
  const error = await refusal(refused)
  expect([error.code, error.message]).toEqual([ErrorCode.FAILED_PRECONDITION, "the line's speed is not set in both directions"])

  // An answer with no throttle in it, or of another kind, is an error and not a guess.
  const empty = router.throttleDevice(A, 25, 0)
  socket().receive({ id: socket().last().id, body: { case: 'response', value: { body: { case: 'throttleDevice', value: {} } } } })
  expect((await refusal(empty)).code).toBe(ErrorCode.INTERNAL)
  const other = router.throttleDevice(A, 25, 0)
  socket().receive({ id: socket().last().id, body: { case: 'response', value: { body: { case: 'getState', value: {} } } } })
  expect((await refusal(other)).code).toBe(ErrorCode.INTERNAL)
})

test('liftThrottle answers', async () => {
  const { router, socket, asked } = setup()
  const lifted = router.liftThrottle(A)
  socket().accept()
  expect(asked()).toMatchObject({ case: 'liftThrottle', value: { mac: A } })
  socket().receive({ id: socket().last().id, body: { case: 'response', value: { body: { case: 'liftThrottle', value: {} } } } })
  await expect(lifted).resolves.toBeUndefined()

  const refused = router.liftThrottle('nobody')
  socket().receive({ id: socket().last().id, body: { case: 'error', value: { code: ErrorCode.INVALID_ARGUMENT, message: 'not a hardware address' } } })
  expect((await refusal(refused)).code).toBe(ErrorCode.INVALID_ARGUMENT)
})

test('getTraffic is undefined before the first read', async () => {
  const { router, socket, asked } = setup()
  const first = router.getTraffic()
  socket().accept()
  expect(asked()?.case).toBe('getTraffic')
  socket().receive({ id: socket().last().id, body: { case: 'response', value: { body: { case: 'getTraffic', value: {} } } } })
  expect(await first).toBeUndefined()

  const second = router.getTraffic()
  socket().receive({
    id: socket().last().id,
    body: { case: 'response', value: { body: { case: 'getTraffic', value: { traffic: read(9_000n, [[A, 10n, 20n]]) } } } },
  })
  const found = await second
  expect([found?.monotonicMs, found?.devices.map((device) => [device.mac, device.lan, device.downBytes, device.upBytes])]).toEqual([
    9_000n,
    [[A, 'lan0', 10n, 20n]],
  ])

  const other = router.getTraffic()
  socket().receive({ id: socket().last().id, body: { case: 'response', value: { body: { case: 'getState', value: {} } } } })
  expect((await refusal(other)).code).toBe(ErrorCode.INTERNAL)
})

test('a traffic push reaches its listener and only the newest is kept', () => {
  const { router, socket } = setup()
  const heard: bigint[] = []
  const also: bigint[] = []
  const first = router.subscribe('traffic', (pushed) => heard.push(pushed.monotonicMs))
  const second = router.subscribe('traffic', (pushed) => also.push(pushed.monotonicMs))
  socket().accept()
  // One subscription to the topic, however many listen.
  expect(socket().kinds()).toEqual(['auth', 'subscribe'])
  const frame = socket().last()
  expect(frame.body.case === 'subscribe' && frame.body.value.topic).toBe('traffic')
  const push = (monotonicMs: bigint) =>
    socket().receive({
      id: 0,
      body: { case: 'telemetry', value: { topic: 'traffic', body: { case: 'traffic', value: read(monotonicMs, [[A, 1n, 1n]]) } } },
    })
  push(1_000n)
  push(2_000n)
  expect(heard).toEqual([1_000n, 2_000n])
  expect(also).toEqual([1_000n, 2_000n])
  // The client keeps none of them: one who listens later hears what is pushed from then on
  // (the router sends each socket only the newest read it has not yet sent).
  first.close()
  const late: bigint[] = []
  router.subscribe('traffic', (pushed) => late.push(pushed.monotonicMs))
  expect(late).toEqual([])
  push(3_000n)
  expect([heard, also, late]).toEqual([[1_000n, 2_000n], [1_000n, 2_000n, 3_000n], [3_000n]])
  second.close()
})

test('the topic is given up when its last listener goes', () => {
  const { router, socket } = setup()
  const subscription = router.subscribe('traffic', () => undefined)
  socket().accept()
  subscription.close()
  const gone = socket().last()
  expect(gone.body.case === 'unsubscribe' && gone.body.value.topic).toBe('traffic')
})
