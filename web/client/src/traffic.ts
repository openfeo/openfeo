// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// Who is using the line (SPEC §7.5, §10): the router sends every device's totals each second,
// each read stamped with when it was made, and computes no rates. Two reads and their own
// clock give one, as rates.ts does for the links, and it stays right when a slow reader is
// sent only the newest read.

import type { Traffic } from './gen/openfeo/v1/state_pb.js'
import { bitsPerSec } from './rates.js'

export interface DeviceRate {
  /** The device's hardware address, as the router writes it. */
  mac: string
  /** To the device, in bits per second. */
  downBitsPerSec: number
  /** From it. */
  upBitsPerSec: number
}

/**
 * The rate of every device that is in both reads, in `next`'s order. Reads that are not in
 * order, or were made at the same instant, give nothing. A total that fell (the router
 * started again and counts from nothing) is no rate for that second, in that direction.
 */
export function deviceRates(previous: Traffic, next: Traffic): DeviceRate[] {
  const ms = Number(next.monotonicMs - previous.monotonicMs)
  if (!(ms > 0)) {
    return []
  }
  const before = new Map(previous.devices.map((device) => [device.mac, device]))
  const found: DeviceRate[] = []
  for (const device of next.devices) {
    const earlier = before.get(device.mac)
    if (earlier !== undefined) {
      found.push({
        mac: device.mac,
        downBitsPerSec: bitsPerSec(earlier.downBytes, device.downBytes, ms),
        upBitsPerSec: bitsPerSec(earlier.upBytes, device.upBytes, ms),
      })
    }
  }
  return found
}
