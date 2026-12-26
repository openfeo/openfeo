<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Andrew Newton -->
<script setup lang="ts">
import { OfoButton, OfoDataTable, OfoEmpty, OfoInput, OfoMeter, OfoPageHeader, OfoSegmented, OfoSkeleton, OfoStatTile } from '@openfeo/ui'
import { computed, inject, onBeforeUnmount, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'

import { LIVE } from '../live'
import { DASH, mbit } from '../model/format'
import { filtered, hoursProblem, kept, lineOf, ordered, rows as rowsOf, secsOf, SHARES, tiles as tilesOf, type DeviceRow } from '../model/traffic'
import { PAGES } from '../routes'
import { ROUTER } from '../session'

// The Traffic page (SPEC §7.5, §8.4): what each device is moving through the internet line
// now, heaviest first, and one click that holds a device to a share of the line. A throttle is
// not config: the click asks the router at once and nothing waits in the draft, so the page
// has no save bar. What is pressed, the edge and the line beneath a row come from what the
// router says of itself, never from the click.
const router = inject(ROUTER)!
const live = inject(LIVE)!

// The devices' counters are sent each second to whoever asks: only while this page is shown.
onBeforeUnmount(live.followTraffic())

const line = computed(() => (live.state.value === null ? undefined : lineOf(live.state.value)))
/** A throttle is a share of the line both ways, so it needs both of its speeds. */
const canThrottle = computed(() => line.value?.down !== undefined && line.value.up !== undefined)

/** Every device, in the router's order; `null` until the router has said its state and made a read. */
const all = computed(() => {
  const state = live.state.value
  const traffic = live.traffic.value
  if (state === null || traffic === null) {
    return null
  }
  // What is left of a throttle is counted on the router's boot clock as it is by now.
  return rowsOf(traffic, live.deviceRates.value, live.leases.value, state, live.sinceBootMs.value ?? Number(traffic.monotonicMs))
})
const stats = computed(() => (all.value === null || live.state.value === null ? [] : tilesOf(all.value, live.state.value)))

// ---- The order, and holding it still ----

const filter = ref('')
/**
 * The order the rows are held in, by hardware address, while the pointer is over the table or
 * the keyboard's focus is in it: a row that moved as it was about to be clicked would have the
 * click land on another device. `null` while they are free to follow the traffic.
 */
const held = ref<string[] | null>(null)
/**
 * The rows that order was taken from. A device the router forgets while the order is held
 * keeps its place as it was here, with nothing moving, so that the rows beneath it stay where
 * the pointer is.
 */
let heldFrom = new Map<string, DeviceRow>()
const table = ref<HTMLElement | null>(null)
let over = false
let within = false
function settle(): void {
  if (!over && !within) {
    held.value = null
    heldFrom = new Map()
  } else if (held.value === null && live.deviceRates.value !== null) {
    // One read gives no rate, and rows with no rates are in no order worth holding: a page that
    // opens under the pointer takes its order a second later, from the first ones.
    const rows = ordered(all.value ?? [])
    heldFrom = new Map(rows.map((row) => [row.mac, row]))
    held.value = rows.map((row) => row.mac)
  }
}
watch(() => live.deviceRates.value !== null, settle)
// A table that leaves the page (the connection is lost, or the last device goes) tells nobody
// that the pointer and the focus have left it.
watch(table, (now) => {
  if (now === null) {
    over = false
    within = false
    settle()
  }
})
function pointer(now: boolean): void {
  over = now
  settle()
}
/**
 * The focus came to something in the table. Only the keyboard's holds the rows: a click leaves
 * the focus on its button for as long as nothing else is clicked, and the pointer has already
 * said where it is.
 */
function focusIn(event: FocusEvent): void {
  const target = event.target
  within = target instanceof Element && target.matches(':focus-visible')
  settle()
}
function focusOut(event: FocusEvent): void {
  const to = event.relatedTarget
  // Going to something else in the table is not leaving it: where it went says the rest.
  if (!(to instanceof Node && table.value?.contains(to) === true)) {
    within = false
    settle()
  }
}

const shown = computed(() => {
  const rows = all.value ?? []
  return filtered(held.value === null ? ordered(rows) : kept(held.value, rows, heldFrom), filter.value)
})
/** The rows as the table takes them, and each one's device for what a cell draws. */
const cells = computed(() => shown.value.map((row) => ({ mac: row.mac, address: row.address, lan: row.lan })))
const devices = computed(() => new Map(shown.value.map((row) => [row.mac, row])))
const NOBODY: DeviceRow = { mac: '', name: '', named: false, address: '', lan: '', downBps: 0, upBps: 0 }
const deviceOf = (row: Record<string, string>) => devices.value.get(row.mac ?? '') ?? NOBODY
/**
 * A throttle that goes takes its Lift with it. The keyboard's focus, if it is on that Lift, goes
 * to the cell it stood in before it is taken away: on no button, so that Enter pressed again
 * does nothing, and still in the table, so that the rows hold still and Tab goes on from there.
 */
watch(devices, (now) => {
  const cell = document.activeElement?.closest('.traffic__lift')?.closest<HTMLElement>('.traffic__throttle')
  if (cell && now.get(cell.dataset.mac ?? '')?.held === undefined) {
    cell.focus({ preventScroll: true })
  }
})
/** What a device is called where there is room for one word: its name, or else its hardware address. */
const called = (device: DeviceRow) => (device.named ? device.name : device.mac)
const percent = (share: number) => `${Math.round(share * 100)}%`

const COLUMNS = [
  { key: 'device', label: 'Device' },
  { key: 'address', label: 'Address', mono: true },
  { key: 'lan', label: 'LAN' },
  { key: 'down', label: 'Down', num: true },
  { key: 'up', label: 'Up', num: true },
  { key: 'throttle', label: 'Throttle to a share of the line' },
]
const SHARE_OPTIONS = SHARES.map((share) => ({ value: String(share), label: `${share}%` }))
function marked(row: Record<string, string>): string | undefined {
  const device = deviceOf(row)
  if (device.held === undefined) {
    return undefined
  }
  return device.away === undefined ? 'ofo-table__row--held' : 'ofo-table__row--held ofo-table__row--away'
}

// ---- What a new throttle is ----

// As the page opens, every time: for two hours.
const kind = ref<'temporary' | 'permanent'>('temporary')
const hours = ref('2')
const KINDS = [
  { value: 'temporary', label: 'Temporary' },
  { value: 'permanent', label: 'Permanent' },
]
const problem = computed(() => (kind.value === 'temporary' ? hoursProblem(hours.value) : undefined))
const choice = ref<HTMLElement | null>(null)

// ---- Asking the router ----

/** The devices whose row is waiting for the router's answer. */
const busy = ref(new Set<string>())
/** What the router refused, by the device it was asked of, until that device is asked again. */
const refused = ref(new Map<string, string>())

async function ask(mac: string, what: () => Promise<unknown>, otherwise: string): Promise<void> {
  if (busy.value.has(mac)) {
    return
  }
  busy.value = new Set([...busy.value, mac])
  refused.value = new Map([...refused.value].filter(([each]) => each !== mac))
  try {
    await what()
  } catch (error) {
    refused.value = new Map([...refused.value, [mac, error instanceof Error ? error.message : otherwise]])
  } finally {
    busy.value = new Set([...busy.value].filter((each) => each !== mac))
  }
}

/**
 * A click on a share: hold the device to it, for as long as the choice above the table says
 * as it now stands. A click on the share already pressed is the same call, which is how a
 * temporary throttle is made permanent or has its hours started again.
 */
function hold(mac: string, share: string): void {
  if (problem.value !== undefined) {
    // The hours are said to be wrong where they are typed: that is where to go.
    choice.value?.querySelector('input')?.focus()
    return
  }
  void ask(mac, () => router.throttleDevice(mac, Number(share), secsOf(kind.value, Number(hours.value))), 'The throttle could not be set.')
}

function letGo(mac: string): void {
  void ask(mac, () => router.liftThrottle(mac), 'The throttle could not be lifted.')
}
</script>

<template>
  <div class="page">
    <OfoPageHeader title="Traffic" sub="What each device is moving through the internet line now, heaviest first." />

    <div v-if="all === null" class="traffic__waiting">
      <OfoSkeleton :width="40" />
      <OfoSkeleton :width="80" />
      <OfoSkeleton :width="60" />
      <OfoSkeleton :width="80" />
    </div>
    <template v-else>
      <div class="ofo-grid ofo-grid--4 traffic__tiles">
        <OfoStatTile v-for="tile in stats" :key="tile.label" v-bind="tile" />
      </div>
      <p v-if="!canThrottle" class="traffic__noline ofo-muted">
        Throttling needs the line’s speed. Set it on the <RouterLink :to="PAGES.wan">WAN</RouterLink> page.
      </p>
      <OfoEmpty v-if="all.length === 0" title="No traffic" text="Nothing has crossed the internet line in the last 5 minutes." />
      <template v-else>
        <div class="traffic__tools">
          <OfoInput v-model="filter" class="traffic__filter" placeholder="Filter by name, address or MAC" aria-label="Filter the devices" />
          <div ref="choice" class="traffic__choice">
            <span>A new throttle is</span>
            <OfoSegmented label="How long a new throttle lasts" :options="KINDS" :model-value="kind" @update:model-value="kind = $event === 'permanent' ? 'permanent' : 'temporary'" />
            <template v-if="kind === 'temporary'">
              <span>for</span>
              <OfoInput v-model="hours" class="traffic__hours" small digits :invalid="problem !== undefined" aria-label="Hours a new throttle lasts" />
              <span>hours</span>
            </template>
            <span v-else>until you lift it</span>
            <div v-if="problem" class="traffic__problem ofo-field--error">
              <span class="ofo-field__help" role="alert">{{ problem }}</span>
            </div>
          </div>
        </div>
        <div ref="table" class="traffic__hold" @pointerenter="pointer(true)" @pointerleave="pointer(false)" @focusin="focusIn" @focusout="focusOut">
          <OfoDataTable class="traffic__table" :columns="COLUMNS" :rows="cells" row-key="mac" :row-class="marked">
            <template #cell-device="{ row }">
              <div v-if="deviceOf(row).name !== ''" class="traffic__name" :class="{ 'ofo-muted': !deviceOf(row).named }">{{ deviceOf(row).name }}</div>
              <div class="traffic__mac" :class="{ 'ofo-muted': deviceOf(row).name !== '' }">
                <span class="ofo-mono">{{ deviceOf(row).mac }}</span>
                <template v-if="deviceOf(row).away"> · {{ deviceOf(row).away }}</template>
              </div>
            </template>
            <template #cell-address="{ value }">
              <span v-if="value === ''" class="ofo-muted">{{ DASH }}</span>
              <template v-else>{{ value }}</template>
            </template>
            <template #cell-down="{ row }">
              <OfoMeter
                :value="mbit(deviceOf(row).downBps)"
                :share="deviceOf(row).downShare"
                :label="`${percent(deviceOf(row).downShare ?? 0)} of the line’s download`"
              />
            </template>
            <template #cell-up="{ row }">
              <OfoMeter :value="mbit(deviceOf(row).upBps)" :share="deviceOf(row).upShare" :label="`${percent(deviceOf(row).upShare ?? 0)} of the line’s upload`" />
            </template>
            <template #cell-throttle="{ row }">
              <div class="traffic__throttle" tabindex="-1" :data-mac="deviceOf(row).mac">
                <!-- With no speed for the line there is nothing to hold a device to; one held from
                     before shows what it was held to, and can only be let go. While the router is
                     asked the row's controls say they are waiting and are not `disabled`, which
                     would drop the focus of a key that pressed one. -->
                <div v-if="canThrottle || deviceOf(row).held" class="traffic__do">
                  <OfoSegmented
                    small
                    :label="`Throttle ${called(deviceOf(row))} to a share of the line`"
                    :options="SHARE_OPTIONS"
                    :model-value="deviceOf(row).held ? String(deviceOf(row).held?.percent) : ''"
                    :disabled="!canThrottle"
                    :busy="busy.has(deviceOf(row).mac)"
                    @update:model-value="hold(deviceOf(row).mac, $event)"
                  />
                  <OfoButton
                    v-if="deviceOf(row).held"
                    class="traffic__lift"
                    size="sm"
                    variant="ghost"
                    :aria-disabled="busy.has(deviceOf(row).mac) ? 'true' : undefined"
                    @click="letGo(deviceOf(row).mac)"
                    >Lift</OfoButton
                  >
                </div>
                <div v-if="deviceOf(row).held" class="traffic__held ofo-muted">{{ deviceOf(row).held?.says }}</div>
                <div v-if="refused.has(deviceOf(row).mac)" class="traffic__refused ofo-field--error">
                  <span class="ofo-field__help" role="alert">{{ refused.get(deviceOf(row).mac) }}</span>
                </div>
              </div>
            </template>
            <template #empty>
              <span class="ofo-muted">
                No devices match <code class="ofo-mono">{{ filter.trim() }}</code>
              </span>
            </template>
          </OfoDataTable>
        </div>
        <p class="traffic__help ofo-muted">
          Down is what reaches a device from the internet, up is what it sends, in Mbit/s; the bar is its share of the line. Only what crosses the internet
          line is counted, not traffic between devices at home, and the panel itself is never throttled. A device is known by its hardware address, with both
          IPv4 and IPv6 counted. Devices behind an access point that does its own address translation show as that access point.
        </p>
      </template>
    </template>
  </div>
</template>
