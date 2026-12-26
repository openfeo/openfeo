// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// Who is using the line, in a real browser against a real router (SPEC §7.5, §7.8, §8.4, §12).
// The harness boots the router, serves paced transfers on the ISP side, and runs this in
// Chromium inside the lab's LAN namespace, answering the test's requests to have this machine
// take a lease under a name and pull from the ISP. This machine is the device: one test, in
// order, sees itself on the Traffic page before the line has a speed, gives the line one on
// the WAN page, sees its share of it, holds itself to a quarter and watches the rate fall
// with the page still answering, finds itself on the dashboard, and lets itself go.

import { mkdirSync } from 'node:fs'
import { networkInterfaces } from 'node:os'

import { expect, test, type Locator, type Page } from '@playwright/test'

import { ask } from '../../scripts/labctl.mjs'
import { SHOTS, shots, watch } from './support'

const PASSWORD = process.env.OPENFEO_PASSWORD ?? ''
/** The name this machine takes its lease under. */
const NAME = 'games-pc'

/** The field with exactly this label: its wrapper, for its control and what it says beneath. */
function field(page: Page, label: string): Locator {
  return page.locator('.ofo-field').filter({ has: page.locator('.ofo-field__label', { hasText: new RegExp(`^${label}$`) }) })
}

/** Type into a field and leave it, as a person does. */
async function type(page: Page, label: string, text: string): Promise<void> {
  const box = field(page, label).locator('input')
  await box.fill(text)
  await box.blur()
}

const pages = (page: Page) => page.getByRole('navigation', { name: 'Pages' })
const bar = (page: Page) => page.locator('.ofo-savebar')
const pending = (page: Page) => page.locator('.pending')
const dialog = (page: Page) => page.getByRole('alertdialog')
/** A tile, by what it is of. */
const tile = (page: Page, label: string) => page.locator('.ofo-stat').filter({ has: page.locator('.ofo-stat__label', { hasText: new RegExp(`^${label}$`) }) })
/** This machine's row on the Traffic page. */
const row = (page: Page) => page.locator('.traffic__table tbody tr').filter({ hasText: NAME })
/** What this machine is pulling down as its row has it, in Mbit/s. */
const down = async (page: Page) => Number(await row(page).locator('td').nth(3).locator('.ofo-meter__value').textContent())
/** Where a control is from the window's left edge, in pixels. */
const leftOf = async (control: Locator) => (await control.boundingBox())?.x ?? Number.NaN

/** This machine's hardware address on the LAN, as the router writes it. */
function ownAddress(): string {
  const mac = networkInterfaces().lan0?.[0]?.mac
  if (mac === undefined) {
    throw new Error("this machine has no lan0: the test runs in the lab's LAN namespace")
  }
  return mac.toLowerCase()
}

test('who is using the line', async ({ page, baseURL }) => {
  test.setTimeout(300_000)
  expect(PASSWORD, 'OPENFEO_PASSWORD').not.toBe('')
  mkdirSync(SHOTS, { recursive: true })
  const router = new URL(baseURL ?? '').host
  const { problems } = watch(page, [router])
  // Leaving a page with changes asks first; this test leaves none behind.
  page.on('dialog', (asked) => void (asked.type() === 'beforeunload' ? asked.accept() : asked.dismiss()))
  const mac = ownAddress()

  // 1. Set the password. Traffic is in the sidebar between Leases and Firewall. This machine
  // takes a lease under a name and moves a little through the line: it is on the page, and
  // with no speed for the line there is nothing to hold it to, which the page says.
  await page.goto('/')
  await page.getByLabel('New password').fill(PASSWORD)
  await page.getByLabel('Repeat password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Set password' }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  await expect(page.locator('.ofo-nav__item .ofo-nav__label')).toHaveText(['Dashboard', 'WAN', 'LAN & DHCP', 'Leases', 'Traffic', 'Firewall', 'DNS', 'Routes', 'Ports', 'Logs', 'System'])
  await ask(`join ${NAME}`)
  await ask('pull 5 8')
  await pages(page).getByRole('link', { name: 'Traffic' }).click()
  await expect(page.getByRole('heading', { name: 'Traffic' })).toBeVisible()
  await expect(page).toHaveURL(/\/traffic$/)
  await expect(row(page)).toHaveCount(1, { timeout: 15_000 })
  await expect(row(page).locator('.traffic__name')).toHaveText(NAME)
  await expect(row(page).locator('.traffic__mac .ofo-mono')).toHaveText(mac)
  await expect(row(page).locator('td').nth(1)).toHaveText(/^192\.168\.1\.(1\d\d|2\d\d)$/)
  await expect(row(page).locator('td').nth(2)).toHaveText('lan0')
  await expect(page.locator('.traffic__noline')).toHaveText('Throttling needs the line’s speed. Set it on the WAN page.')
  // A rate with nothing to be a share of: no bar, no percent buttons, and a tile with no foot.
  await expect(page.locator('.traffic__do')).toHaveCount(0)
  await expect(page.locator('.traffic__table').getByRole('button')).toHaveCount(0)
  await expect(page.locator('.traffic__table .ofo-meter__bar')).toHaveCount(0)
  await expect(tile(page, 'Download').locator('.ofo-stat__foot')).toHaveCount(0)
  await expect(tile(page, 'Devices').locator('.ofo-stat__value')).toHaveText('1')
  await expect.poll(() => down(page), { timeout: 10_000 }).toBeGreaterThan(1)
  await shots(page, 'traffic-no-line')

  // 2. The line is given its speed where the page said to: typed in Mbit/s, applied, confirmed.
  await page.locator('.traffic__noline').getByRole('link', { name: 'WAN' }).click()
  await expect(page.getByRole('heading', { name: 'WAN', exact: true })).toBeVisible()
  await expect(page.locator('.ofo-formsec__title')).toHaveText(['Connection', 'Port', 'IPv6', 'Line speed'])
  await expect(field(page, 'Download').locator('.ofo-field__help')).toHaveText('In Mbit/s, such as 900 or 18.5. Leave empty if you do not know it.')
  await type(page, 'Download', '40')
  await type(page, 'Upload', '8')
  await expect(bar(page)).toContainText('2 changes not applied yet')
  await shots(page, 'wan-line-speed')
  await bar(page).getByRole('button', { name: 'Apply changes' }).click()
  await expect(dialog(page)).toBeVisible()
  await expect(dialog(page).locator('.ofo-dialog__title')).toHaveText('Apply 2 changes to openfeo?')
  await expect(dialog(page).locator('.ofo-changes__key')).toHaveText(['wan0 line speed, download', 'wan0 line speed, upload'])
  await expect(dialog(page).locator('.ofo-changes__value')).toHaveText([/40 Mbit\/s$/, /8 Mbit\/s$/])
  await dialog(page).getByRole('button', { name: 'Apply changes' }).click()
  await expect(dialog(page)).toHaveCount(0)
  await expect(pending(page)).toBeVisible()
  await pending(page).getByRole('button', { name: 'Confirm' }).click()
  await expect(pending(page)).toHaveCount(0)
  await expect(bar(page)).toHaveCount(0)
  await expect(field(page, 'Download').locator('input')).toHaveValue('40')
  await expect(field(page, 'Upload').locator('input')).toHaveValue('8')

  // 3. This machine pulls at 30 Mbit/s for a minute and a half: under the line, over a quarter
  // of it. Its row has the rate and a bar for its share, and the tile says the line's share.
  await ask('pull 30 90')
  await pages(page).getByRole('link', { name: 'Traffic' }).click()
  await expect(page.getByRole('heading', { name: 'Traffic' })).toBeVisible()
  await expect(page.locator('.traffic__noline')).toHaveCount(0)
  await expect.poll(() => down(page), { timeout: 15_000 }).toBeGreaterThan(15)
  expect(await down(page)).toBeLessThan(45)
  const share = row(page).locator('td').nth(3).locator('.ofo-meter__bar')
  await expect(share).toBeVisible()
  await expect(share).toHaveAttribute('aria-label', /^\d+% of the line’s download$/)
  await expect(tile(page, 'Download').locator('.ofo-stat__foot')).toHaveText(/^\d+% of the line’s 40$/)
  await expect(tile(page, 'Upload').locator('.ofo-stat__foot')).toHaveText(/^\d+% of the line’s 8$/)
  await expect(tile(page, 'Throttled').locator('.ofo-stat__value')).toHaveText('0')
  const shares = row(page).getByRole('group', { name: `Throttle ${NAME} to a share of the line` })
  await expect(shares.getByRole('button')).toHaveText(['10%', '25%', '50%', '75%'])
  await expect(row(page).locator('.traffic__held')).toHaveCount(0)
  await shots(page, 'traffic')

  // 4. Held to a quarter, for the two hours the page starts with: the row says what that is,
  // and the rate is at the cap within seconds. The page is the same one, still hearing the
  // router: the panel is not what a throttle holds, though this machine is what was throttled.
  await page.evaluate(() => {
    ;(window as unknown as { openfeoMark?: number }).openfeoMark = 1
  })
  const quarter = shares.getByRole('button', { name: '25%' })
  const pressedAt = await leftOf(quarter)
  await quarter.click()
  await expect(row(page).locator('.traffic__held')).toHaveText(/^Held to 25% · 10 down \/ 2 up at most · (2 h|1 h 59 min) left$/)
  // What a held row adds (Lift, and the line beneath, which is longer once a minute of it has
  // gone) does not widen its column: the shares stay under the pointer that pressed one.
  await expect(row(page).getByRole('button', { name: 'Lift' })).toBeVisible()
  await expect(row(page).locator('.traffic__held')).toHaveText(/ · 1 h 59 min left$/, { timeout: 10_000 })
  expect(Math.abs((await leftOf(quarter)) - pressedAt)).toBeLessThan(1)
  await expect(shares.getByRole('button', { name: '25%' })).toHaveAttribute('aria-pressed', 'true')
  await expect(row(page)).toHaveClass(/ofo-table__row--held/)
  await expect(tile(page, 'Throttled').locator('.ofo-stat__value')).toHaveText('1')
  await expect(tile(page, 'Throttled').locator('.ofo-stat__foot')).toHaveText('1 temporary')
  // The bucket's burst passes first, and the second in which the cap first bites may be one
  // the sender falls back in. A second at the cap, held and still pulling, comes within a few.
  await expect
    .poll(
      async () => {
        const now = await down(page)
        return now > 2 && now < 12.5
      },
      { timeout: 15_000 },
    )
    .toBe(true)
  expect(await page.evaluate(() => (window as unknown as { openfeoMark?: number }).openfeoMark)).toBe(1)
  await expect(row(page).locator('.traffic__refused')).toHaveCount(0)
  await shots(page, 'traffic-held')

  // 5. The dashboard says how full the line is and who is filling it.
  await pages(page).getByRole('link', { name: 'Dashboard' }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  await expect(tile(page, 'Download').locator('.ofo-stat__foot')).toHaveText(/^\d+% of the line · peak \d+(\.\d)? [kMG]?bit\/s in the last hour$/, { timeout: 15_000 })
  const busiest = page.locator('.ofo-card', { has: page.locator('.ofo-card__title', { hasText: /^Busiest devices$/ }) })
  const busy = busiest.locator('tbody tr').filter({ hasText: NAME })
  await expect(busy).toHaveCount(1)
  await expect(busy.locator('.dash__held')).toHaveText('Held to 25%')
  await expect(busy.locator('td').nth(1)).toHaveText(/^192\.168\.1\.(1\d\d|2\d\d)$/)
  await expect(busy.locator('td').nth(2)).toHaveText(/^\d+(\.\d)?\u00a0[kMG]?bit\/s$/)
  // What was done is among the events, in words, of the device as the router knows it.
  const events = page.locator('.ofo-card', { has: page.locator('.ofo-card__title', { hasText: /^Recent events$/ }) })
  await expect(events).toContainText(`${mac} was throttled to 25% of the line for 2 hours.`)
  // The chart of the line's WAN has what the line carries drawn across it, where its scale reaches.
  const chart = page.locator('.ofo-chart', { has: page.locator('h2', { hasText: /^wan0$/ }) })
  await chart.getByRole('button', { name: '5 min' }).click()
  await expect(chart.locator('g.rule text').filter({ hasText: /^line up$/ })).toHaveCount(1, { timeout: 15_000 })
  await shots(page, 'dashboard-line')
  await busiest.getByRole('link', { name: '1 device' }).click()
  await expect(page).toHaveURL(/\/traffic$/)
  await expect(page.getByRole('heading', { name: 'Traffic' })).toBeVisible()

  // 6. Let go: the row says nothing of a throttle, and the rate is back where it was offered.
  await expect(row(page).locator('.traffic__held')).toHaveText(/^Held to 25% · 10 down \/ 2 up at most · (2 h|1 h 5\d min) left$/)
  // By a key, whose focus is still in the row when the Lift it was on has gone.
  await row(page).getByRole('button', { name: 'Lift' }).press('Enter')
  await expect(row(page).locator('.traffic__held')).toHaveCount(0)
  await expect(row(page).locator('.traffic__throttle')).toBeFocused()
  await expect(row(page).getByRole('button', { name: 'Lift' })).toHaveCount(0)
  await expect(row(page).getByRole('button', { name: '25%' })).toHaveAttribute('aria-pressed', 'false')
  await expect(row(page)).not.toHaveClass(/ofo-table__row--held/)
  await expect(tile(page, 'Throttled').locator('.ofo-stat__value')).toHaveText('0')
  expect(Math.abs((await leftOf(row(page).getByRole('button', { name: '25%' }))) - pressedAt)).toBeLessThan(1)
  await expect.poll(() => down(page), { timeout: 15_000 }).toBeGreaterThan(15)

  expect(problems).toEqual([])
})
