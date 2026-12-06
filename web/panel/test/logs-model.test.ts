// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// What the Logs page works out (SPEC §8.4): how the lines the router answered and the lines
// it pushes are joined, what is kept, where a gap is marked, when a line was written, and the
// file a download saves.

import { create, LogLevel, LogLineSchema, type LogLine } from '@openfeo/client'
import { expect, test } from 'vitest'

import { appended, earlierThan, fileLine, fileName, gapped, joined, levelWord, lineCount, preceded, resumed, settled, timeOfDay, wentOffTop, writtenAt, type Row } from '../src/model/logs'

const line = (seq: number, text = `line ${String(seq)}`, level = LogLevel.INFO, uptimeMs = 1_000 * seq): LogLine =>
  create(LogLineSchema, { seq: BigInt(seq), uptimeMs: BigInt(uptimeMs), level, text })
const lines = (...seqs: number[]) => seqs.map((seq) => line(seq))
/** A row's number, or `gap`. */
const said = (rows: Row[]) => rows.map((row) => (row.kind === 'line' ? Number(row.line.seq) : 'gap'))

/** What arrived while a question was on its way, as the page holds it. */
const live = (...seqs: number[]) => appended([], lines(...seqs))

test('a line that came by both roads is shown once', () => {
  // The page subscribes first and asks second: what arrives meanwhile may be in the answer too.
  expect(said(joined(lines(38, 39, 40), live(39, 40, 41)))).toEqual([38, 39, 40, 41])
  expect(said(joined(lines(38, 40), live(41, 43)))).toEqual([38, 40, 41, 43])
  // Nothing matched when the router looked: whatever came live was written after.
  expect(said(joined([], live(41, 42)))).toEqual([41, 42])
  expect(said(joined(lines(38), []))).toEqual([38])
  expect(joined([], [])).toEqual([])
  // A slow answer and a busy router: the bound holds here too, and the newest are kept.
  expect(said(joined(lines(1, 2, 3), live(4, 5), 4))).toEqual([2, 3, 4, 5])
  // What arrives meanwhile is itself held within the bound, the newest kept, and the page is
  // what it would have been had every line been held.
  const held = appended(appended([], lines(4, 5, 6), 3), lines(7, 8), 3)
  expect(said(held)).toEqual([6, 7, 8])
  expect(said(joined(lines(1, 2, 3), held, 3))).toEqual([6, 7, 8])
  expect(said(joined(lines(5, 6, 7), held, 3))).toEqual([6, 7, 8])
})

test('a loss told while the answer was on its way is marked where the answer does not reach', () => {
  // The answer is the router's own account of every line up to its last one, made after the
  // router said what it had skipped: a loss with nothing newer after it is no loss.
  expect(said(joined(lines(38, 39, 40), gapped([])))).toEqual([38, 39, 40])
  expect(said(joined(lines(38, 39, 40), appended(gapped(live(39)), lines(40))))).toEqual([38, 39, 40])
  expect(said(joined(lines(38, 39, 40), gapped(live(39, 40))))).toEqual([38, 39, 40])
  expect(said(joined([], gapped([])))).toEqual([])
  // A line newer than the answer came after the loss: lines were skipped between the two.
  expect(said(joined(lines(38, 39, 40), appended(gapped([]), lines(45))))).toEqual([38, 39, 40, 'gap', 45])
  expect(said(joined(lines(38, 39, 40), appended(gapped(live(40)), lines(45))))).toEqual([38, 39, 40, 'gap', 45])
  expect(said(joined([], appended(gapped([]), lines(45))))).toEqual(['gap', 45])
  // A loss among the newer lines, or after them, keeps its place.
  expect(said(joined(lines(38), appended(gapped(live(41)), lines(45))))).toEqual([38, 41, 'gap', 45])
  expect(said(joined(lines(38), gapped(live(41))))).toEqual([38, 41, 'gap'])
  // One mark for one loss, however the lines fall around it.
  expect(said(joined(lines(38, 39), appended(gapped(appended(gapped(live(39)), lines(42))), lines(50))))).toEqual([38, 39, 'gap', 42, 'gap', 50])
})

test('lines are appended once, and the oldest go beyond the bound', () => {
  const rows = joined(lines(1, 2, 3), [])
  expect(said(appended(rows, lines(3, 4)))).toEqual([1, 2, 3, 4])
  expect(said(appended(rows, lines(2)))).toEqual([1, 2, 3])
  expect(said(appended(rows, lines(4, 5, 6), 5))).toEqual([2, 3, 4, 5, 6])
  // The bound is of lines, and a mark is not one: four lines are kept, and the mark among them.
  const marked = appended(gapped(joined(lines(1), [])), lines(5, 6))
  expect(said(marked)).toEqual([1, 'gap', 5, 6])
  expect(said(appended(marked, lines(7), 4))).toEqual([1, 'gap', 5, 6, 7])
  // A mark left at the top says nothing: what it stood between is gone.
  expect(said(appended(marked, lines(7), 3))).toEqual([5, 6, 7])
  expect(said(appended(marked, lines(7, 8), 3))).toEqual([6, 7, 8])
  // Nothing to add changes nothing, and the same rows are handed back.
  expect(appended(rows, [])).toBe(rows)
})

test('a gap is marked once', () => {
  const rows = joined(lines(1, 2), [])
  const once = gapped(rows)
  expect(said(once)).toEqual([1, 2, 'gap'])
  expect(gapped(once)).toBe(once)
  // Each mark has a name of its own, for the page to keep its place by.
  const twice = gapped(appended(once, lines(9)))
  expect(said(twice)).toEqual([1, 2, 'gap', 9, 'gap'])
  const keys = twice.flatMap((row) => (row.kind === 'gap' ? [row.key] : []))
  expect(new Set(keys).size).toBe(2)
  // Before any line, a mark says that the first lines were missed.
  expect(said(gapped([]))).toEqual(['gap'])
})

test('each mark on the page has a name of its own', () => {
  const keys = (rows: Row[]) => rows.flatMap((row) => (row.kind === 'gap' ? [row.key] : []))
  // A loss told while paused begins what waits, and twice over it begins it twice: on the
  // page each mark is named for the line it comes after.
  const shown = joined(lines(1, 2), [])
  const once = resumed(shown, appended(gapped([]), lines(5)))
  const twice = resumed(once, appended(gapped([]), lines(9)))
  expect(said(twice)).toEqual([1, 2, 'gap', 5, 'gap', 9])
  expect(keys(twice)).toEqual(['gap-after-2', 'gap-after-5'])
  // One told while the answer was on its way, and then one while paused.
  const answered = joined(lines(1, 2), appended(gapped([]), lines(5)))
  expect(keys(answered)).toEqual(['gap-after-2'])
  expect(keys(resumed(answered, appended(gapped([]), lines(9))))).toEqual(['gap-after-2', 'gap-after-5'])
  // Before the first line of all there is no line to name it for, and still each has its own.
  const first = joined([], appended(gapped([]), lines(5)))
  expect(keys(resumed(first, appended(gapped([]), lines(9))))).toEqual(['gap-after-0', 'gap-after-5'])
})

test('what waited while paused goes after what is shown', () => {
  const shown = joined(lines(1, 2), [])
  expect(said(resumed(shown, appended([], lines(3, 4))))).toEqual([1, 2, 3, 4])
  // A loss told while paused keeps its place among what waited; a mark is never doubled.
  const lossy = appended(gapped(appended([], lines(3))), lines(9))
  expect(said(resumed(shown, lossy))).toEqual([1, 2, 3, 'gap', 9])
  expect(said(resumed(gapped(shown), appended(gapped([]), lines(9))))).toEqual([1, 2, 'gap', 9])
  // The bound holds, the newest kept: the top of the page is where what is kept ends.
  expect(said(resumed(shown, appended([], lines(7, 8, 9)), 3))).toEqual([7, 8, 9])
  expect(resumed(shown, [])).toBe(shown)
  // What waited and is already shown is not shown again.
  expect(said(resumed(shown, appended([], lines(2, 3))))).toEqual([1, 2, 3])
  expect(resumed(shown, appended([], lines(1, 2)))).toBe(shown)
})

test('what was cut from what waited leaves no line of the old page above it', () => {
  // Two lines shown; while paused come line 10, a loss, and lines 20 to 22. Four lines are
  // held, and the mark among them.
  const shown = joined(lines(1, 2), [])
  let waiting = appended(gapped(appended([], lines(10), 4)), lines(20, 21), 4)
  waiting = appended(waiting, lines(22), 4)
  expect(said(waiting)).toEqual([10, 'gap', 20, 21, 22])
  expect(said(resumed(shown, waiting, 4))).toEqual([10, 'gap', 20, 21, 22])
  // One more and line 10 goes, and the mark with it. Lines went between 2 and 20: line 2 does
  // not stand above line 20 as if none had.
  waiting = appended(waiting, lines(23), 4)
  expect(said(waiting)).toEqual([20, 21, 22, 23])
  expect(said(resumed(shown, waiting, 4))).toEqual([20, 21, 22, 23])
  expect(said(joined(lines(1, 2), waiting, 4))).toEqual([20, 21, 22, 23])
})

test('the page is what it would have been had every line been held, cut at a line', () => {
  // Every run of six arrivals while paused, each a line or word of a loss, at every bound up
  // to five, after a page that ends in a line and one that ends in a mark: what Follow shows
  // is the end of what it would show with no bound at all. It begins at a line, holds as many
  // lines as the bound allows, and nothing is left out of its middle.
  const whole = 1_000
  for (let kept = 1; kept <= 5; kept++) {
    const shown = joined(lines(1, 2), [], kept)
    for (const start of [shown, gapped(shown)]) {
      for (let run = 0; run < 1 << 6; run++) {
        let held: Row[] = []
        let all: Row[] = []
        for (let step = 0; step < 6; step++) {
          if ((run >> step) & 1) {
            held = gapped(held)
            all = gapped(all)
          } else {
            held = appended(held, lines(10 + step), kept)
            all = appended(all, lines(10 + step), whole)
          }
        }
        const page = said(resumed(start, held, kept))
        const unbounded = said(resumed(start, all, whole))
        const told = `kept ${String(kept)}, after ${JSON.stringify(said(start))}, run ${run.toString(2).padStart(6, '0')}: ${JSON.stringify(page)} of ${JSON.stringify(unbounded)}`
        expect(unbounded.slice(unbounded.length - page.length), told).toEqual(page)
        const count = (rows: (number | 'gap')[]) => rows.filter((each) => each !== 'gap').length
        expect(count(page), told).toBe(Math.min(kept, count(unbounded)))
        if (page.length < unbounded.length) {
          expect(page[0], told).not.toBe('gap')
        }
      }
    }
  }
})

test('a mark stands only where the lines after it show that some were skipped there', () => {
  // Word of a loss comes before the lines the feed takes up again with, and a mark is made
  // when it comes. The first of those lines says what was lost.
  const rows = gapped(joined(lines(38, 39, 40), []))
  expect(said(rows)).toEqual([38, 39, 40, 'gap'])
  // The feed took up again past the line after the newest one held: lines were skipped here.
  expect(settled(rows, 45n)).toBe(rows)
  expect(settled(rows, 42n)).toBe(rows)
  // It took up at the line after the newest one, or before: what was skipped is on the page
  // already, by the answer that put it there, and nothing is missing where the mark stands.
  expect(said(settled(rows, 41n))).toEqual([38, 39, 40])
  expect(said(settled(rows, 12n))).toEqual([38, 39, 40])
  // Only a mark at the end is in question: one with a line after it was placed by that line.
  const placed = appended(rows, lines(45))
  expect(settled(placed, 46n)).toBe(placed)
  expect(settled(placed, 12n)).toBe(placed)
  const unmarked = joined(lines(38, 39, 40), [])
  expect(settled(unmarked, 12n)).toBe(unmarked)
  expect(settled([], 12n)).toEqual([])
  // What waits while paused goes after the page: with no line of its own, the newest line
  // held is the page's.
  expect(settled(gapped([]), 41n, 40n)).toEqual([])
  expect(said(settled(gapped([]), 42n, 40n))).toEqual(['gap'])
  expect(said(settled(gapped(appended([], lines(44))), 45n, 40n))).toEqual([44])
  expect(said(settled(gapped(appended([], lines(44))), 46n, 40n))).toEqual([44, 'gap'])
  // Before any line at all, only the first line ever written shows that nothing was skipped.
  expect(settled(gapped([]), 1n)).toEqual([])
  expect(said(settled(gapped([]), 2n))).toEqual(['gap'])
})

test('lines went off the top when the page is full and its oldest line is another', () => {
  const page = joined(lines(1, 2, 3), [])
  // A line more than the page keeps: the oldest went.
  expect(wentOffTop(page, appended(page, lines(4), 3), 3)).toBe(true)
  // Filled to the last place and nothing cut: nothing went.
  expect(wentOffTop(joined(lines(1, 2), []), appended(joined(lines(1, 2), []), lines(3), 3), 3)).toBe(false)
  expect(wentOffTop(page, appended(page, lines(4), 5), 5)).toBe(false)
  expect(wentOffTop(page, gapped(page), 3)).toBe(false)
  // A mark in view is not a line: the page is as full with it as without.
  const marked = appended(gapped(page), lines(9), 4)
  expect(said(appended(marked, lines(10), 4))).toEqual([2, 3, 'gap', 9, 10])
  expect(wentOffTop(marked, appended(marked, lines(10), 4), 4)).toBe(true)
  // A page with no line of its own that is full at once: what waited was cut before it was
  // shown. So with nothing on it, and so with nothing but a mark.
  const waited = appended(appended([], lines(5, 6, 7), 3), lines(8), 3)
  expect(wentOffTop([], resumed([], waited, 3), 3)).toBe(true)
  expect(said(resumed(gapped([]), waited, 3))).toEqual(['gap', 6, 7, 8])
  expect(wentOffTop(gapped([]), resumed(gapped([]), waited, 3), 3)).toBe(true)
  // Exactly as many waited as the page keeps and none was cut: from here that looks the same.
  expect(wentOffTop([], resumed([], appended([], lines(5, 6, 7), 3), 3), 3)).toBe(true)
  // And a page that is not full lost nothing.
  expect(wentOffTop([], resumed([], appended([], lines(5, 6), 3), 3), 3)).toBe(false)
})

test('earlier lines go on top, once', () => {
  const shown = joined(lines(38, 39), [])
  expect(said(preceded(shown, lines(30, 31)))).toEqual([30, 31, 38, 39])
  // A line already shown, or newer than the oldest shown, is not an earlier one.
  expect(said(preceded(shown, lines(37, 38, 40)))).toEqual([37, 38, 39])
  expect(preceded(shown, [])).toBe(shown)
  expect(said(preceded([], lines(1, 2)))).toEqual([1, 2])
})

test('a time of day is hours, minutes and seconds', () => {
  expect(timeOfDay(new Date(2026, 10, 28, 14, 3, 5))).toBe('14:03:05')
  expect(timeOfDay(new Date(2026, 10, 28, 0, 0, 0))).toBe('00:00:00')
})

test('the lines are counted without their marks, and the oldest is known', () => {
  const rows = gapped(joined(lines(5, 6), []))
  expect(lineCount(rows)).toBe(2)
  expect(earlierThan(rows)).toBe(5n)
  expect(earlierThan(gapped([]))).toBe(0n)
})

test('a line’s time is counted back from the router’s two clocks', () => {
  const T = Date.UTC(2026, 10, 28, 14, 33, 12)
  const clocks = { uptimeMs: 600_000n, timeUnixMs: BigInt(T) }
  // Written a minute before the clocks were read: a minute before that wall time, whatever the
  // router's clock said when it was written.
  expect(writtenAt(line(1, 'x', LogLevel.INFO, 540_000), clocks).getTime()).toBe(T - 60_000)
  expect(writtenAt(line(1, 'x', LogLevel.INFO, 600_000), clocks).getTime()).toBe(T)
  // A line of the first second of the boot, on a router whose clock was set ten minutes later.
  expect(writtenAt(line(1, 'x', LogLevel.INFO, 800), clocks).getTime()).toBe(T - 599_200)
})

test('a level is said as a word', () => {
  expect([LogLevel.ERROR, LogLevel.WARN, LogLevel.INFO, LogLevel.DEBUG].map(levelWord)).toEqual(['error', 'warn', 'info', 'debug'])
  expect(levelWord(LogLevel.UNSPECIFIED)).toBe('debug')
})

test('the file is named for the router and the time', () => {
  expect(fileName('openfeo', new Date(2026, 10, 28, 14, 33, 12))).toBe('openfeo-log-20261128-143312.txt')
  expect(fileName('edge', new Date(2026, 0, 2, 3, 4, 5))).toBe('edge-log-20260102-030405.txt')
  // A router that has not said its name yet still gets a file.
  expect(fileName('', new Date(2026, 0, 2, 3, 4, 5))).toBe('openfeo-log-20260102-030405.txt')
})

test('the file has one line for each line', () => {
  const T = Date.UTC(2026, 10, 28, 14, 33, 12)
  const clocks = { uptimeMs: 600_000n, timeUnixMs: BigInt(T) }
  expect(fileLine(line(7, 'api: login from 192.168.1.142', LogLevel.INFO, 600_000), clocks)).toBe('2026-11-28T14:33:12.000Z info  api: login from 192.168.1.142')
  expect(fileLine(line(8, 'sntp: no answer from 203.0.113.1', LogLevel.ERROR, 599_500), clocks)).toBe('2026-11-28T14:33:11.500Z error sntp: no answer from 203.0.113.1')
  expect(fileLine(line(9, 'pppoe wan0: 3 echoes unanswered', LogLevel.WARN, 0), clocks)).toBe('2026-11-28T14:23:12.000Z warn  pppoe wan0: 3 echoes unanswered')
  // The router keeps a line to one line: what was a newline in a device's name arrives spelled out.
  const odd = fileLine(line(10, 'dhcp lan0: leased to plug\\nkitchen', LogLevel.DEBUG, 600_000), clocks)
  expect(odd).toBe('2026-11-28T14:33:12.000Z debug dhcp lan0: leased to plug\\nkitchen')
  expect(odd.split('\n')).toHaveLength(1)
})
