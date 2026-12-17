import test from 'node:test'
import assert from 'node:assert/strict'
import { emptyFilters, eventQuery, getEventSourceKey, isQueryScanEvent, matchingEvents } from './eventFilters'
import { summarizeAppliedFilters } from './reportSummary'
import { computeTrendTickIndices, isHalfHourSeries, sliceTrendSeries } from './trendUtils'
import type { ScanEvent, TimeseriesBucket } from '../types'

function makeBuckets(endIso: string, count = 49): TimeseriesBucket[] {
  const endMs = Date.parse(endIso)
  const stepMs = 30 * 60 * 1000
  return Array.from({ length: count }, (_, idx) => {
    const d = new Date(endMs - (count - 1 - idx) * stepMs)
    return {
      bucket: d.toISOString(),
      hour: d.toISOString().slice(11, 16),
      attacks: idx,
      normal: idx * 2,
    }
  })
}

function tehranHm(iso: string): string {
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Tehran',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).format(new Date(iso))
}

test('trendUtils slices 30m series and insets x-axis ticks so boundary points flank the first and last labels', () => {
  // End at 07:30Z === 11:00 Tehran
  const full = makeBuckets('2026-12-17T07:30:00Z', 49)
  assert.equal(isHalfHourSeries(full), true)

  const rows24 = sliceTrendSeries(full, 24)
  assert.equal(rows24.length, 49)
  assert.equal(tehranHm(rows24[0].bucket), '11:00')
  assert.equal(tehranHm(rows24[1].bucket), '11:30')
  assert.equal(tehranHm(rows24[47].bucket), '10:30')
  assert.equal(tehranHm(rows24[48].bucket), '11:00')

  const ticks24 = computeTrendTickIndices(rows24.length)
  assert.equal(ticks24[0], 1)
  assert.equal(ticks24[ticks24.length - 1], 47)
  assert.equal(tehranHm(rows24[ticks24[0]].bucket), '11:30')
  assert.equal(tehranHm(rows24[ticks24[ticks24.length - 1]].bucket), '10:30')

  const rows6 = sliceTrendSeries(full, 6)
  assert.equal(rows6.length, 13)
  const ticks6 = computeTrendTickIndices(rows6.length)
  assert.deepEqual(ticks6, [1, 3, 5, 7, 9, 11])
})

test('eventFilters classifies event sources, builds queries, filters locally, and summarizes exports', () => {
  const events: ScanEvent[] = [
    {
      id: 1,
      query: "' OR 1=1 --",
      prediction: 1,
      confidence: 0.99,
      verdict: 'Suspicious',
      attack_type: 'Tautology / Auth Bypass',
      source_ip: '203.0.113.1',
      country: 'US',
      region: null,
      city: null,
      lat: null,
      lon: null,
      ts: '2026-12-17T07:00:00Z',
      method: 'POST',
      path: '/scan',
      source: 'scanner',
      alerted: 1,
    },
    {
      id: 2,
      query: 'UNION SELECT 1',
      prediction: 1,
      confidence: 0.94,
      verdict: 'Suspicious',
      attack_type: 'Union-based',
      source_ip: '198.51.100.2',
      country: 'DE',
      region: null,
      city: null,
      lat: null,
      lon: null,
      ts: '2026-12-17T07:10:00Z',
      method: 'GET',
      path: '/catalog',
      source: 'monitor',
      log_source: 'Nginx Access',
      log_path: '/var/log/nginx/access.log',
      alerted: 0,
    },
  ]

  assert.equal(getEventSourceKey(events[0]), 'query_scan')
  assert.equal(getEventSourceKey(events[1]), 'log:/var/log/nginx/access.log')
  assert.equal(isQueryScanEvent(events[0]), true)
  assert.equal(isQueryScanEvent(events[1]), false)
  assert.equal(isQueryScanEvent({ source: 'access_log', log_source: 'Apache', log_path: null }), false)

  const q = eventQuery({ ...emptyFilters, sources: ['log:/var/log/nginx/access.log'] }, '')
  assert.deepEqual(q.sources, ['log:/var/log/nginx/access.log'])
  const matched = matchingEvents(events, q)
  assert.equal(matched.length, 1)
  assert.equal(matched[0].id, 2)

  const summary = summarizeAppliedFilters(eventQuery({ ...emptyFilters, sources: ['query_scan', 'log:/var/log/nginx/access.log'] }, ''))
  assert.equal(summary.some((item) => item.key === 'sources' && item.value.includes('Query Scan')), true)
})
