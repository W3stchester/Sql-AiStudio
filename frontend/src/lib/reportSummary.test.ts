import test from 'node:test'
import assert from 'node:assert/strict'
import {
  formatExportFilename,
  formatPayloadPreview,
  resolveModelName,
  serializeAppliedFilters,
  summarizeAppliedFilters,
  summarizeReport,
} from './reportSummary'
import type { ScanEvent } from '../types'

function sampleEvent(partial: Partial<ScanEvent>): ScanEvent {
  return {
    id: 1,
    query: 'hello',
    prediction: 0,
    confidence: 0.05,
    verdict: 'Normal',
    attack_type: null,
    source_ip: '198.51.100.10',
    country: 'US',
    region: 'California',
    city: 'San Jose',
    lat: 37.3,
    lon: -121.8,
    ts: '2026-12-09T12:00:00Z',
    method: 'GET',
    path: '/search',
    source: 'scanner',
    alerted: 0,
    ...partial,
  }
}

test('summarizeReport aggregates counts, severity buckets, attack types, endpoints, and IPs without geo clutter', () => {
  const events: ScanEvent[] = [
    sampleEvent({
      id: 1,
      prediction: 1,
      verdict: 'Suspicious',
      confidence: 0.985,
      attack_type: 'Tautology / Auth Bypass',
      source_ip: '203.0.113.24',
      method: 'POST',
      path: '/login',
      alerted: 1,
      ts: '2026-12-09T10:00:00Z',
    }),
    sampleEvent({
      id: 2,
      prediction: 1,
      verdict: 'Suspicious',
      confidence: 0.82,
      attack_type: 'Union-based',
      source_ip: '203.0.113.24',
      method: 'GET',
      path: '/catalog',
      alerted: 0,
      ts: '2026-12-09T11:30:00Z',
    }),
    sampleEvent({
      id: 3,
      prediction: 0,
      verdict: 'Normal',
      confidence: 0.02,
      source_ip: '192.0.2.5',
      method: 'GET',
      path: '/search',
      alerted: 0,
      ts: '2026-12-09T12:00:00Z',
    }),
  ]

  const summary = summarizeReport(events)
  assert.equal(summary.total, 3)
  assert.equal(summary.suspicious, 2)
  assert.equal(summary.normal, 1)
  assert.equal(summary.alerted, 1)
  assert.equal(Number(summary.attackRate.toFixed(1)), 66.7)
  assert.equal(Number(summary.alertCoverage.toFixed(1)), 50.0)
  assert.equal(summary.severity.critical, 1)
  assert.equal(summary.severity.high, 1)
  assert.equal(summary.severity.safe, 1)
  assert.equal(summary.topSourceIps[0].ip, '203.0.113.24')
  assert.equal(summary.topSourceIps[0].count, 2)
  assert.equal(summary.topSourceIps[0].country, 'US')
  assert.equal(summary.topAttackTypes.length, 2)
  assert.equal(summary.topEndpoints[0].suspicious, 1)
})

test('resolveModelName returns human-readable model names for built-in and custom detectors', () => {
  assert.equal(resolveModelName('default-logistic'), 'Default Logistic Regression')
  assert.equal(resolveModelName('default-svm'), 'Default Linear SVM')
  assert.equal(resolveModelName('default-forest'), 'Default Random Forest')
  assert.equal(resolveModelName('default-bayes'), 'Default Complement Naive Bayes')
  assert.equal(resolveModelName('run-123', { 'run-123': 'Prod WAF v2' }), 'Prod WAF v2')
  assert.equal(resolveModelName(null), 'Default Logistic Regression')
})

test('formatExportFilename produces second-precision Tehran timestamps without collisions', () => {
  const fixed = new Date('2026-12-09T14:55:07.000Z') // 18:25:07 Tehran (+03:30)
  assert.equal(formatExportFilename('pdf', fixed), 'SQL-Sniffer_2026-12-09_18-25-07.pdf')
  assert.equal(formatExportFilename('json', fixed), 'SQL-Sniffer_2026-12-09_18-25-07.json')
  assert.equal(formatExportFilename('csv', fixed), 'SQL-Sniffer_2026-12-09_18-25-07.csv')
})

test('summarizeAppliedFilters and serializeAppliedFilters omit empty filters and preserve active ones', () => {
  assert.deepEqual(summarizeAppliedFilters({}), [])
  assert.equal(serializeAppliedFilters({ verdict: 'all' }), undefined)

  const filters = serializeAppliedFilters({
    verdict: 'Suspicious',
    attack_type: 'Union-based',
    alerted: '1',
    search: '/catalog',
  })
  assert.deepEqual(filters, {
    verdict: 'Suspicious',
    attack_type: 'Union-based',
    alerted: 'Sent only',
    search: '/catalog',
  })
})

test('formatPayloadPreview normalizes whitespace and truncates cleanly', () => {
  assert.equal(formatPayloadPreview("  ' OR   1=1 --\r\n", 50), "' OR 1=1 --")
  const long = 'SELECT ' + 'a'.repeat(200)
  const preview = formatPayloadPreview(long, 40)
  assert.ok(preview.length <= 40)
  assert.ok(preview.endsWith('…'))
})
