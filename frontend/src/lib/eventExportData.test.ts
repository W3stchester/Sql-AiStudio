import assert from 'node:assert/strict'
import test from 'node:test'
import type { ScanEvent } from '../types'
import {
  CSV_COLUMNS,
  buildCsvRowObject,
  buildCsvText,
  buildFullJsonEvent,
  buildJsonExportPayload,
  classifyRiskSeverity,
  resolveCountryName,
} from './eventExportData.ts'

const richEvents: ScanEvent[] = [
  {
    id: 101,
    record_key: 'rec-abc-101',
    detector: 'custom-run-1',
    query: "' OR 1=1 --",
    prediction: 1,
    confidence: 0.9876,
    verdict: 'Suspicious',
    attack_type: 'Tautology / Auth Bypass',
    source_ip: '203.0.113.24',
    country: 'US',
    region: 'California',
    city: 'San Jose',
    lat: 37.3382,
    lon: -121.8863,
    ts: '2026-12-09T14:55:07Z',
    method: 'POST',
    path: '/login',
    source: 'access_log',
    alerted: 1,
    user_agent: 'sqlmap/1.8',
    log_line: '203.0.113.24 - - [09/Dec/2026:14:55:07 +0000] "POST /login HTTP/1.1" 200 512',
    alert_delivery: {
      id: 'job-77',
      event_id: 101,
      created_at: '2026-12-09T14:55:08Z',
      done: true,
      channels: [
        { channel: 'email', label: 'Email', status: 'sent' },
        { channel: 'telegram', label: 'Telegram', status: 'failed', error: 'Chat not found' },
      ],
    },
  },
  {
    id: 102,
    record_key: 'rec-def-102',
    detector: 'default-logistic',
    query: '=SUM(A1:A2) wireless headphones',
    prediction: 0,
    confidence: 0.0124,
    verdict: 'Normal',
    attack_type: null,
    source_ip: '198.51.100.35',
    country: 'DE',
    region: 'Berlin',
    city: 'Berlin',
    lat: 52.52,
    lon: 13.405,
    ts: '2026-12-09T14:50:00Z',
    method: 'GET',
    path: '/search',
    source: 'manual',
    alerted: 0,
    user_agent: 'Mozilla/5.0',
    log_line: null,
    alert_delivery: null,
  },
]

test('buildFullJsonEvent preserves every ScanEvent field plus derived geolocation, endpoint, severity, and model name', () => {
  const customNames = { 'custom-run-1': 'Prod WAF v2' }
  const out = buildFullJsonEvent(richEvents[0], customNames)

  assert.equal(out.id, 101)
  assert.equal(out.record_key, 'rec-abc-101')
  assert.equal(out.time_utc, '2026-12-09T14:55:07Z')
  assert.equal(out.timestamp_unix_ms, Date.parse('2026-12-09T14:55:07Z'))
  assert.equal(out.verdict, 'Suspicious')
  assert.equal(out.prediction, 1)
  assert.equal(out.confidence, 0.9876)
  assert.equal(out.risk_score_pct, 98.76)
  assert.equal(out.severity, 'Critical')
  assert.equal(out.attack_type, 'Tautology / Auth Bypass')
  assert.equal(out.detector_id, 'custom-run-1')
  assert.equal(out.model, 'Prod WAF v2')
  assert.equal(out.method, 'POST')
  assert.equal(out.path, '/login')
  assert.equal(out.endpoint, 'POST /login')
  assert.equal(out.query, "' OR 1=1 --")
  assert.equal(out.query_length, 11)
  assert.equal(out.source_ip, '203.0.113.24')
  assert.equal(out.location.country_code, 'US')
  assert.equal(out.location.country_name, 'United States')
  assert.equal(out.location.region, 'California')
  assert.equal(out.location.city, 'San Jose')
  assert.equal(out.location.label, 'San Jose, California, United States')
  assert.equal(out.location.latitude, 37.3382)
  assert.equal(out.location.longitude, -121.8863)
  assert.equal(out.user_agent, 'sqlmap/1.8')
  assert.equal(out.source, 'access_log')
  assert.ok(out.log_line?.includes('POST /login'))
  assert.equal(out.alerted, true)
  assert.equal(out.alert_delivery?.id, 'job-77')
  assert.equal(out.alert_delivery?.channels.length, 2)
})

test('buildJsonExportPayload includes complete summary, metadata, applied_filters when active, and full events', () => {
  const customNames = { 'custom-run-1': 'Prod WAF v2' }
  const payload = buildJsonExportPayload(
    richEvents,
    customNames,
    { verdict: 'Suspicious', from: '2026-12-09T14:00:00Z' },
    new Date('2026-12-09T15:00:00Z'),
  ) as Record<string, any>

  assert.equal(payload.schema_version, 2)
  assert.equal(payload.application, 'SQL-Sniffer')
  assert.equal(payload.timezone, 'Asia/Tehran')
  assert.equal(payload.exported_at_utc, '2026-12-09T15:00:00.000Z')
  assert.equal(payload.applied_filters.verdict, 'Suspicious')
  assert.equal(payload.applied_filters.from_utc, '2026-12-09T14:00:00Z')
  assert.equal(payload.summary.total_records, 2)
  assert.equal(payload.summary.suspicious, 1)
  assert.equal(payload.summary.normal, 1)
  assert.equal(payload.summary.alerted, 1)
  assert.equal(payload.summary.unique_source_ips, 2)
  assert.equal(payload.summary.flagged_source_ips_count, 1)
  assert.equal(payload.summary.models_used.length, 2)
  assert.equal(payload.summary.countries.length, 2)
  assert.equal(payload.summary.sources.length, 2)
  assert.equal(payload.events.length, 2)

  const unfiltered = buildJsonExportPayload(richEvents, customNames, {}) as Record<string, any>
  assert.equal(unfiltered.applied_filters, undefined)
})

test('buildCsvText outputs all 37 columns, preserves headers when empty, and neutralizes formula cells', () => {
  const customNames = { 'custom-run-1': 'Prod WAF v2' }
  const row0 = buildCsvRowObject(richEvents[0], customNames)
  assert.equal(row0.alert_delivery_id, 'job-77')
  assert.equal(row0.alert_email_status, 'sent')
  assert.equal(row0.alert_telegram_status, 'failed')
  assert.equal(row0.alert_telegram_error, 'Chat not found')
  assert.equal(row0.country_name, 'United States')
  assert.equal(row0.latitude, 37.3382)

  const csv = buildCsvText(richEvents, customNames)
  assert.ok(csv.startsWith('\uFEFF'))
  const lines = csv.slice(1).split('\r\n')
  assert.equal(lines.length, 3)
  assert.equal(lines[0], CSV_COLUMNS.join(','))
  assert.ok(lines[2].includes("'=SUM(A1:A2) wireless headphones"))

  const emptyCsv = buildCsvText([])
  assert.equal(emptyCsv, '\uFEFF' + CSV_COLUMNS.join(','))
})

test('classifyRiskSeverity and resolveCountryName handle edge cases cleanly', () => {
  assert.equal(classifyRiskSeverity(0.95), 'Critical')
  assert.equal(classifyRiskSeverity(0.75), 'High')
  assert.equal(classifyRiskSeverity(0.55), 'Moderate')
  assert.equal(classifyRiskSeverity(0.2), 'Safe')
  assert.equal(resolveCountryName('DE'), 'Germany')
  assert.equal(resolveCountryName('LO'), 'Local')
  assert.equal(resolveCountryName('ZZ'), null)
  assert.equal(resolveCountryName(null), null)
})
