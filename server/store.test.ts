import test from 'node:test'
import assert from 'node:assert/strict'
import { MemoryStore } from './store.ts'

test('MemoryStore records, filters, aggregates stats, and resets events', () => {
  const store = new MemoryStore()
  const now = new Date()
  const ts = now.toISOString().replace(/\.\d{3}Z$/, 'Z')

  store.insertEvent({
    ts,
    query: "' OR 1=1 --",
    prediction: 1,
    confidence: 0.99,
    verdict: 'Suspicious',
    attack_type: 'Tautology / Auth Bypass',
    source_ip: '203.0.113.10',
    method: 'GET',
    path: '/login',
    user_agent: 'curl/8.0',
    country: 'US',
    region: null,
    city: null,
    lat: null,
    lon: null,
    source: 'scanner',
    alerted: 1,
    detector: 'default-logistic',
    log_line: '',
  })

  store.insertEvent({
    ts,
    query: 'blue running shoes',
    prediction: 0,
    confidence: 0.03,
    verdict: 'Normal',
    attack_type: null,
    source_ip: '127.0.0.1',
    method: 'GET',
    path: '/search',
    user_agent: 'Mozilla/5.0',
    country: 'Local',
    region: null,
    city: null,
    lat: null,
    lon: null,
    source: 'scanner',
    alerted: 0,
    detector: 'default-logistic',
    log_line: '',
  })

  const stats = store.getStats(now)
  assert.equal(stats.totals.requests, 2)
  assert.equal(stats.totals.attacks, 1)
  assert.equal(stats.totals.normal, 1)
  assert.equal(stats.totals.alerts, 1)
  assert.equal(stats.totals.attack_rate, 50)
  assert.equal(stats.by_type[0].type, 'Tautology / Auth Bypass')
  assert.equal(stats.top_ips[0].ip, '203.0.113.10')

  const suspiciousOnly = store.eventPage(10, 0, { verdict: 'Suspicious' })
  assert.equal(suspiciousOnly.total, 1)
  assert.equal(suspiciousOnly.events[0].attack_type, 'Tautology / Auth Bypass')

  const searched = store.eventPage(10, 0, { search: 'shoes' })
  assert.equal(searched.total, 1)
  assert.equal(searched.events[0].verdict, 'Normal')

  // Snapshot optimistic concurrency check
  const snap = store.readSnapshot()
  const conflict = store.replaceSnapshot(snap.data, 'stale-revision')
  assert.equal(conflict.ok, false)
  const ok = store.replaceSnapshot(snap.data, snap.revision)
  assert.equal(ok.ok, true)

  const cleared = store.clearEvents()
  assert.equal(cleared, 2)
  assert.equal(store.getStats(now).totals.requests, 0)
})
