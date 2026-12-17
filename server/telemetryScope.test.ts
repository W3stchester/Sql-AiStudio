import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createApiApp } from './app.ts'
import { getEventSourceKey, isQueryScanEvent, MemoryStore } from './store.ts'

function formatTehranClock(iso: string): string {
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Tehran',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).format(new Date(iso))
}

describe('Telemetry source keys, 30-min chart buckets, individual delete, and Preferences scope', () => {
  it('MemoryStore emits 49 30-min buckets aligned for inset labels, deletes single events, and filters by source', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqlsniffer-scope-store-'))
    const dbPath = join(dir, 'test.db')
    const store = new MemoryStore({ dbPath })
    try {
      // 07:35:20Z === 11:05:20 Asia/Tehran
      const now = new Date('2026-12-17T07:35:20Z')
      const qEv = store.insertEvent({
        ts: '2026-12-17T07:31:00Z',
        query: "' OR 1=1 --",
        prediction: 1,
        confidence: 0.99,
        verdict: 'Suspicious',
        attack_type: 'Tautology / Auth Bypass',
        source_ip: '203.0.113.10',
        method: 'POST',
        path: '/scan',
        user_agent: 'Agent',
        country: 'US',
        region: null,
        city: null,
        lat: null,
        lon: null,
        source: 'scanner',
        alerted: 1,
        detector: 'default-logistic',
        log_line: null,
      })
      const nginxEv = store.insertEvent({
        ts: '2026-12-17T07:05:00Z',
        query: 'UNION SELECT password',
        prediction: 1,
        confidence: 0.96,
        verdict: 'Suspicious',
        attack_type: 'Union-based',
        source_ip: '198.51.100.20',
        method: 'GET',
        path: '/items',
        user_agent: 'Agent',
        country: 'DE',
        region: null,
        city: null,
        lat: null,
        lon: null,
        source: 'monitor',
        log_source: 'Nginx Access Log',
        log_path: '/var/log/nginx/access.log',
        alerted: 0,
        detector: 'default-logistic',
        log_line: 'GET /items',
      })
      const apacheEv = store.insertEvent({
        ts: '2026-12-17T06:45:00Z',
        query: 'wireless mouse',
        prediction: 0,
        confidence: 0.02,
        verdict: 'Normal',
        attack_type: null,
        source_ip: '192.0.2.30',
        method: 'GET',
        path: '/search',
        user_agent: 'Mozilla/5.0',
        country: 'FR',
        region: null,
        city: null,
        lat: null,
        lon: null,
        source: 'monitor',
        log_source: 'Apache Access Log',
        log_path: '/var/log/apache2/access.log',
        alerted: 0,
        detector: 'default-logistic',
        log_line: 'GET /search',
      })

      assert.equal(getEventSourceKey(qEv), 'query_scan')
      assert.equal(getEventSourceKey(nginxEv), 'log:/var/log/nginx/access.log')
      assert.equal(getEventSourceKey(apacheEv), 'log:/var/log/apache2/access.log')
      assert.equal(isQueryScanEvent(qEv), true)
      assert.equal(isQueryScanEvent(nginxEv), false)
      assert.equal(isQueryScanEvent(apacheEv), false)

      // Timeseries geometry: 49 buckets at 30m intervals.
      // First point = 11:00, second point = 11:30, 2nd-to-last = 10:30, last = 11:00 Tehran.
      const statsAll = store.getStats(now)
      assert.equal(statsAll.timeseries.length, 49)
      assert.equal(formatTehranClock(statsAll.timeseries[0].bucket), '11:00')
      assert.equal(formatTehranClock(statsAll.timeseries[1].bucket), '11:30')
      assert.equal(formatTehranClock(statsAll.timeseries[47].bucket), '10:30')
      assert.equal(formatTehranClock(statsAll.timeseries[48].bucket), '11:00')
      assert.equal(statsAll.totals.requests, 3)
      assert.equal(statsAll.totals.attacks, 2)
      assert.equal(statsAll.last_24h.attacks, 2)

      // Source-scoped stats
      const statsQueryOnly = store.getStats(now, ['query_scan'])
      assert.equal(statsQueryOnly.totals.requests, 1)
      assert.equal(statsQueryOnly.totals.attacks, 1)
      assert.equal(statsQueryOnly.by_type[0].type, 'Tautology / Auth Bypass')

      // Event filtering by multiple sources
      const multi = store.eventPage(10, 0, {
        sources: ['query_scan', 'log:/var/log/apache2/access.log'],
      })
      assert.equal(multi.total, 2)
      assert.deepEqual(
        multi.events.map((e) => e.id).sort(),
        [qEv.id, apacheEv.id].sort(),
      )

      // Clear-history filter counts and deletes by source
      assert.equal(store.countEventsByFilter({ sources: ['log:/var/log/apache2/access.log'] }), 1)
      assert.equal(store.countEventsByFilter({ sources: ['query_scan', 'log:/var/log/apache2/access.log'] }), 2)

      // Delete single event and verify persistence across reload
      assert.equal(store.deleteEventById(nginxEv.id), true)
      assert.equal(store.deleteEventById(nginxEv.id), false)
      assert.equal(store.getEventById(nginxEv.id), null)
      assert.equal(store.deleteEventsByFilter({ sources: ['log:/var/log/apache2/access.log'] }), 1)
      assert.equal(store.allEvents().length, 1)
      assert.equal(store.allEvents()[0].id, qEv.id)
      store.close()

      const reloaded = new MemoryStore({ dbPath })
      try {
        assert.equal(reloaded.getEventById(nginxEv.id), null)
        assert.equal(reloaded.getEventById(apacheEv.id), null)
        assert.equal(reloaded.allEvents().length, 1)
      } finally {
        reloaded.close()
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('enforces auth & scopes /api/stats, /api/events, DELETE /api/events/:id, and /api/preferences/telemetry-scope', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqlsniffer-scope-api-'))
    const authPath = join(dir, 'auth.json')
    const dbPath = join(dir, 'sqlsniffer.db')
    const { app, store, auth, stopMonitors } = createApiApp({
      authFilePath: authPath,
      dbPath,
      backupBaseDir: dir,
    })

    const server = createServer(app)
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
    const port = (server.address() as AddressInfo).port
    const base = `http://127.0.0.1:${port}`

    try {
      const boot = auth.bootstrap('rootadmin', 'StrongPass!12345')
      auth.claimSuperadmin(boot.user.id, boot.superadminToken)
      const adminSession = auth.createSession(boot.user.id)
      const viewer = auth.createUser('viewer1', 'ViewerPass!12345')
      const viewerSession = auth.createSession(viewer.id)

      const qEv = store.insertEvent({
        ts: '2026-12-17T07:31:00Z',
        query: "' OR 1=1 --",
        prediction: 1,
        confidence: 0.99,
        verdict: 'Suspicious',
        attack_type: 'Tautology / Auth Bypass',
        source_ip: '203.0.113.10',
        method: 'POST',
        path: '/scan',
        user_agent: 'Agent',
        country: 'US',
        region: null,
        city: null,
        lat: null,
        lon: null,
        source: 'scanner',
        alerted: 1,
        detector: 'default-logistic',
        log_line: null,
      })
      const logEv = store.insertEvent({
        ts: '2026-12-17T07:32:00Z',
        query: 'UNION SELECT version()',
        prediction: 1,
        confidence: 0.95,
        verdict: 'Suspicious',
        attack_type: 'Union-based',
        source_ip: '198.51.100.44',
        method: 'GET',
        path: '/catalog',
        user_agent: 'Agent',
        country: 'DE',
        region: null,
        city: null,
        lat: null,
        lon: null,
        source: 'monitor',
        log_source: 'Nginx Access',
        log_path: '/var/log/nginx/access.log',
        alerted: 0,
        detector: 'default-logistic',
        log_line: 'GET /catalog',
      })
      assert.ok(viewer.username)

      const adminHeaders = { Authorization: `Bearer ${adminSession.token}` }
      const viewerHeaders = { Authorization: `Bearer ${viewerSession.token}` }

      // Viewer cannot mutate telemetry scope or delete single events
      const forbiddenPut = await fetch(`${base}/api/preferences/telemetry-scope`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', ...viewerHeaders },
        body: JSON.stringify({ scope: ['query_scan'] }),
      })
      assert.equal(forbiddenPut.status, 403)

      const forbiddenDel = await fetch(`${base}/api/events/${qEv.id}`, {
        method: 'DELETE',
        headers: viewerHeaders,
      })
      assert.equal(forbiddenDel.status, 403)

      // Validation rejects empty array or invalid event id
      const badScope = await fetch(`${base}/api/preferences/telemetry-scope`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', ...adminHeaders },
        body: JSON.stringify({ scope: [] }),
      })
      assert.equal(badScope.status, 400)

      const badId = await fetch(`${base}/api/events/not-an-id`, {
        method: 'DELETE',
        headers: adminHeaders,
      })
      assert.equal(badId.status, 400)

      // Filter events by ?source=log:/var/log/nginx/access.log
      const filteredRes = await fetch(
        `${base}/api/events?source=${encodeURIComponent('log:/var/log/nginx/access.log')}`,
        { headers: viewerHeaders },
      )
      assert.equal(filteredRes.status, 200)
      const filteredJson = (await filteredRes.json()) as { total: number; events: Array<{ id: number }> }
      assert.equal(filteredJson.total, 1)
      assert.equal(filteredJson.events[0].id, logEv.id)

      // Restrict Preferences telemetry scope to query_scan only
      const scopeSaveRes = await fetch(`${base}/api/preferences/telemetry-scope`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', ...adminHeaders },
        body: JSON.stringify({ scope: ['query_scan'] }),
      })
      assert.equal(scopeSaveRes.status, 200)

      // Both /api/stats (Dashboard/Threat Response) and /api/events respect global scope
      const scopedStats = (await (await fetch(`${base}/api/stats`, { headers: viewerHeaders })).json()) as {
        totals: { requests: number; attacks: number }
      }
      assert.equal(scopedStats.totals.requests, 1)
      assert.equal(scopedStats.totals.attacks, 1)

      const scopedEvents = (await (await fetch(`${base}/api/events`, { headers: viewerHeaders })).json()) as {
        total: number
        events: Array<{ id: number }>
      }
      assert.equal(scopedEvents.total, 1)
      assert.equal(scopedEvents.events[0].id, qEv.id)

      // Requesting a source outside global scope yields 0 results rather than leaking out-of-scope events
      const outOfScopeRes = (await (
        await fetch(`${base}/api/events?source=${encodeURIComponent('log:/var/log/nginx/access.log')}`, {
          headers: viewerHeaders,
        })
      ).json()) as { total: number }
      assert.equal(outOfScopeRes.total, 0)

      // Restore All sources (null)
      const restoreScopeRes = await fetch(`${base}/api/preferences/telemetry-scope`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', ...adminHeaders },
        body: JSON.stringify({ scope: null }),
      })
      assert.equal(restoreScopeRes.status, 200)

      const sourcesMeta = (await (await fetch(`${base}/api/telemetry-sources`, { headers: viewerHeaders })).json()) as {
        scope: string[] | null
        scoped_sources: Array<{ id: string }>
      }
      assert.equal(sourcesMeta.scope, null)
      assert.equal(sourcesMeta.scoped_sources.some((s) => s.id === 'query_scan'), true)
      assert.equal(sourcesMeta.scoped_sources.some((s) => s.id === 'log:/var/log/nginx/access.log'), true)

      // Log-source events MUST NOT be deletable individually (403)
      const forbiddenLogDel = await fetch(`${base}/api/events/${logEv.id}`, {
        method: 'DELETE',
        headers: adminHeaders,
      })
      assert.equal(forbiddenLogDel.status, 403)
      assert.ok(store.getEventById(logEv.id))

      // Query Scan events CAN be deleted individually by Superadmin
      const delRes = await fetch(`${base}/api/events/${qEv.id}`, {
        method: 'DELETE',
        headers: adminHeaders,
      })
      assert.equal(delRes.status, 200)

      const afterDelStats = (await (await fetch(`${base}/api/stats`, { headers: viewerHeaders })).json()) as {
        totals: { requests: number }
      }
      assert.equal(afterDelStats.totals.requests, 1)

      const delMissingRes = await fetch(`${base}/api/events/${qEv.id}`, {
        method: 'DELETE',
        headers: adminHeaders,
      })
      assert.equal(delMissingRes.status, 404)

      // Clear History source filter: preview and delete only log events from nginx access log
      const qEv2 = store.insertEvent({
        ts: '2026-12-17T07:33:00Z',
        query: 'SELECT 1',
        prediction: 0,
        confidence: 0.01,
        verdict: 'Normal',
        attack_type: null,
        source_ip: '203.0.113.11',
        method: 'POST',
        path: '/scan',
        user_agent: 'Agent',
        country: 'US',
        region: null,
        city: null,
        lat: null,
        lon: null,
        source: 'scanner',
        alerted: 0,
        detector: 'default-logistic',
        log_line: null,
      })

      const badClearPreview = await fetch(`${base}/api/preferences/clear/preview`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...adminHeaders },
        body: JSON.stringify({
          clearAll: false,
          events: { enabled: true, filter: { sources: ['bad\nkey'] } },
        }),
      })
      assert.equal(badClearPreview.status, 400)

      const clearPreviewRes = await fetch(`${base}/api/preferences/clear/preview`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...adminHeaders },
        body: JSON.stringify({
          clearAll: false,
          events: {
            enabled: true,
            filter: { verdict: 'all', alerted: 'all', sources: ['log:/var/log/nginx/access.log'] },
          },
        }),
      })
      assert.equal(clearPreviewRes.status, 200)
      const clearPreviewJson = (await clearPreviewRes.json()) as {
        items: Array<{ category: string; count: number; filterSummary: string }>
      }
      assert.equal(clearPreviewJson.items[0].category, 'events')
      assert.equal(clearPreviewJson.items[0].count, 1)
      assert.match(clearPreviewJson.items[0].filterSummary, /Sources:.*access\.log/)

      const clearExecRes = await fetch(`${base}/api/preferences/clear`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...adminHeaders },
        body: JSON.stringify({
          clearAll: false,
          events: {
            enabled: true,
            filter: { verdict: 'all', alerted: 'all', sources: ['log:/var/log/nginx/access.log'] },
          },
        }),
      })
      assert.equal(clearExecRes.status, 200)
      const clearExecJson = (await clearExecRes.json()) as { cleared: { events: number } }
      assert.equal(clearExecJson.cleared.events, 1)
      assert.equal(store.getEventById(logEv.id), null)
      assert.ok(store.getEventById(qEv2.id))

      // Minimum risk score filter on GET /api/events
      const qEvHigh = store.insertEvent({
        ts: '2026-12-17T07:34:00Z',
        query: "' OR 1=1 --",
        prediction: 1,
        confidence: 0.88,
        verdict: 'Suspicious',
        attack_type: 'Tautology / Auth Bypass',
        source_ip: '203.0.113.12',
        method: 'POST',
        path: '/login',
        user_agent: 'Agent',
        country: 'US',
        region: null,
        city: null,
        lat: null,
        lon: null,
        source: 'scanner',
        alerted: 0,
        detector: 'default-logistic',
        log_line: null,
      })

      const badMinRisk = await fetch(`${base}/api/events?min_risk=150`, { headers: viewerHeaders })
      assert.equal(badMinRisk.status, 400)
      const badMinRiskAlpha = await fetch(`${base}/api/events?min_risk=abc`, { headers: viewerHeaders })
      assert.equal(badMinRiskAlpha.status, 400)

      const highRiskEvents = (await (
        await fetch(`${base}/api/events?verdict=Suspicious&min_risk=75`, { headers: viewerHeaders })
      ).json()) as { total: number; events: Array<{ id: number }> }
      assert.equal(highRiskEvents.total, 1)
      assert.equal(highRiskEvents.events[0].id, qEvHigh.id)

      // Per-channel notification rules API rejects mutations when channel is disabled, persists when enabled
      const disabledAlertPut = await fetch(`${base}/api/notifications/email/alerts`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', ...adminHeaders },
        body: JSON.stringify({ alert_min_risk: 75, alert_sources: ['query_scan'] }),
      })
      assert.equal(disabledAlertPut.status, 400)

      store.setSetting('notifications', {
        alert_min_risk: 50,
        email: {
          enabled: true,
          alert_enabled: true,
          host: 'smtp.example.com',
          port: 587,
          tls: 'starttls',
          username: 'alerts@example.com',
          password: 'secret',
          sender: 'alerts@example.com',
          recipient: 'sec@example.com',
          recipients: ['sec@example.com', 'noc@example.com'],
        },
        telegram: { enabled: false, alert_enabled: false, token: '', chat_id: '', chat_ids: [], recipients: [] },
      })

      const enabledAlertPut = await fetch(`${base}/api/notifications/email/alerts`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', ...adminHeaders },
        body: JSON.stringify({
          alert_enabled: true,
          alert_recipients: ['noc@example.com'],
          alert_sources: ['query_scan'],
          alert_min_risk: 82,
        }),
      })
      assert.equal(enabledAlertPut.status, 200)
      const alertJson = (await enabledAlertPut.json()) as {
        email: { alert_min_risk: number; alert_sources: string[] | null; alert_recipients: string[] | null }
      }
      assert.equal(alertJson.email.alert_min_risk, 82)
      assert.deepEqual(alertJson.email.alert_sources, ['query_scan'])
      assert.deepEqual(alertJson.email.alert_recipients, ['noc@example.com'])
    } finally {
      stopMonitors()
      await new Promise<void>((resolve) => server.close(() => resolve()))
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

