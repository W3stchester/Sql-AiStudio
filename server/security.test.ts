import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { formatAccessLog } from './accesslog.ts'
import { createApiApp } from './app.ts'
import { executeBackup, getBackupConfig, getBackupHistory, validateBackupConfigUpdate } from './backups.ts'
import { isPrivateOrLocal } from './geoip.ts'
import { assertSafeLogPath, discoverLogSources, validateCustomLogPath } from './logDiscovery.ts'
import { formatAlertEmail, formatExportEmail, resolveModelLabel } from './messageTemplates.ts'
import { readCsvBuffer, trainModel, validateModel } from './ml.ts'
import { assertSafeSmtpHost, defaultChannels, startTelegramCallbackListener, validateChannelUpdate } from './notifications.ts'
import { MemoryStore } from './store.ts'
import { streamCsvFile, TrainingJobManager } from './trainingJobs.ts'

function writeSampleCsv(filePath: string, rowCount = 40): void {
  const lines = ['Query,Label']
  for (let i = 0; i < rowCount; i++) {
    if (i % 2 === 0) {
      lines.push(`"SELECT name FROM users WHERE id = ${i}",0`)
    } else {
      lines.push(`"1' OR '1'='1' UNION SELECT password FROM admin -- ${i}",1`)
    }
  }
  writeFileSync(filePath, lines.join('\n') + '\n', 'utf8')
}

async function waitForJob(
  manager: TrainingJobManager,
  id: string,
  timeoutMs = 15_000,
): Promise<ReturnType<TrainingJobManager['getJob']>> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const view = manager.getJob(id)
    if (!view || view.status === 'completed' || view.status === 'failed') {
      return view
    }
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  throw new Error(`Timed out waiting for training job ${id}`)
}

describe('Security hardening — log sanitization & IP classification', () => {
  it('sanitizes CRLF, control chars, and embedded quotes in formatAccessLog', () => {
    const line = formatAccessLog(
      '203.0.113.5\r\n127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] "GET /forged HTTP/1.1" 200 1 "-" "-"',
      'GET\nPOST',
      '/search?q=1\r\nforged',
      200,
      128,
      'BadAgent"\r\nX-Injected',
      'https://example.com/"injected\r\nline',
    )

    const trimmed = line.replace(/\n$/, '')
    assert.equal(trimmed.includes('\r'), false, 'Formatted access log must not contain CR')
    assert.equal(trimmed.includes('\n'), false, 'Formatted access log must not contain embedded LF')
    assert.equal(line.endsWith('\n'), true, 'Access log entry ends with a single newline')
    assert.equal(trimmed.includes('/forged'), false, 'Forged log tokens must not appear in output')
    assert.ok(trimmed.startsWith('- - - ['), 'Malformed IP with injected newline falls back to -')

    const cleanLine = formatAccessLog('203.0.113.5', 'GET', '/search?q="1"', 200, 128, 'UA"evil', 'ref"evil')
    assert.ok(cleanLine.startsWith('203.0.113.5 - - ['))
    assert.equal(cleanLine.includes('/search?q=%221%22'), true)
    assert.equal(cleanLine.includes('UA\'evil'), true)
  })

  it('classifies CGNAT and IPv6 unspecified addresses as private/local', () => {
    assert.equal(isPrivateOrLocal('::'), true)
    assert.equal(isPrivateOrLocal('100.64.0.1'), true)
    assert.equal(isPrivateOrLocal('100.127.255.254'), true)
    assert.equal(isPrivateOrLocal('100.128.0.1'), false)
    assert.equal(isPrivateOrLocal('8.8.8.8'), false)
  })
})

describe('Security hardening — symlink & restricted path defense', () => {
  it('rejects symlinks pointing to blocked sensitive system files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-sec-symlink-'))
    try {
      const evilLink = join(dir, 'access.log')
      symlinkSync('/etc/passwd', evilLink)

      assert.throws(() => assertSafeLogPath(evilLink), /sensitive system or secret files/i)
      assert.throws(() => validateCustomLogPath(evilLink), /sensitive system or secret files/i)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('rejects symlinks pointing to .env credential files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-sec-env-'))
    try {
      const secretFile = join(dir, '.env')
      writeFileSync(secretFile, 'SECRET=topsecret\n', 'utf8')
      const linkToSecret = join(dir, 'nginx-access.log')
      symlinkSync(secretFile, linkToSecret)

      assert.throws(() => assertSafeLogPath(linkToSecret), /sensitive system or secret files/i)
      assert.throws(() => validateCustomLogPath(linkToSecret), /sensitive system or secret files/i)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('Security hardening — Express API headers, CSRF origin checks & admin token', () => {
  it('enforces security headers, blocks cross-site mutations/admin reads, and validates SQL_SNIFFER_ADMIN_TOKEN', async () => {
    const prevToken = process.env.SQL_SNIFFER_ADMIN_TOKEN
    const authDir = mkdtempSync(join(tmpdir(), 'sqli-sec-auth1-'))
    const store = new MemoryStore({ maxEvents: 100 })
    const { app, auth, stopMonitors } = createApiApp({ store, authFilePath: join(authDir, 'auth.json') })
    const { user: secAdmin, superadminToken: secSuperToken } = auth.bootstrap('secadmin', 'SecAdminPass123!')
    auth.claimSuperadmin(secAdmin.id, secSuperToken)
    const secSession = auth.createSession(secAdmin.id)
    const server: Server = createServer(app)

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as AddressInfo
    const base = `http://127.0.0.1:${port}`

    try {
      // 1. Security headers check (and no X-Frame-Options so iframe preview works)
      delete process.env.SQL_SNIFFER_ADMIN_TOKEN
      const healthRes = await fetch(`${base}/api/health`)
      assert.equal(healthRes.status, 200)
      assert.equal(healthRes.headers.get('x-powered-by'), null)
      assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff')
      assert.equal(healthRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin')
      assert.ok(healthRes.headers.get('permissions-policy')?.includes('camera=()'))
      assert.equal(healthRes.headers.get('x-frame-options'), null)

      // 2. Cross-site origin / Sec-Fetch-Site must be blocked on admin routes
      const csrfReset = await fetch(`${base}/api/reset`, {
        method: 'POST',
        headers: {
          Origin: 'https://evil.example',
          'Sec-Fetch-Site': 'cross-site',
        },
      })
      assert.equal(csrfReset.status, 403)

      const csrfNotifications = await fetch(`${base}/api/notifications`, {
        headers: { Origin: 'https://evil.example' },
      })
      assert.equal(csrfNotifications.status, 403)

      const csrfBackups = await fetch(`${base}/api/backups`, {
        headers: { 'Sec-Fetch-Site': 'cross-site' },
      })
      assert.equal(csrfBackups.status, 403)

      const csrfModelActive = await fetch(`${base}/api/model-lab/active`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
        },
        body: JSON.stringify({ id: 'default-logistic' }),
      })
      assert.equal(csrfModelActive.status, 403)

      const csrfModelDelete = await fetch(`${base}/api/model-lab/runs/nonexistent`, {
        method: 'DELETE',
        headers: { Origin: 'https://evil.example' },
      })
      assert.equal(csrfModelDelete.status, 403)

      // 3. When SQL_SNIFFER_ADMIN_TOKEN is configured, missing/wrong token returns 403, valid token succeeds
      process.env.SQL_SNIFFER_ADMIN_TOKEN = 'super-secret-admin-token-42'

      const unauthReset = await fetch(`${base}/api/reset`, { method: 'POST' })
      assert.equal(unauthReset.status, 403)

      const wrongTokenReset = await fetch(`${base}/api/reset`, {
        method: 'POST',
        headers: { 'X-Sniffer-Admin': 'wrong-token' },
      })
      assert.equal(wrongTokenReset.status, 403)

      const authReset = await fetch(`${base}/api/reset`, {
        method: 'POST',
        headers: { 'X-Sniffer-Admin': 'super-secret-admin-token-42' },
      })
      assert.equal(authReset.status, 200)

      const unauthBackups = await fetch(`${base}/api/backups`)
      assert.equal(unauthBackups.status, 403)

      const authBackups = await fetch(`${base}/api/backups`, {
        headers: { 'X-Sniffer-Admin': 'super-secret-admin-token-42' },
      })
      assert.equal(authBackups.status, 200)

      // 4. POST /api/scan sanitizes invalid IP, invalid method, and CRLF payloads
      delete process.env.SQL_SNIFFER_ADMIN_TOKEN
      const scanRes = await fetch(`${base}/api/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${secSession.token}`,
        },
        body: JSON.stringify({
          query: "1' OR '1'='1",
          source_ip: 'not-an-ip\r\nforged',
          method: 'GET\r\nINJECT',
          user_agent: 'Scanner\r\nFakeHeader: 1',
          source: 'inline\r\nspoof',
        }),
      })
      assert.equal(scanRes.status, 200)
      const { events } = store.eventPage(10, 0)
      assert.ok(events.length >= 1)
      const latest = events[0]
      assert.equal(latest.source_ip, '127.0.0.1', 'Invalid IP must fall back to request IP')
      assert.equal(latest.method, 'GET', 'Invalid HTTP method must fall back to GET')
      assert.equal((latest.user_agent || '').includes('\r'), false)
      assert.equal((latest.user_agent || '').includes('\n'), false)
      assert.equal((latest.source || '').includes('\r'), false)
    } finally {
      if (prevToken === undefined) {
        delete process.env.SQL_SNIFFER_ADMIN_TOKEN
      } else {
        process.env.SQL_SNIFFER_ADMIN_TOKEN = prevToken
      }
      stopMonitors()
      await new Promise<void>((resolve) => server.close(() => resolve()))
      rmSync(authDir, { recursive: true, force: true })
    }
  })
})

describe('Reliability — store ring buffer, CSV field cap, training FIFO queue & backup serialization', () => {
  it('caps MemoryStore events at maxEvents by evicting oldest records first', () => {
    const store = new MemoryStore({ maxEvents: 5 })
    for (let i = 1; i <= 8; i++) {
      store.insertEvent({
        ts: `2026-01-01T00:00:0${i}Z`,
        source_ip: `198.51.100.${i}`,
        country: 'US',
        region: null,
        city: 'Test',
        lat: null,
        lon: null,
        method: 'GET',
        path: `/item/${i}`,
        query: `SELECT ${i}`,
        prediction: 0,
        verdict: 'Normal',
        confidence: 0.99,
        attack_type: null,
        user_agent: 'TestAgent',
        source: 'unit-test',
        detector: 'default-logistic',
        log_line: null,
        alerted: 0,
      })
    }
    const { events: stored, total } = store.eventPage(20, 0)
    assert.equal(total, 5)
    assert.equal(stored.length, 5)
    assert.equal(stored[0].path, '/item/8')
    assert.equal(stored[stored.length - 1].path, '/item/4')
  })

  it('rejects oversized single CSV fields to prevent memory exhaustion', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-csv-cap-'))
    try {
      const hugeCsv = join(dir, 'huge-field.csv')
      writeFileSync(hugeCsv, `Query,Label\n"${'A'.repeat(70_000)}",1\n`, 'utf8')
      await assert.rejects(() => streamCsvFile(hugeCsv), /exceeds maximum safe length/i)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('enforces bounded FIFO concurrency queue on TrainingJobManager and populates result metadata', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-train-queue-'))
    const manager = new TrainingJobManager({ maxConcurrent: 1, maxPending: 1 })
    const store = new MemoryStore()
    try {
      const f1 = join(dir, 'd1.csv')
      const f2 = join(dir, 'd2.csv')
      const f3 = join(dir, 'd3.csv')
      writeSampleCsv(f1, 60)
      writeSampleCsv(f2, 60)
      writeSampleCsv(f3, 60)

      const job1 = manager.startJob(store, {
        mode: 'browser',
        name: 'Queue Test 1',
        algorithm: 'logistic',
        file: 'd1.csv',
        tempPath: f1,
        percent: 80,
        strategy: 'random',
        seed: 42,
      })
      const job2 = manager.startJob(store, {
        mode: 'browser',
        name: 'Queue Test 2',
        algorithm: 'logistic',
        file: 'd2.csv',
        tempPath: f2,
        percent: 80,
        strategy: 'random',
        seed: 43,
      })

      assert.equal(job1.status, 'running')
      assert.equal(job2.status, 'queued')

      assert.throws(
        () =>
          manager.startJob(store, {
            mode: 'browser',
            name: 'Queue Test 3',
            algorithm: 'logistic',
            file: 'd3.csv',
            tempPath: f3,
            percent: 80,
            strategy: 'random',
            seed: 44,
          }),
        /Training queue is full/i,
      )

      const [done1, done2] = await Promise.all([
        waitForJob(manager, job1.id),
        waitForJob(manager, job2.id),
      ])

      assert.ok(done1)
      assert.ok(done2)
      assert.equal(done1.status, 'completed')
      assert.equal(done2.status, 'completed')
      assert.equal(done1.rows_parsed, 60)
      assert.equal(done1.has_result, true)
      assert.equal(done1.run_id, job1.id)
      assert.equal(done2.rows_parsed, 60)
      assert.equal(done2.has_result, true)

      const portable1 = manager.takeBrowserResult(job1.id)
      const portable2 = manager.takeBrowserResult(job2.id)
      assert.ok(portable1?.model)
      assert.ok(portable2?.model)
    } finally {
      manager.cancelAll()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('serializes concurrent executeBackup calls so history entries are never lost or raced', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-backup-serial-'))
    const store = new MemoryStore()
    store.insertEvent({
      ts: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      source_ip: '198.51.100.10',
      country: 'US',
      region: 'VA',
      city: 'Ashburn',
      lat: 39.04,
      lon: -77.49,
      method: 'GET',
      path: '/login?u=admin',
      query: "' OR 1=1 --",
      prediction: 1,
      verdict: 'Suspicious',
      confidence: 0.96,
      attack_type: 'Tautology',
      user_agent: 'UnitTest',
      source: 'unit-test',
      detector: 'default-logistic',
      log_line: null,
      alerted: 0,
    })

    try {
      const [r1, r2] = await Promise.all([
        executeBackup(store, dir, { trigger: 'manual' }),
        executeBackup(store, dir, { trigger: 'manual' }),
      ])
      assert.notEqual(r1.id, r2.id)
      assert.equal(r1.status, 'completed')
      assert.equal(r2.status, 'completed')

      const history = getBackupHistory(store)
      const ids = new Set(history.map((item) => item.id))
      assert.equal(ids.has(r1.id), true)
      assert.equal(ids.has(r2.id), true)
      assert.equal(history.length, 2)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('Security hardening Round 2 — SMTP SSRF, status origin guards, JSON errors & snapshot hygiene', () => {
  it('blocks cloud metadata, link-local, loopback, and private RFC1918 SMTP hosts by default', () => {
    const prevAllow = process.env.ALLOW_PRIVATE_SMTP
    delete process.env.ALLOW_PRIVATE_SMTP
    try {
      const saved = defaultChannels().email
      for (const badHost of ['169.254.169.254', 'metadata.google.internal', 'localhost', '127.0.0.1', '10.0.0.1', '192.168.1.5']) {
        assert.throws(() => assertSafeSmtpHost(badHost), /restricted|blocked/i, `Expected ${badHost} to be rejected`)
        assert.throws(
          () =>
            validateChannelUpdate(
              'email',
              {
                enabled: false,
                host: badHost,
                port: 587,
                tls: 'starttls',
                username: 'ops@example.com',
                sender: 'ops@example.com',
                recipients: ['soc@example.com'],
              },
              saved,
            ),
          /restricted|blocked/i,
        )
      }
      // Public SMTP host is allowed
      assert.doesNotThrow(() => assertSafeSmtpHost('smtp.gmail.com'))

      // ALLOW_PRIVATE_SMTP=true permits private relays, but STILL blocks cloud metadata
      process.env.ALLOW_PRIVATE_SMTP = 'true'
      assert.doesNotThrow(() => assertSafeSmtpHost('10.0.0.25'))
      assert.throws(() => assertSafeSmtpHost('169.254.169.254'), /restricted/i)
      assert.throws(() => assertSafeSmtpHost('metadata.google.internal'), /restricted/i)
    } finally {
      if (prevAllow === undefined) delete process.env.ALLOW_PRIVATE_SMTP
      else process.env.ALLOW_PRIVATE_SMTP = prevAllow
    }
  })

  it('enforces same-origin on status endpoints, hides stack traces on malformed JSON, and strips injected snapshot fields', async () => {
    const prevToken = process.env.SQL_SNIFFER_ADMIN_TOKEN
    delete process.env.SQL_SNIFFER_ADMIN_TOKEN
    const authDir = mkdtempSync(join(tmpdir(), 'sqli-sec-auth2-'))
    const store = new MemoryStore({ maxEvents: 100 })
    const { app, auth, stopMonitors } = createApiApp({ store, authFilePath: join(authDir, 'auth.json') })
    const { user: secAdmin, superadminToken: secSuperToken } = auth.bootstrap('secadmin2', 'SecAdminPass123!')
    auth.claimSuperadmin(secAdmin.id, secSuperToken)
    const secSession = auth.createSession(secAdmin.id)
    const server: Server = createServer(app)

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as AddressInfo
    const base = `http://127.0.0.1:${port}`

    try {
      // Cross-site probes on alert delivery & model training job status must return 403
      const crossAlert = await fetch(`${base}/api/alerts/${'a'.repeat(32)}`, {
        headers: { Origin: 'https://evil.example', 'Sec-Fetch-Site': 'cross-site' },
      })
      assert.equal(crossAlert.status, 403)

      const crossJobs = await fetch(`${base}/api/model-lab/jobs`, {
        headers: { Origin: 'https://evil.example' },
      })
      assert.equal(crossJobs.status, 403)

      // Malformed JSON returns clean JSON 400 with zero HTML or stack trace leakage
      const badJsonRes = await fetch(`${base}/api/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${secSession.token}`,
        },
        body: '{"query": broken',
      })
      assert.equal(badJsonRes.status, 400)
      assert.ok(badJsonRes.headers.get('content-type')?.includes('application/json'))
      const badJsonBody = await badJsonRes.text()
      assert.equal(badJsonBody.includes('SyntaxError'), false)
      assert.equal(badJsonBody.includes('at '), false)
      assert.equal(JSON.parse(badJsonBody).error, 'Malformed JSON request body.')

      // Backup restore strips unexpected properties from StoredEvent entries
      const backupBundle = {
        schema: 'sql-sniffer-backup-v2',
        app_version: '2.0.0',
        created_at: '2026-01-01T00:00:00Z',
        categories: ['events'],
        events: [
          {
            id: 1,
            record_key: 'rec-clean-1',
            ts: '2026-01-01T00:00:00Z',
            query: 'SELECT 1',
            prediction: 0,
            confidence: 0.99,
            verdict: 'Normal',
            attack_type: null,
            source_ip: '198.51.100.1',
            method: 'GET',
            path: '/ok',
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
            injectedAdminFlag: true,
          },
        ],
      }
      const form = new FormData()
      form.append('backup', new Blob([JSON.stringify(backupBundle)], { type: 'application/json' }), 'backup.json')
      const inspectRes = await fetch(`${base}/api/preferences/backup/inspect`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${secSession.token}` },
        body: form,
      })
      assert.equal(inspectRes.status, 200)
      const inspectBody = (await inspectRes.json()) as { restore_id: string }
      const applyRes = await fetch(`${base}/api/preferences/backup/apply`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${secSession.token}`,
        },
        body: JSON.stringify({ restore_id: inspectBody.restore_id, mode: 'simple', simplePreference: 'backup' }),
      })
      assert.equal(applyRes.status, 200)
      const storedEv = store.eventPage(10, 0).events[0] as unknown as Record<string, unknown>
      assert.equal(storedEv.record_key, 'rec-clean-1')
      assert.equal('injectedAdminFlag' in storedEv, false)

      // Telegram callback listener stops cleanly without hanging timers
      const stopListener = startTelegramCallbackListener(store)
      stopListener()
    } finally {
      if (prevToken !== undefined) process.env.SQL_SNIFFER_ADMIN_TOKEN = prevToken
      stopMonitors()
      await new Promise<void>((resolve) => server.close(() => resolve()))
      rmSync(authDir, { recursive: true, force: true })
    }
  })
})

describe('Security hardening — ML prototype guards, header injection, CSV caps & log discovery', () => {
  it('blocks prototype-chain algorithm/label bypasses and strips extra fields in validateModel', () => {
    assert.throws(
      () => validateModel({ kind: 'constructor', features: 64, weights: [0], intercept: 0 }),
      /Invalid trained model/i,
    )
    assert.throws(
      () => validateModel([] as unknown),
      /Invalid trained model/i,
    )
    assert.throws(
      () => trainModel('toString', [['SELECT 1', 0]]),
      /Choose a supported model/i,
    )
    assert.throws(
      () => readCsvBuffer(Buffer.from('Query,Label\n"SELECT 1",constructor\n', 'utf8')),
      /binary label/i,
    )

    const cleaned = validateModel({
      version: 1,
      kind: 'forest',
      trees: [[[0.75]]],
      injectedKey: 'should-not-persist',
    }) as unknown as Record<string, unknown>
    assert.equal(cleaned.kind, 'forest')
    assert.equal('injectedKey' in cleaned, false)
  })

  it('rejects CSV files with excessive column counts in streamCsvFile', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqlsniffer-csv-cols-'))
    const wideCsv = join(dir, 'wide.csv')
    try {
      const headers = Array.from({ length: 140 }, (_, i) => `c${i}`).join(',')
      writeFileSync(wideCsv, `${headers}\n${Array.from({ length: 140 }, () => '1').join(',')}\n`, 'utf8')
      await assert.rejects(
        () => streamCsvFile(wideCsv),
        /maximum safe column count/i,
      )
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('strips CRLF header injection characters from email subjects and guards resolveModelLabel', () => {
    const alertEmail = formatAlertEmail({
      query: "' OR 1=1 --",
      prediction: 1,
      verdict: 'Suspicious',
      confidence: 0.99,
      attack_type: 'Tautology\r\nBcc: attacker@evil.example',
      source_ip: '198.51.100.7\r\nCc: leak@evil.example',
      method: 'GET',
      path: '/login',
      user_agent: 'Scanner',
      country: 'US',
      region: null,
      city: null,
      lat: null,
      lon: null,
      source: 'scanner',
      alerted: 1,
      detector: 'constructor',
      log_line: null,
      ts: '2026-01-01T00:00:00Z',
    })
    assert.equal(/[\r\n]/.test(alertEmail.subject), false)
    assert.equal(resolveModelLabel('constructor'), 'constructor')
    assert.equal(resolveModelLabel('toString'), 'toString')

    const exportEmail = formatExportEmail({
      kind: 'backup',
      trigger: 'manual',
      title: 'Nightly Backup\r\nBcc: spy@evil.example',
      totalRecords: 0,
      suspiciousCount: 0,
      normalCount: 0,
      alertedCount: 0,
      files: [{ filename: 'backup.json', format: 'json', sizeBytes: 12 }],
    })
    assert.equal(/[\r\n]/.test(exportEmail.subject), false)
  })

  it('prevents discoverLogSources from registering blocked or symlinked sensitive paths', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqlsniffer-disc-'))
    const secretFile = join(dir, '.env')
    const safeLog = join(dir, 'access.log')
    const symlinkLog = join(dir, 'link.log')
    const prevEnv = process.env.SQL_SNIFFER_LOG_SOURCES
    try {
      writeFileSync(secretFile, 'SECRET=1\n', 'utf8')
      writeFileSync(safeLog, '127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"\n', 'utf8')
      symlinkSync(secretFile, symlinkLog)

      const discovered = discoverLogSources({
        baseDir: dir,
        defaultLogPath: safeLog,
        envSources: `${secretFile},${symlinkLog},/etc/shadow,${safeLog}`,
        fsRoots: {
          etcDir: join(dir, 'etc'),
          varLogDir: join(dir, 'varlog'),
          binDirs: [],
        },
        customSources: [
          { id: 'c1', path: '/etc/shadow', label: 'Shadow' },
          { id: 'c2', path: symlinkLog, label: 'Link' },
        ],
      })
      const paths = new Set(discovered.sources.map((item) => item.path))
      assert.equal(paths.has('/etc/shadow'), false)
      assert.equal(paths.has(secretFile), false)
      assert.equal(paths.has(symlinkLog), false)
      assert.equal(paths.has(safeLog), true)
    } finally {
      if (prevEnv === undefined) delete process.env.SQL_SNIFFER_LOG_SOURCES
      else process.env.SQL_SNIFFER_LOG_SOURCES = prevEnv
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('preserves concurrent schedule updates when executeBackup completes', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqlsniffer-backup-race-'))
    try {
      const store = new MemoryStore()
      store.insertEvent({
        ts: new Date().toISOString(),
        query: "' UNION SELECT 1 --",
        prediction: 1,
        confidence: 0.98,
        verdict: 'Suspicious',
        attack_type: 'UNION-based',
        source_ip: '203.0.113.42',
        method: 'GET',
        path: '/items?id=1',
        user_agent: 'Scanner',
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

      const initial = validateBackupConfigUpdate(
        {
          ...getBackupConfig(store),
          enabled: true,
          time_tehran: '03:00',
          formats: ['json'],
          destinations: { server: true, telegram: false, email: false },
        },
        getBackupConfig(store),
      )
      store.setSetting('backup_schedule', initial)

      // Start a backup run and immediately update schedule config concurrently
      const runPromise = executeBackup(store, dir, { trigger: 'manual' })
      const updated = validateBackupConfigUpdate(
        {
          ...getBackupConfig(store),
          time_tehran: '05:45',
          retention_count: 17,
        },
        getBackupConfig(store),
      )
      store.setSetting('backup_schedule', updated)
      assert.equal(updated.time_tehran, '05:45')

      const run = await runPromise
      assert.equal(run.status, 'completed')
      const after = getBackupConfig(store)
      assert.equal(after.time_tehran, '05:45', 'Backup completion must not clobber concurrent time_tehran edit')
      assert.equal(after.retention_count, 17, 'Backup completion must not clobber concurrent retention_count edit')
      assert.ok(after.last_run_at, 'Backup completion still records last_run_at')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

