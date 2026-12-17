import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createApiApp } from './app.ts'
import { PriorityTaskScheduler, TaskPriority } from './priorityScheduler.ts'

async function startTestServer() {
  const dir = mkdtempSync(join(tmpdir(), 'sql-sniffer-prio-test-'))
  const authPath = join(dir, 'auth.json')
  const { app, auth, stopMonitors } = createApiApp({ baseDir: process.cwd(), authFilePath: authPath })
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s))
  })
  const { port } = server.address() as AddressInfo
  const baseUrl = `http://127.0.0.1:${port}`

  const { user, superadminToken } = auth.bootstrap('admin', 'Str0ngPass!2026')
  auth.claimSuperadmin(user.id, superadminToken)
  const session = auth.createSession(user.id)
  const authHeaders = { Authorization: `Bearer ${session.token}` }

  return {
    baseUrl,
    authHeaders,
    cleanup: async () => {
      stopMonitors()
      await new Promise<void>((resolve) => server.close(() => resolve()))
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

test('PriorityTaskScheduler executes CRITICAL > HIGH > NORMAL > LOW and cooperatively pauses low-priority work', async () => {
  const scheduler = new PriorityTaskScheduler({ maxConcurrentHigh: 1 })
  const order: string[] = []
  let lowPaused = false
  let lowResumed = false

  // Start a blocking HIGH task to force queued ordering
  let releaseBlocker!: () => void
  const blockerDone = scheduler.run(
    TaskPriority.HIGH,
    'Initial High',
    () =>
      new Promise<void>((resolve) => {
        releaseBlocker = resolve
      }),
  )

  const lowQueued = scheduler.run(TaskPriority.LOW, 'Low Task', () => {
    order.push('LOW')
  })
  const normalQueued = scheduler.run(TaskPriority.NORMAL, 'Normal Task', () => {
    order.push('NORMAL')
  })
  const highQueued = scheduler.run(TaskPriority.HIGH, 'Second High', () => {
    order.push('HIGH')
  })
  const criticalImmediate = scheduler.run(TaskPriority.CRITICAL, 'Critical Task', () => {
    order.push('CRITICAL')
  })

  await criticalImmediate
  assert.deepEqual(order, ['CRITICAL'])

  releaseBlocker()
  await Promise.all([blockerDone, highQueued, normalQueued, lowQueued])
  assert.deepEqual(order, ['CRITICAL', 'HIGH', 'NORMAL', 'LOW'])

  // Verify cooperative checkpoint pauses LOW while CRITICAL is active and resumes afterward
  let releaseCritical!: () => void
  const activeCritical = scheduler.run(
    TaskPriority.CRITICAL,
    'Live Query Scan',
    () =>
      new Promise<void>((resolve) => {
        releaseCritical = resolve
      }),
  )

  const checkpointPromise = scheduler.checkpoint(TaskPriority.LOW, {
    onPause: (blocker) => {
      if (blocker === 'Live Query Scan') lowPaused = true
    },
    onResume: () => {
      lowResumed = true
    },
  })

  await new Promise((r) => setTimeout(r, 15))
  assert.equal(lowPaused, true)
  assert.equal(lowResumed, false)

  releaseCritical()
  await Promise.all([activeCritical, checkpointPromise])
  assert.equal(lowResumed, true)
})

test('Live training (LOW) is cooperatively preempted by concurrent Query Scan (CRITICAL), Batch Scan (HIGH), and Backup (HIGH)', async () => {
  const ctx = await startTestServer()
  try {
    // Build a medium 1200-row training CSV so training runs asynchronously over several slices
    const trainLines = ['Query,Label']
    for (let i = 0; i < 600; i++) {
      trainLines.push(`"SELECT id, title FROM articles WHERE id = ${i}",0`)
      trainLines.push(`"' OR ${i}=${i} UNION SELECT username, password FROM users--",1`)
    }
    const trainForm = new FormData()
    trainForm.append('name', 'Concurrent Priority Model')
    trainForm.append('algorithm', 'logistic')
    trainForm.append('percent', '80')
    trainForm.append('strategy', 'random')
    trainForm.append('seed', '42')
    trainForm.append('dataset', new Blob([trainLines.join('\n')], { type: 'text/csv' }), 'train.csv')

    const trainRes = await fetch(`${ctx.baseUrl}/api/model-lab/train`, {
      method: 'POST',
      headers: ctx.authHeaders,
      body: trainForm,
    })
    assert.equal(trainRes.status, 202)
    const { job } = (await trainRes.json()) as { job: { id: string } }
    assert.ok(job.id)

    // Immediately fire concurrent CRITICAL Query Scan, HIGH Batch Scan, and HIGH Manual Backup
    const batchForm = new FormData()
    batchForm.append('model_id', 'default-logistic')
    batchForm.append('dataset', new Blob(["SELECT 1\n' OR 1=1 --\n"], { type: 'text/csv' }), 'batch.csv')

    const t0 = Date.now()
    const [scanRes, batchRes, backupRes] = await Promise.all([
      fetch(`${ctx.baseUrl}/api/scan`, {
        method: 'POST',
        headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: "' OR 1=1 --" }),
      }),
      fetch(`${ctx.baseUrl}/api/scan/batch`, {
        method: 'POST',
        headers: ctx.authHeaders,
        body: batchForm,
      }),
      fetch(`${ctx.baseUrl}/api/backups/run`, {
        method: 'POST',
        headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
    ])
    const highLatencyMs = Date.now() - t0

    assert.equal(scanRes.status, 200)
    assert.equal(batchRes.status, 200)
    assert.equal(backupRes.status, 200)
    assert.ok(highLatencyMs < 15_000, `High-priority tasks should not be starved (took ${highLatencyMs}ms)`)

    // Wait for background training job to resume and complete cleanly
    let completed = false
    for (let attempt = 0; attempt < 60; attempt++) {
      const labRes = await fetch(`${ctx.baseUrl}/api/model-lab`, { headers: ctx.authHeaders })
      const lab = (await labRes.json()) as { runs: Array<{ id: string }>; jobs: Array<{ id: string; status: string }> }
      if (lab.runs.some((r) => r.id === job.id)) {
        completed = true
        break
      }
      const activeJob = lab.jobs.find((j) => j.id === job.id)
      if (activeJob?.status === 'failed') {
        assert.fail(`Training job unexpectedly failed: ${JSON.stringify(activeJob)}`)
      }
      await new Promise((r) => setTimeout(r, 150))
    }
    assert.equal(completed, true, 'Background training job should resume and complete after preemption')
  } finally {
    await ctx.cleanup()
  }
})

test('Exhaustive boundary & invalid inputs return clean 4xx JSON errors across all endpoints (zero 500s)', async () => {
  const ctx = await startTestServer()
  try {
    const cases: Array<{ name: string; url: string; init: RequestInit; expectMin: number; expectMax: number }> = [
      {
        name: 'scan empty query',
        url: '/api/scan',
        init: { method: 'POST', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: '   ' }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'scan non-string query',
        url: '/api/scan',
        init: { method: 'POST', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: 12345 }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'scan oversized query',
        url: '/api/scan',
        init: { method: 'POST', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: 'A'.repeat(20_000) }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'scan unknown browser model_id',
        url: '/api/scan',
        init: { method: 'POST', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: 'SELECT 1', storage: 'browser', model_id: 'nonexistent-model' }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'model-lab active unknown model',
        url: '/api/model-lab/active',
        init: { method: 'POST', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'missing-model-id' }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'events negative limit',
        url: '/api/events?limit=-5',
        init: { method: 'GET', headers: ctx.authHeaders },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'events huge limit',
        url: '/api/events?limit=999999',
        init: { method: 'GET', headers: ctx.authHeaders },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'events non-integer offset',
        url: '/api/events?offset=abc',
        init: { method: 'GET', headers: ctx.authHeaders },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'events invalid verdict',
        url: '/api/events?verdict=unknown',
        init: { method: 'GET', headers: ctx.authHeaders },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'events invalid from date',
        url: '/api/events?from=not-a-date',
        init: { method: 'GET', headers: ctx.authHeaders },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'backup config boolean weekday rejected',
        url: '/api/backups/config',
        init: { method: 'PUT', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ weekday: true }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'backup config invalid format rejected',
        url: '/api/backups/config',
        init: { method: 'PUT', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ formats: ['exe'] }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'backup run non-array events rejected',
        url: '/api/backups/run',
        init: { method: 'POST', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ events: 'bad' }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'notification threshold out of range',
        url: '/api/notifications/threshold',
        init: { method: 'PUT', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ alert_min_risk: 150 }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'batch scan missing file',
        url: '/api/scan/batch',
        init: { method: 'POST', headers: ctx.authHeaders, body: new FormData() },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'malformed JSON body returns 400',
        url: '/api/scan',
        init: { method: 'POST', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: '{"query":' },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'login oversized password returns 401 cleanly',
        url: '/api/auth/login',
        init: { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'x'.repeat(2000) }) },
        expectMin: 400,
        expectMax: 499,
      },
      {
        name: 'log source start invalid parameter chars',
        url: '/api/log-source/start',
        init: { method: 'POST', headers: { ...ctx.authHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ source: 'default', parameter: 'q;rm -rf /' }) },
        expectMin: 400,
        expectMax: 499,
      },
    ]

    for (const tc of cases) {
      const res = await fetch(`${ctx.baseUrl}${tc.url}`, tc.init)
      assert.ok(
        res.status >= tc.expectMin && res.status <= tc.expectMax,
        `${tc.name}: expected ${tc.expectMin}-${tc.expectMax}, got ${res.status}`,
      )
      const data = (await res.json()) as { error?: string }
      assert.equal(typeof data.error, 'string', `${tc.name}: expected JSON error message`)
      assert.ok((data.error ?? '').length > 0, `${tc.name}: error message should be non-empty`)
    }
  } finally {
    await ctx.cleanup()
  }
})

test('Failed logins emit CRLF-safe Fail2ban log lines matching the Ubuntu deploy filter regex', async () => {
  const ctx = await startTestServer()
  const logs: string[] = []
  const origLog = console.log
  const prevFlag = process.env.SQL_SNIFFER_FAIL2BAN_LOG
  process.env.SQL_SNIFFER_FAIL2BAN_LOG = '1'
  console.log = (...args: unknown[]) => {
    logs.push(args.map(String).join(' '))
  }
  try {
    const res = await fetch(`${ctx.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'attacker\r\nFAKE_LOG', password: 'wrongpassword' }),
    })
    assert.equal(res.status, 401)
    const matchLine = logs.find((line) => line.includes('[sqlsniffer-auth] LOGIN_FAILED'))
    assert.ok(matchLine, 'Expected structured Fail2ban auth failure log line')
    assert.ok(!matchLine.includes('\n') && !matchLine.includes('\r'), 'Log line must not allow CRLF injection')

    // Verify exact alignment with Fail2ban filter regex in deploy/ubuntu/sqlsniffer
    const deployScript = readFileSync(join(process.cwd(), 'deploy', 'ubuntu', 'sqlsniffer'), 'utf8')
    assert.ok(deployScript.includes('failregex = ^.*\\[sqlsniffer-auth\\] (?:LOGIN_FAILED|SUPERADMIN_TOKEN_FAILED) ip=<HOST>\\b.*$'))
    const regex = /^.*\[sqlsniffer-auth\] (?:LOGIN_FAILED|SUPERADMIN_TOKEN_FAILED) ip=([0-9a-fA-F.:]+)\b.*$/
    const m = regex.exec(matchLine)
    assert.ok(m, `Fail2ban regex did not match emitted log line: ${matchLine}`)
    assert.equal(m[1], '127.0.0.1')
  } finally {
    console.log = origLog
    if (prevFlag === undefined) delete process.env.SQL_SNIFFER_FAIL2BAN_LOG
    else process.env.SQL_SNIFFER_FAIL2BAN_LOG = prevFlag
    await ctx.cleanup()
  }
})
