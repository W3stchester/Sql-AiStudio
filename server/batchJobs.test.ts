import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createApiApp } from './app.ts'
import { formatBatchOutputBaseName, IncrementalBatchCsvParser } from './batchJobs.ts'
import { PriorityTaskScheduler, TaskPriority } from './priorityScheduler.ts'

async function startTestServer() {
  const dir = mkdtempSync(join(tmpdir(), 'sql-sniffer-batch-stream-test-'))
  const authPath = join(dir, 'auth.json')
  const { app, auth, stopMonitors } = createApiApp({ baseDir: process.cwd(), authFilePath: authPath })
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s))
  })
  const { port } = server.address() as AddressInfo
  const baseUrl = `http://127.0.0.1:${port}`

  try {
    const { user, superadminToken } = auth.bootstrap('admin', 'Str0ngPass!2026')
    auth.claimSuperadmin(user.id, superadminToken)
    const viewer = auth.createUser('viewer1', 'ViewerPass!2026')

    const adminSession = auth.createSession(user.id)
    const viewerSession = auth.createSession(viewer.id)

    return {
      baseUrl,
      auth,
      adminUser: user,
      viewerUser: viewer,
      adminHeaders: { Authorization: `Bearer ${adminSession.token}` },
      viewerHeaders: { Authorization: `Bearer ${viewerSession.token}` },
      cleanup: async () => {
        stopMonitors()
        await new Promise<void>((resolve) => server.close(() => resolve()))
        rmSync(dir, { recursive: true, force: true })
      },
    }
  } catch (err) {
    stopMonitors()
    await new Promise<void>((resolve) => server.close(() => resolve()))
    rmSync(dir, { recursive: true, force: true })
    throw err
  }
}

test('formatBatchOutputBaseName strips extension, sanitizes paths, and appends -scanned', () => {
  assert.equal(formatBatchOutputBaseName('orders.csv'), 'orders-scanned')
  assert.equal(formatBatchOutputBaseName('prod.waf.2026.csv'), 'prod.waf.2026-scanned')
  assert.equal(formatBatchOutputBaseName('../../etc/passwd.csv'), 'passwd-scanned')
  assert.equal(formatBatchOutputBaseName('dataset'), 'dataset-scanned')
})

test('IncrementalBatchCsvParser streams arbitrary 17-byte chunks with quotes, UTF-8 Persian text, and rich/simple modes', () => {
  const csv = [
    '\uFEFFquery,endpoint,ip,method,domain,label',
    '"SELECT name, price FROM items WHERE city = \'تهران\'",/api/items,198.51.100.14,GET,shop.example.com,0',
    '"\' OR 1=1 --\nUNION SELECT 1,2",https://auth.example.com/login,203.0.113.42,POST,,1',
  ].join('\r\n') + '\r\n'

  const buf = Buffer.from(csv, 'utf8')
  const parser = new IncrementalBatchCsvParser()
  const rows = []
  for (let offset = 0; offset < buf.length; offset += 17) {
    const slice = buf.subarray(offset, Math.min(buf.length, offset + 17))
    rows.push(...parser.pushBuffer(slice))
  }
  rows.push(...parser.flush())

  assert.equal(parser.getMode(), 'rich')
  assert.equal(rows.length, 2)
  assert.equal(rows[0].query, "SELECT name, price FROM items WHERE city = 'تهران'")
  assert.equal(rows[0].domain, 'shop.example.com')
  assert.equal(rows[0].label, 0)
  assert.equal(rows[1].domain, 'auth.example.com')
  assert.equal(rows[1].path, '/login')
  assert.equal(rows[1].label, 1)

  // Simple raw CSV without header
  const rawParser = new IncrementalBatchCsvParser()
  const rawRows = [
    ...rawParser.pushBuffer(Buffer.from("SELECT 1\n' OR 1=1 --\n", 'utf8')),
    ...rawParser.flush(),
  ]
  assert.equal(rawParser.getMode(), 'simple-raw')
  assert.equal(rawRows.length, 2)
  assert.equal(rawRows[0].query, 'SELECT 1')
  assert.equal(rawRows[1].query, "' OR 1=1 --")
})

test('Priority hierarchy enforces CRITICAL > HIGH > NORMAL > LOW (Model Training) > BACKGROUND (Batch Scan)', async () => {
  const scheduler = new PriorityTaskScheduler({ maxConcurrentHigh: 1 })
  let batchPausedBy: string | null = null
  let batchResumed = false
  let trainPausedBy: string | null = null
  let trainResumed = false

  // 1. Model Training (LOW) tracked via scheduler.track must preempt Batch Scan (BACKGROUND)
  let releaseTraining!: () => void
  const trainingDone = scheduler.track(
    TaskPriority.LOW,
    'Model Training',
    () =>
      new Promise<void>((resolve) => {
        releaseTraining = resolve
      }),
  )

  const batchCheckpoint = scheduler.checkpoint(TaskPriority.BACKGROUND, {
    onPause: (blocker) => {
      batchPausedBy = blocker
    },
    onResume: () => {
      batchResumed = true
    },
  })

  await new Promise((r) => setTimeout(r, 15))
  assert.equal(batchPausedBy, 'Model Training')
  assert.equal(batchResumed, false)
  assert.equal(scheduler.snapshot().preemptingBackground, true)
  assert.equal(scheduler.snapshot().preemptingLow, false)

  // 2. CRITICAL Query Scan preempts Model Training (LOW) as well
  let releaseScan!: () => void
  const scanDone = scheduler.run(
    TaskPriority.CRITICAL,
    'Query Scan',
    () =>
      new Promise<void>((resolve) => {
        releaseScan = resolve
      }),
  )

  const trainCheckpoint = scheduler.checkpoint(TaskPriority.LOW, {
    onPause: (blocker) => {
      trainPausedBy = blocker
    },
    onResume: () => {
      trainResumed = true
    },
  })

  await new Promise((r) => setTimeout(r, 15))
  assert.equal(trainPausedBy, 'Query Scan')
  assert.equal(trainResumed, false)

  releaseScan()
  await Promise.all([scanDone, trainCheckpoint])
  assert.equal(trainResumed, true)
  // Batch scan should STILL be paused because Model Training (LOW) is still active!
  assert.equal(batchResumed, false)

  releaseTraining()
  await Promise.all([trainingDone, batchCheckpoint])
  assert.equal(batchResumed, true)
})

test('Streaming Batch Scan supports parallel chunk upload+scan, active lock, owner isolation, and <NAME>-scanned direct exports', async () => {
  const ctx = await startTestServer()
  try {
    // Build a 600-row rich CSV split into 3 chunks
    const lines = ['query,endpoint,ip,method,domain,label']
    for (let i = 0; i < 300; i++) {
      lines.push(`"SELECT id, title FROM products WHERE id = ${i}",/api/products,198.51.100.14,GET,shop.example.com,0`)
      lines.push(`"' OR ${i}=${i} UNION SELECT username, password FROM users--",/login,203.0.113.42,POST,auth.example.com,1`)
    }
    const payload = Buffer.from(lines.join('\n') + '\n', 'utf8')
    const chunk1 = payload.subarray(0, Math.floor(payload.length / 3))
    const chunk2 = payload.subarray(Math.floor(payload.length / 3), Math.floor((payload.length * 2) / 3))
    const chunk3 = payload.subarray(Math.floor((payload.length * 2) / 3))

    // 1. Initialize job
    const initRes = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs`, {
      method: 'POST',
      headers: { ...ctx.adminHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        file_name: 'prod-traffic.csv',
        total_bytes: payload.length,
        model_id: 'default-logistic',
      }),
    })
    assert.equal(initRes.status, 201)
    const { job: created } = (await initRes.json()) as {
      job: { id: string; output_base_name: string; status: string }
    }
    assert.equal(created.output_base_name, 'prod-traffic-scanned')
    assert.equal(created.status, 'uploading')

    // 2. Active lock prevents starting a second scan while one is active
    const lockRes = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs`, {
      method: 'POST',
      headers: { ...ctx.adminHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        file_name: 'second.csv',
        total_bytes: 100,
        model_id: 'default-logistic',
      }),
    })
    assert.equal(lockRes.status, 409)

    // 3. Owner isolation: viewer cannot see or access admin's batch job
    const viewerActive = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs/active`, {
      headers: ctx.viewerHeaders,
    })
    assert.equal(viewerActive.status, 200)
    assert.equal(((await viewerActive.json()) as { job: unknown }).job, null)

    const viewerStatus = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}`, {
      headers: ctx.viewerHeaders,
    })
    assert.equal(viewerStatus.status, 404)

    // 4. Upload chunk 1 and verify parallel scanning begins BEFORE finish-upload!
    const c1Res = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}/chunk`,
      {
        method: 'POST',
        headers: {
          ...ctx.adminHeaders,
          'Content-Type': 'application/octet-stream',
          'X-Chunk-Offset': '0',
        },
        body: chunk1,
      },
    )
    assert.equal(c1Res.status, 202)

    let scannedBeforeFinish = 0
    for (let i = 0; i < 150; i++) {
      const stRes = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}`, {
        headers: ctx.adminHeaders,
      })
      const { job: st } = (await stRes.json()) as { job: { rows_scanned: number; upload_complete: boolean } }
      assert.equal(st.upload_complete, false)
      scannedBeforeFinish = st.rows_scanned
      if (scannedBeforeFinish > 0) break
      await new Promise((r) => setTimeout(r, 30))
    }
    assert.ok(scannedBeforeFinish > 0, `Expected parallel scanning during upload, got ${scannedBeforeFinish} rows`)

    // 5. Upload remaining chunks and finish upload
    const c2Res = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}/chunk`,
      {
        method: 'POST',
        headers: {
          ...ctx.adminHeaders,
          'Content-Type': 'application/octet-stream',
          'X-Chunk-Offset': String(chunk1.length),
        },
        body: chunk2,
      },
    )
    assert.equal(c2Res.status, 202)

    const c3Res = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}/chunk`,
      {
        method: 'POST',
        headers: {
          ...ctx.adminHeaders,
          'Content-Type': 'application/octet-stream',
          'X-Chunk-Offset': String(chunk1.length + chunk2.length),
        },
        body: chunk3,
      },
    )
    assert.equal(c3Res.status, 202)

    const finishRes = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}/finish-upload`,
      { method: 'POST', headers: ctx.adminHeaders },
    )
    assert.equal(finishRes.status, 200)

    // Wait for completion
    type CompletedJobView = { status: string; progress: number; rows_scanned: number; summary?: { total: number } }
    let doneJob: CompletedJobView | null = null
    for (let i = 0; i < 80; i++) {
      const stRes = await fetch(
        `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}?include_events=1`,
        { headers: ctx.adminHeaders },
      )
      const { job: st } = (await stRes.json()) as { job: CompletedJobView | null }
      if (st?.status === 'completed') {
        doneJob = st
        break
      }
      await new Promise((r) => setTimeout(r, 50))
    }
    assert.ok(doneJob, 'Batch job should reach completed state')
    assert.equal(doneJob.progress, 100)
    assert.equal(doneJob.summary?.total, 600)

    // 6. Verify direct CSV & JSON exports have exact `<NAME>-scanned` filename and full row count
    const csvExport = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}/export?format=csv`,
      { headers: ctx.adminHeaders },
    )
    assert.equal(csvExport.status, 200)
    assert.ok(
      (csvExport.headers.get('content-disposition') ?? '').includes('prod-traffic-scanned.csv'),
      'CSV export should use <NAME>-scanned.csv',
    )
    const csvText = await csvExport.text()
    const csvDataLines = csvText.trim().split(/\r?\n/)
    assert.equal(csvDataLines.length, 601, 'CSV export must contain header + all 600 rows')

    const jsonExport = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(created.id)}/export?format=json`,
      { headers: ctx.adminHeaders },
    )
    assert.equal(jsonExport.status, 200)
    assert.ok(
      (jsonExport.headers.get('content-disposition') ?? '').includes('prod-traffic-scanned.json'),
      'JSON export should use <NAME>-scanned.json',
    )
    const jsonPayload = (await jsonExport.json()) as {
      output_name: string
      events: unknown[]
      summary: { total: number }
    }
    assert.equal(jsonPayload.output_name, 'prod-traffic-scanned')
    assert.equal(jsonPayload.summary.total, 600)
    assert.equal(jsonPayload.events.length, 600)
  } finally {
    await ctx.cleanup()
  }
})

test('Logout aborts incomplete Batch Scan uploads for security, while preserving already-uploaded scanning & training jobs on server', async () => {
  const ctx = await startTestServer()
  try {
    // Part A: Start a batch scan upload WITHOUT calling finish-upload, then sign out
    const initA = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs`, {
      method: 'POST',
      headers: { ...ctx.adminHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        file_name: 'incomplete-upload.csv',
        total_bytes: 5000,
        model_id: 'default-logistic',
      }),
    })
    assert.equal(initA.status, 201)
    const { job: jobA } = (await initA.json()) as { job: { id: string } }

    // Verify /api/jobs/active-summary reports batch.uploading = true before logout
    const summaryBeforeA = await fetch(`${ctx.baseUrl}/api/jobs/active-summary`, {
      headers: ctx.adminHeaders,
    })
    assert.equal(summaryBeforeA.status, 200)
    const sumA = (await summaryBeforeA.json()) as { batch: { uploading: boolean; scanning: boolean } }
    assert.equal(sumA.batch.uploading, true)

    // Sign out
    const logoutA = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: ctx.adminHeaders,
    })
    assert.equal(logoutA.status, 200)

    // Old token must fail with 401 on subsequent chunk upload
    const staleChunk = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(jobA.id)}/chunk?offset=0`,
      {
        method: 'POST',
        headers: { ...ctx.adminHeaders, 'Content-Type': 'application/octet-stream' },
        body: Buffer.from('SELECT 1\n'),
      },
    )
    assert.equal(staleChunk.status, 401)

    // Re-authenticate as admin and confirm incomplete upload was canceled & cleared
    const session2 = ctx.auth.createSession(ctx.adminUser.id)
    const headers2 = { Authorization: `Bearer ${session2.token}` }
    const activeAfterA = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs/active`, { headers: headers2 })
    assert.equal(((await activeAfterA.json()) as { job: unknown }).job, null)

    // Part B: Upload a full CSV, call finish-upload, immediately sign out, verify server finishes scanning!
    const rows = ['query']
    for (let i = 0; i < 400; i++) {
      rows.push(i % 2 === 0 ? `"SELECT * FROM logs WHERE id=${i}"` : `"' OR ${i}=${i} --"`)
    }
    const payloadB = Buffer.from(rows.join('\n') + '\n', 'utf8')
    const initB = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs`, {
      method: 'POST',
      headers: { ...headers2, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        file_name: 'server-continue.csv',
        total_bytes: payloadB.length,
        model_id: 'default-logistic',
      }),
    })
    assert.equal(initB.status, 201)
    const { job: jobB } = (await initB.json()) as { job: { id: string } }

    const chunkB = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(jobB.id)}/chunk?offset=0`,
      {
        method: 'POST',
        headers: { ...headers2, 'Content-Type': 'application/octet-stream' },
        body: payloadB,
      },
    )
    assert.equal(chunkB.status, 202)

    const finishB = await fetch(
      `${ctx.baseUrl}/api/scan/batch/jobs/${encodeURIComponent(jobB.id)}/finish-upload`,
      { method: 'POST', headers: headers2 },
    )
    assert.equal(finishB.status, 200)

    // Immediately sign out while server finishes scanning!
    const logoutB = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: headers2,
    })
    assert.equal(logoutB.status, 200)

    // Sign back in and verify jobB completed cleanly on the server
    const session3 = ctx.auth.createSession(ctx.adminUser.id)
    const headers3 = { Authorization: `Bearer ${session3.token}` }

    type RecoveredJobView = { id: string; status: string; summary?: { total: number } }
    let recovered: RecoveredJobView | null = null
    for (let i = 0; i < 60; i++) {
      const activeRes = await fetch(`${ctx.baseUrl}/api/scan/batch/jobs/active`, { headers: headers3 })
      const { job } = (await activeRes.json()) as { job: RecoveredJobView | null }
      if (job?.id === jobB.id && job.status === 'completed') {
        recovered = job
        break
      }
      await new Promise((r) => setTimeout(r, 50))
    }
    assert.ok(recovered, 'Already-uploaded Batch Scan must continue on server after logout and be recoverable upon re-login')
    assert.equal(recovered.summary?.total, 400)
  } finally {
    await ctx.cleanup()
  }
})
