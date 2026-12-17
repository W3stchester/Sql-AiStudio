import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { MemoryStore } from './store.ts'
import { TrainingJobManager, streamCsvFile } from './trainingJobs.ts'

async function waitForJobDone(mgr: TrainingJobManager, id: string, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const job = mgr.getJob(id)
    if (!job || job.status !== 'running') return job
    await new Promise((r) => setTimeout(r, 25))
  }
  throw new Error('Timed out waiting for training job')
}

test('streamCsvFile reads unlimited rows with reservoir sampling when exceeding memory budget', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sql-sniffer-csv-'))
  try {
    const file = join(dir, 'sample.csv')
    const lines = ['Query,Label']
    for (let i = 0; i < 60; i++) {
      lines.push(i % 2 === 0 ? `"' OR ${i}=${i} --",1` : `"search item ${i}",0`)
    }
    writeFileSync(file, lines.join('\n'), 'utf8')

    const res = await streamCsvFile(file, { maxInMemoryRows: 25, seed: 7 })
    assert.equal(res.totalRows, 60)
    assert.equal(res.rows.length, 25)
    assert.equal(res.sampled, true)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('TrainingJobManager runs multi-stage background training, saves model, and supports deleting custom run', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sql-sniffer-train-'))
  const store = new MemoryStore()
  const mgr = new TrainingJobManager()
  try {
    const file = join(dir, 'train.csv')
    const lines = ['Query,Label']
    for (let i = 0; i < 40; i++) {
      lines.push(i % 2 === 0 ? `"' UNION SELECT ${i}, password FROM users --",1` : `"product query ${i}",0`)
    }
    writeFileSync(file, lines.join('\n'), 'utf8')

    const initial = mgr.startJob(store, {
      mode: 'server',
      name: 'Background Logistic v1',
      algorithm: 'logistic',
      file: 'train.csv',
      tempPath: file,
      percent: 80,
      strategy: 'random',
      seed: 42,
    })
    assert.equal(initial.status, 'running')
    assert.equal(initial.stage, 'parsing')

    const done = await waitForJobDone(mgr, initial.id)
    assert.ok(done)
    assert.equal(done.status, 'completed')
    assert.equal(done.progress, 100)
    assert.equal(store.modelRuns().length, 1)
    assert.equal(store.modelRuns()[0].name, 'Background Logistic v1')

    // Activate then delete custom run — active model should fall back to default-logistic
    store.setSetting('active_model', initial.id)
    assert.equal(store.activeModel(), initial.id)
    assert.equal(store.deleteModelRun(initial.id), true)
    assert.equal(store.modelRuns().length, 0)
    assert.equal(store.activeModel(), 'default-logistic')
  } finally {
    mgr.cancelAll()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('TrainingJobManager records exact failed stage & reason on invalid CSV and allows deleting failed job', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sql-sniffer-fail-'))
  const store = new MemoryStore()
  const mgr = new TrainingJobManager()
  try {
    const file = join(dir, 'bad.csv')
    writeFileSync(file, 'WrongCol,AnotherCol\nhello,world\n', 'utf8')

    const job = mgr.startJob(store, {
      mode: 'server',
      name: 'Broken Dataset',
      algorithm: 'logistic',
      file: 'bad.csv',
      tempPath: file,
      percent: 80,
      strategy: 'random',
      seed: 42,
    })

    const finished = await waitForJobDone(mgr, job.id)
    assert.ok(finished)
    assert.equal(finished.status, 'failed')
    assert.equal(finished.failed_stage, 'parsing')
    assert.equal(finished.failed_stage_label, 'Reading & validating CSV')
    assert.match(finished.error || '', /Query and Label columns/)

    assert.equal(mgr.deleteJob(job.id), true)
    assert.equal(mgr.getJob(job.id), null)
  } finally {
    mgr.cancelAll()
    rmSync(dir, { recursive: true, force: true })
  }
})
