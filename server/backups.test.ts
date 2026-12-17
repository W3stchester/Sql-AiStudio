import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  computeNextRunAt,
  deleteBackupRun,
  executeBackup,
  getBackupConfig,
  resolveSafeBackupFilePath,
  validateBackupConfigUpdate,
} from './backups.ts'
import { MemoryStore } from './store.ts'

test('computeNextRunAt computes accurate future timestamps for hourly, daily, and weekly schedules', () => {
  const now = new Date('2026-12-09T10:20:00Z') // 13:50 Tehran
  assert.equal(computeNextRunAt({ enabled: false, frequency: 'daily', time_tehran: '02:00', weekday: 5 }, now), null)

  const hourly = computeNextRunAt({ enabled: true, frequency: 'hourly', time_tehran: '02:00', weekday: 5 }, now)
  assert.ok(hourly && Date.parse(hourly) > now.getTime())

  const daily = computeNextRunAt({ enabled: true, frequency: 'daily', time_tehran: '14:30', weekday: 5 }, now)
  assert.ok(daily && Date.parse(daily) > now.getTime())
  assert.ok(Date.parse(daily) - now.getTime() < 2 * 3600 * 1000)

  const weekly = computeNextRunAt({ enabled: true, frequency: 'weekly', time_tehran: '02:00', weekday: 5 }, now)
  assert.ok(weekly && Date.parse(weekly) > now.getTime())
})

test('validateBackupConfigUpdate rejects invalid inputs and accepts valid backup configuration', () => {
  const store = new MemoryStore()
  const prev = getBackupConfig(store)

  assert.throws(
    () =>
      validateBackupConfigUpdate(
        { ...prev, formats: [] },
        prev,
      ),
    /at least one backup file format/i,
  )
  assert.throws(
    () =>
      validateBackupConfigUpdate(
        { ...prev, destinations: { server: false, telegram: false, email: false } },
        prev,
      ),
    /at least one destination/i,
  )

  const valid = validateBackupConfigUpdate(
    {
      enabled: true,
      frequency: 'daily',
      time_tehran: '03:30',
      weekday: 5,
      formats: ['json', 'csv', 'pdf'],
      destinations: { server: true, telegram: true, email: false },
      scope: { verdict: 'Suspicious', window: 'last_24h', skip_empty: true },
      retention_count: 7,
    },
    prev,
  )
  assert.equal(valid.enabled, true)
  assert.equal(valid.time_tehran, '03:30')
  assert.deepEqual(valid.formats, ['json', 'csv', 'pdf'])
  assert.ok(valid.next_run_at)
})

test('executeBackup writes JSON, CSV, and PDF snapshots to confined server directory, enforces retention, and deletes cleanly', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'sql-sniffer-backups-'))
  try {
    const store = new MemoryStore()
    store.insertEvent({
      ts: new Date().toISOString(),
      query: "' OR 1=1 --",
      prediction: 1,
      confidence: 0.985,
      verdict: 'Suspicious',
      attack_type: 'Tautology / Auth Bypass',
      source_ip: '203.0.113.24',
      method: 'POST',
      path: '/login',
      user_agent: 'sqlmap/1.8',
      country: 'US',
      region: 'California',
      city: 'San Jose',
      lat: 37.33,
      lon: -121.88,
      source: 'access_log',
      alerted: 1,
      detector: 'default-logistic',
      log_line: 'POST /login',
    })

    const cfg = validateBackupConfigUpdate(
      {
        enabled: true,
        frequency: 'daily',
        time_tehran: '02:00',
        weekday: 5,
        formats: ['json', 'csv', 'pdf'],
        destinations: { server: true, telegram: false, email: false },
        scope: { verdict: 'all', window: 'all', skip_empty: false },
        retention_count: 1,
      },
      getBackupConfig(store),
    )
    store.setSetting('backup_schedule', cfg)

    const run1 = await executeBackup(store, tmpDir, { trigger: 'manual' })
    assert.equal(run1.status, 'completed')
    assert.equal(run1.record_count, 1)
    assert.equal(run1.files.length, 3)

    for (const file of run1.files) {
      assert.equal(file.saved_on_server, true)
      assert.ok(file.size_bytes > 50)
      const resolved = resolveSafeBackupFilePath(tmpDir, run1.id, file.filename)
      assert.ok(resolved && existsSync(resolved))
    }

    // Path traversal must be rejected
    assert.equal(resolveSafeBackupFilePath(tmpDir, '../etc', 'passwd.json'), null)
    assert.equal(resolveSafeBackupFilePath(tmpDir, run1.id, '../evil.json'), null)

    // Second run should prune run1 due to retention_count = 1
    const run2 = await executeBackup(store, tmpDir, { trigger: 'scheduled' })
    assert.equal(run2.status, 'completed')
    const oldFile = resolveSafeBackupFilePath(tmpDir, run1.id, run1.files[0].filename)
    assert.ok(oldFile && !existsSync(oldFile), 'older snapshot should be pruned by retention_count')

    // Deleting run2 removes its files
    const deleted = deleteBackupRun(store, tmpDir, run2.id)
    assert.equal(deleted, true)
    const run2File = resolveSafeBackupFilePath(tmpDir, run2.id, run2.files[0].filename)
    assert.ok(run2File && !existsSync(run2File))
  } finally {
    rmSync(tmpDir, { recursive: true, force: true })
  }
})
