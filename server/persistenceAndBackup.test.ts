import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import type { AddressInfo } from 'node:net'
import { createApiApp } from './app.ts'
import { AuthManager } from './auth.ts'
import {
  applyBackupRestore,
  buildManualBackup,
  executeSelectiveClear,
  inspectBackupRestore,
  parseBackupPayload,
  previewSelectiveClear,
} from './backupRestore.ts'
import { defaultBackupConfig, executeBackup, resolveSafeBackupFilePath } from './backups.ts'
import { getNotificationChannels, defaultChannels } from './notifications.ts'
import { MemoryStore } from './store.ts'
import { createZipBuffer, extractZipEntries } from './zip.ts'

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix))
}

function sampleEvent(overrides: Partial<Parameters<MemoryStore['insertEvent']>[0]> = {}) {
  return {
    ts: '2026-06-01T10:00:00.000Z',
    query: "' OR 1=1 --",
    prediction: 1 as const,
    confidence: 0.98,
    verdict: 'Suspicious',
    attack_type: 'Tautology',
    source_ip: '198.51.100.12',
    method: 'GET',
    path: '/login',
    user_agent: 'test-agent',
    country: 'US',
    region: 'CA',
    city: 'San Jose',
    lat: 37.33,
    lon: -121.88,
    source: 'api',
    alerted: 1 as const,
    detector: 'default-logistic',
    log_line: null,
    log_source: null,
    log_path: null,
    domain: null,
    ...overrides,
  }
}

test('SQLite persists events and AES-256-GCM encrypted notification secrets across restart', () => {
  const dir = makeTempDir('sqlsniffer-sqlite-')
  const dbPath = join(dir, 'sqlsniffer.db')
  const keyPath = join(dir, '.encryption.key')
  try {
    const store1 = new MemoryStore({ dbPath, encryptionKeyPath: keyPath })
    const inserted = store1.insertEvent(sampleEvent())
    const ch = defaultChannels()
    ch.email.enabled = true
    ch.email.password = 'super-secret-smtp-app-password-xyz'
    ch.email.recipients = ['secops@example.com']
    ch.telegram.enabled = true
    ch.telegram.token = '987654321:AAFakeSuperSecretBotToken12345'
    ch.telegram.recipients = [{ chat_id: '112233', name: 'SOC' }]
    store1.setSetting('notifications', ch)
    store1.close()

    // Inspect raw SQLite row to verify secrets are encrypted on disk (never plaintext)
    const rawDb = new DatabaseSync(dbPath)
    rawDb.exec("ALTER TABLE events ADD COLUMN feedback TEXT; CREATE INDEX idx_events_feedback ON events(feedback); UPDATE events SET feedback = 'TP'")
    const row = rawDb.prepare('SELECT value_json, encrypted FROM settings WHERE name = ?').get('notifications') as {
      value_json: string
      encrypted: number
    }
    rawDb.close()
    assert.ok(row && typeof row.value_json === 'string')
    assert.equal(row.encrypted, 1)
    assert.ok(!row.value_json.includes('super-secret-smtp-app-password-xyz'), 'Email password must not be stored in plaintext')
    assert.ok(!row.value_json.includes('AAFakeSuperSecretBotToken12345'), 'Telegram token must not be stored in plaintext')
    assert.ok(row.value_json.includes('enc:v1:'), 'Secrets must use AES-256-GCM enc:v1 envelope')

    // Reopen fresh MemoryStore instance from the same SQLite file
    const store2 = new MemoryStore({ dbPath, encryptionKeyPath: keyPath })
    const loadedEvents = store2.allEvents()
    assert.equal(loadedEvents.length, 1)
    assert.deepEqual(loadedEvents[0], inserted)
    const migratedDb = new DatabaseSync(dbPath, { readOnly: true })
    try {
      assert.ok(!migratedDb.prepare('PRAGMA table_info(events)').all().some((column) => column.name === 'feedback'))
    } finally {
      migratedDb.close()
    }

    const loadedChannels = getNotificationChannels(store2)
    assert.equal(loadedChannels.email.password, 'super-secret-smtp-app-password-xyz')
    assert.equal(loadedChannels.telegram.token, '987654321:AAFakeSuperSecretBotToken12345')
    store2.close()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('ZIP builder & extractor round-trip cleanly and neutralize traversal names', () => {
  const zip = createZipBuffer([
    { name: 'manifest.json', data: Buffer.from('{"ok":true}', 'utf8') },
    { name: 'notes.txt', data: Buffer.from('SQL-Sniffer UTF-8 سلام', 'utf8') },
  ])
  const entries = extractZipEntries(zip)
  assert.equal(entries.find((e) => e.name === 'manifest.json')?.data.toString('utf8'), '{"ok":true}')
  assert.equal(entries.find((e) => e.name === 'notes.txt')?.data.toString('utf8'), 'SQL-Sniffer UTF-8 سلام')

  // Path traversal attempts are sanitized so no extracted entry can escape with '..'
  const evilZip = createZipBuffer([{ name: '../../outside.txt', data: Buffer.from('x', 'utf8') }])
  const evilEntries = extractZipEntries(evilZip)
  assert.equal(evilEntries.length, 1)
  assert.ok(!evilEntries[0].name.includes('..') && !evilEntries[0].name.startsWith('/'))
})

test('Server CSV and JSON exports omit event classification', async () => {
  const dir = makeTempDir('sqlsniffer-export-')
  try {
    const store = new MemoryStore({ dbPath: join(dir, 'sqlsniffer.db'), encryptionKeyPath: join(dir, '.key') })
    const cfg = defaultBackupConfig()
    cfg.formats = ['csv', 'json']
    cfg.destinations = { server: true, telegram: false, email: false }
    cfg.scope = { verdict: 'all', window: 'all', skip_empty: false }
    store.setSetting('backup_schedule', cfg)

    store.insertEvent(sampleEvent())
    store.insertEvent(sampleEvent({ ts: '2026-06-01T11:00:00.000Z', query: 'SELECT 1', prediction: 0, verdict: 'Normal' }))

    const run = await executeBackup(store, dir, { trigger: 'manual' })
    const csvMeta = run.files.find((f) => f.format === 'csv')!
    const jsonMeta = run.files.find((f) => f.format === 'json')!
    const csvPath = resolveSafeBackupFilePath(dir, run.id, csvMeta.filename)!
    const jsonPath = resolveSafeBackupFilePath(dir, run.id, jsonMeta.filename)!

    const csv = readFileSync(csvPath, 'utf8')
    const header = csv.split(/\r?\n/)[0].trim().toLowerCase()
    assert.ok(!header.split(',').includes('feedback'))

    const json = JSON.parse(readFileSync(jsonPath, 'utf8')) as { events: Array<Record<string, unknown>> }
    assert.equal(json.events.length, 2)
    assert.ok(json.events.every((event) => !('feedback' in event)))
    store.close()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('Selective Clear preserves primary Superadmin & token while respecting filters', () => {
  const dir = makeTempDir('sqlsniffer-clear-')
  try {
    const store = new MemoryStore({ dbPath: join(dir, 'sqlsniffer.db'), encryptionKeyPath: join(dir, '.key') })
    const auth = new AuthManager(join(dir, 'auth.json'))
    const setup = auth.bootstrap('rootadmin', 'StrongPass123!')
    auth.claimSuperadmin(setup.user.id, setup.superadminToken)
    const viewer = auth.createUser('analyst1', 'ViewerPass123!')
    assert.ok(viewer.id)

    store.insertEvent(sampleEvent({ ts: '2026-06-01T08:00:00.000Z', query: 'q1' }))
    store.insertEvent(sampleEvent({ ts: '2026-06-01T09:00:00.000Z', query: 'q2', prediction: 0, verdict: 'Normal' }))

    const ch = defaultChannels()
    ch.email.enabled = true
    ch.email.password = 'email-pass'
    ch.email.recipients = ['a@example.com']
    ch.telegram.enabled = true
    ch.telegram.token = '123456:TokenValueHere'
    ch.telegram.recipients = [{ chat_id: '42', name: 'Ops' }]
    store.setSetting('notifications', ch)

    const req = {
      clearAll: false,
      events: { enabled: true, filter: { verdict: 'Normal' as const } },
      connections: { enabled: true, filter: { channel: 'telegram' as const, scope: 'secrets' as const } },
      users: { enabled: true },
    }
    const preview = previewSelectiveClear(store, auth, req)
    assert.equal(preview.items.find((i) => i.category === 'events')?.count, 1)
    assert.equal(preview.items.find((i) => i.category === 'users')?.count, 1)

    const cleared = executeSelectiveClear(store, auth, dir, req)
    assert.equal(cleared.cleared.events, 1)
    assert.equal(store.allEvents().length, 1)
    assert.equal(store.allEvents()[0].query, 'q1')

    // Telegram token cleared, Email password intact
    const afterCh = getNotificationChannels(store)
    assert.equal(afterCh.telegram.token, '')
    assert.equal(afterCh.email.password, 'email-pass')

    // Viewer removed, primary Superadmin & Superadmin token intact
    assert.equal(auth.listUsers().length, 1)
    assert.equal(auth.listUsers()[0].username, 'rootadmin')
    assert.equal(auth.listUsers()[0].isSuperadmin, true)
    assert.equal((auth.exportBackupState().superadminTokenHash ?? '').length > 0, true)
    store.close()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('Manual Backup & Advanced Restore: auto-applies on fresh server, prompts merge on non-conflicting sets, and resolves conflicts item-by-item', () => {
  const dirA = makeTempDir('sqlsniffer-src-')
  const dirB = makeTempDir('sqlsniffer-dst-')
  try {
    // Source server A
    const storeA = new MemoryStore({ dbPath: join(dirA, 'sqlsniffer.db'), encryptionKeyPath: join(dirA, '.key') })
    const authA = new AuthManager(join(dirA, 'auth.json'))
    const setupA = authA.bootstrap('admin', 'AdminPass123!')
    authA.claimSuperadmin(setupA.user.id, setupA.superadminToken)
    authA.createUser('alice', 'AlicePass123!')
    const evA = storeA.insertEvent(sampleEvent({ ts: '2026-06-02T12:00:00.000Z', query: "' UNION SELECT 1--", alerted: 0 }))
    const backup = buildManualBackup(storeA, authA, { format: 'zip' })
    const parsed = parseBackupPayload(backup.buffer)
    assert.equal(parsed.schema, 'sql-sniffer-backup-v2')
    assert.equal(parsed.events?.length, 1)
    assert.equal(parsed.users?.users.length, 2)
    const legacyBundle = { ...parsed, events: [{ ...parsed.events?.[0], feedback: 'TP' }] }
    const parsedLegacy = parseBackupPayload(Buffer.from(JSON.stringify(legacyBundle)))
    assert.deepEqual(parsedLegacy.events, parsed.events)

    // 1. Fresh server B -> zero interaction needed -> auto-restores cleanly
    const storeB = new MemoryStore({ dbPath: join(dirB, 'sqlsniffer.db'), encryptionKeyPath: join(dirB, '.key') })
    const authB = new AuthManager(join(dirB, 'auth.json'))
    const freshInspect = inspectBackupRestore(storeB, authB, parsed)
    assert.equal(freshInspect.isFreshServer, true)
    assert.equal(freshInspect.needsInteraction, false)
    const freshApplied = applyBackupRestore(storeB, authB, parsed, { mode: 'advanced' })
    assert.equal(freshApplied.restored.eventsTotal, 1)
    assert.equal(freshApplied.restored.usersTotal, 2)

    // 2. Non-conflicting divergence: server has [admin, bob], backup has [admin, alice]
    const aliceOnB = authB.listUsers().find((u) => u.username === 'alice')!
    authB.deleteUser(aliceOnB.id)
    authB.createUser('bob', 'BobPass123!')
    const mergeInspect = inspectBackupRestore(storeB, authB, parsed)
    const usersSection = mergeInspect.sections.find((s) => s.section === 'users')
    assert.equal(usersSection?.status, 'merge_choice_needed')
    assert.equal(usersSection?.conflicts.length, 0)

    applyBackupRestore(storeB, authB, parsed, {
      mode: 'advanced',
      sectionStrategies: { users: 'merge' },
    })
    const mergedNames = authB.listUsers().map((u) => u.username).sort()
    assert.deepEqual(mergedNames, ['admin', 'alice', 'bob'])

    const evOnB = storeB.allEvents().find((event) => event.record_key === evA.record_key)!
    storeB.markEventAlerted(evOnB.id)
    const conflictInspect = inspectBackupRestore(storeB, authB, parsed)
    const eventsSection = conflictInspect.sections.find((s) => s.section === 'events')
    assert.equal(eventsSection?.status, 'conflicts')
    assert.equal(eventsSection?.conflicts.length, 1)
    const conflictId = eventsSection!.conflicts[0].id

    applyBackupRestore(storeB, authB, parsed, {
      mode: 'advanced',
      conflictChoices: { [conflictId]: 'backup' },
    })
    assert.equal(storeB.allEvents().find((event) => event.record_key === evA.record_key)?.alerted, evA.alerted)

    storeA.close()
    storeB.close()
  } finally {
    rmSync(dirA, { recursive: true, force: true })
    rmSync(dirB, { recursive: true, force: true })
  }
})

test('HTTP API: Viewer can read events but /api/preferences/* requires Superadmin', async () => {
  const dir = makeTempDir('sqlsniffer-http-pref-')
  const { app, store, auth, stopMonitors } = createApiApp({ authFilePath: join(dir, 'auth.json') })
  const server = app.listen(0, '127.0.0.1')

  try {
    await new Promise<void>((resolve) => server.once('listening', resolve))
    const { port } = server.address() as AddressInfo
    const baseUrl = `http://127.0.0.1:${port}`
    const setup = auth.bootstrap('admin', 'AdminPass123!')
    auth.claimSuperadmin(setup.user.id, setup.superadminToken)
    auth.createUser('viewer1', 'ViewerPass123!')
    const ev = store.insertEvent(sampleEvent())

    // Login as Viewer
    const vLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'viewer1', password: 'ViewerPass123!' }),
    })
    const vCookie = (vLogin.headers.get('set-cookie') || '').split(';')[0]
    assert.ok(vCookie)

    const eventsResponse = await fetch(`${baseUrl}/api/events`, { headers: { Cookie: vCookie } })
    assert.equal(eventsResponse.status, 200)
    const { events } = await eventsResponse.json() as { events: Array<{ id: number }> }
    assert.equal(events[0]?.id, ev.id)
    assert.ok(!('feedback' in events[0]))

    for (const [method, path] of [
      ['GET', '/api/events/feedback/summary'],
      ['PATCH', '/api/events/feedback/batch'],
      ['PATCH', `/api/events/${ev.id}/feedback`],
    ]) {
      const response = await fetch(`${baseUrl}${path}`, { method, headers: { Cookie: vCookie } })
      assert.equal(response.status, 404)
    }

    // Viewer CANNOT call /api/preferences/clear/preview
    const prefRes = await fetch(`${baseUrl}/api/preferences/clear/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: vCookie },
      body: JSON.stringify({ clearAll: true }),
    })
    assert.equal(prefRes.status, 403)

    // Health exposes enriched SQLite & active model telemetry
    const healthRes = await fetch(`${baseUrl}/api/health`)
    const healthJson = (await healthRes.json()) as { db_engine: string; active_model_id: string; events_count: number }
    assert.equal(healthJson.db_engine, 'sqlite')
    assert.equal(healthJson.active_model_id, 'default-logistic')
    assert.equal(healthJson.events_count, 1)
  } finally {
    stopMonitors()
    server.closeAllConnections()
    await new Promise<void>((resolve) => server.close(() => resolve()))
    rmSync(dir, { recursive: true, force: true })
  }
})

test('Native SQLite .db backup and .zip-with-.db round-trip cleanly and Simple mode with simpleMerge=false replaces existing data', () => {
  const dirA = makeTempDir('sqlsniffer-db-src-')
  const dirB = makeTempDir('sqlsniffer-db-dst-')
  try {
    const storeA = new MemoryStore({ dbPath: join(dirA, 'sqlsniffer.db'), encryptionKeyPath: join(dirA, '.key') })
    const authA = new AuthManager(join(dirA, 'auth.json'))
    const setupA = authA.bootstrap('admin', 'AdminPass123!')
    authA.claimSuperadmin(setupA.user.id, setupA.superadminToken)
    authA.createUser('analystA', 'AnalystPass123!')
    storeA.insertEvent(sampleEvent({ ts: '2026-06-05T10:00:00.000Z', query: "' OR 'a'='a" }))
    storeA.insertEvent(sampleEvent({ ts: '2026-06-05T10:05:00.000Z', query: 'SELECT * FROM items', prediction: 0, verdict: 'Normal' }))

    // 1. Native .db format produces valid SQLite header and round-trips through parseBackupPayload
    const dbBackup = buildManualBackup(storeA, authA, { format: 'db' })
    assert.equal(dbBackup.format, 'db')
    assert.ok(dbBackup.filename.endsWith('.db'))
    assert.equal(dbBackup.buffer.subarray(0, 16).toString('utf8'), 'SQLite format 3\0')
    const parsedDb = parseBackupPayload(dbBackup.buffer)
    assert.equal(parsedDb.schema, 'sql-sniffer-backup-v2')
    assert.equal(parsedDb.events?.length, 2)
    assert.equal(parsedDb.users?.users.length, 2)

    // 2. ZIP format embeds sqlsniffer-backup.db + manifest.json and round-trips cleanly
    const zipBackup = buildManualBackup(storeA, authA, { format: 'zip' })
    const zipEntries = extractZipEntries(zipBackup.buffer)
    assert.ok(zipEntries.some((e) => e.name === 'sqlsniffer-backup.db'), 'ZIP backup must embed native SQLite .db file')
    assert.ok(zipEntries.some((e) => e.name === 'manifest.json'), 'ZIP backup must include manifest.json')
    const parsedZip = parseBackupPayload(zipBackup.buffer)
    assert.equal(parsedZip.events?.length, 2)

    // 3. Simple mode with simpleMerge=false replaces existing server data cleanly (even if simplePreference='server')
    const storeB = new MemoryStore({ dbPath: join(dirB, 'sqlsniffer.db'), encryptionKeyPath: join(dirB, '.key') })
    const authB = new AuthManager(join(dirB, 'auth.json'))
    const setupB = authB.bootstrap('admin', 'AdminPass123!')
    authB.claimSuperadmin(setupB.user.id, setupB.superadminToken)
    authB.createUser('extraUserOnServer', 'ServerUserPass123!')
    storeB.insertEvent(sampleEvent({ ts: '2026-06-06T09:00:00.000Z', query: 'SELECT only_on_server', prediction: 0, verdict: 'Normal' }))

    applyBackupRestore(storeB, authB, parsedDb, {
      mode: 'simple',
      simpleMerge: false,
      simplePreference: 'server',
    })

    const usersAfterReplace = authB.listUsers().map((u) => u.username).sort()
    assert.deepEqual(usersAfterReplace, ['admin', 'analystA'])
    const eventsAfterReplace = storeB.allEvents()
    assert.equal(eventsAfterReplace.length, 2)
    assert.ok(eventsAfterReplace.every((e) => e.query !== 'SELECT only_on_server'))

    storeA.close()
    storeB.close()
  } finally {
    rmSync(dirA, { recursive: true, force: true })
    rmSync(dirB, { recursive: true, force: true })
  }
})


