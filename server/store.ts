import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { protectSettingForStorage, resolveEncryptionKey, unprotectSettingFromStorage } from './crypto.ts'
import { DEFAULT_MODEL_ID, type DatasetRow, type EvaluationMetrics, type PortableModel } from './ml.ts'
import { SessionStore } from './sessionStore.ts'

export interface StoredEvent {
  id: number
  ts: string
  query: string
  prediction: 0 | 1
  confidence: number
  verdict: 'Suspicious' | 'Normal' | string
  attack_type: string | null
  source_ip: string | null
  method: string | null
  path: string | null
  user_agent: string | null
  country: string | null
  region: string | null
  city: string | null
  lat: number | null
  lon: number | null
  source: string | null
  alerted: 0 | 1
  record_key: string
  detector: string | null
  log_line: string | null
  log_source?: string | null
  log_path?: string | null
  domain?: string | null
}

export interface TestResult extends EvaluationMetrics {
  id: string
  created: string
  source: string
  excluded: number
}

export interface ModelRunMeta {
  id: string
  name: string
  algorithm: string
  created: string
  file: string
  percent: number
  strategy: string
  seed: number
  training_rows: number
  holdout_rows: number
  overlap: number
  tests: TestResult[]
}

export interface ModelRunData {
  model: PortableModel
  holdout: DatasetRow[]
  fingerprints: string[]
}

export interface PortableRun extends ModelRunData {
  run: ModelRunMeta
}

export interface StorageSnapshot {
  events: StoredEvent[]
  runs: PortableRun[]
  active: string
  active_chosen: boolean
}

export interface EventFilterParams {
  verdict?: string
  attack_type?: string
  search?: string
  from?: string
  until?: string
  alerted?: string
  before_id?: number
  sources?: string[]
  min_risk?: number
}

export interface TelemetrySourceOption {
  id: string
  label: string
  sublabel?: string
  kind: 'query_scan' | 'log'
  count: number
}

export function getEventSourceKey(ev: {
  source?: string | null
  log_source?: string | null
  log_path?: string | null
}): string {
  if (ev.log_path && ev.log_path.trim()) return `log:${ev.log_path.trim()}`
  if (ev.source === 'monitor' || ev.source === 'access_log') {
    const label = ev.log_source?.trim()
    return label ? `log_name:${label}` : 'log_name:Server Log Monitor'
  }
  return 'query_scan'
}

export function isQueryScanEvent(ev: {
  source?: string | null
  log_source?: string | null
  log_path?: string | null
}): boolean {
  return getEventSourceKey(ev) === 'query_scan'
}

export interface ClearEventsFilter {
  from?: string | null
  until?: string | null
  verdict?: 'all' | 'Suspicious' | 'Normal'
  alerted?: 'all' | 'alerted' | 'unalerted'
  sources?: string[]
}

export function eventTimestamp(date = new Date()): string {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z')
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) {
    return '[' + value.map(stableJson).join(',') + ']'
  }
  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>
    return (
      '{' +
      Object.keys(obj)
        .sort()
        .map((k) => JSON.stringify(k) + ':' + stableJson(obj[k]))
        .join(',') +
      '}'
    )
  }
  return JSON.stringify(value ?? null)
}

export const MAX_STORED_EVENTS = 50_000

export interface StoreOptions {
  maxEvents?: number
  dbPath?: string | null
  encryptionKeyPath?: string
}

interface SqliteEventRow {
  id: number
  ts: string
  query: string
  prediction: number
  confidence: number
  verdict: string
  attack_type: string | null
  source_ip: string | null
  method: string | null
  path: string | null
  user_agent: string | null
  country: string | null
  region: string | null
  city: string | null
  lat: number | null
  lon: number | null
  source: string | null
  alerted: number
  record_key: string
  detector: string | null
  log_line: string | null
  log_source: string | null
  log_path: string | null
  domain: string | null
}

export function matchesClearEventFilter(ev: StoredEvent, filter: ClearEventsFilter): boolean {
  if (filter.verdict && filter.verdict !== 'all') {
    if (ev.verdict !== filter.verdict) return false
  }
  if (filter.alerted === 'alerted' && ev.alerted !== 1) return false
  if (filter.alerted === 'unalerted' && ev.alerted === 1) return false
  if (filter.from && ev.ts < filter.from) return false
  if (filter.until && ev.ts > filter.until) return false
  if (Array.isArray(filter.sources) && filter.sources.length > 0) {
    if (!filter.sources.includes(getEventSourceKey(ev))) return false
  }
  return true
}

export class MemoryStore {
  private events: StoredEvent[] = []
  private nextEventId = 1
  private maxEvents: number
  private settings = new Map<string, unknown>()
  private runMeta = new Map<string, ModelRunMeta>()
  private runOrder: string[] = []
  private runData = new Map<string, ModelRunData>()
  private runTests = new Map<string, TestResult[]>()
  private db: DatabaseSync | null = null
  private dbPath: string | null = null
  private encryptionKey: Buffer | null = null

  constructor(options: StoreOptions = {}) {
    this.maxEvents = Math.max(1, Math.trunc(options.maxEvents ?? MAX_STORED_EVENTS))
    if (options.dbPath) {
      this.dbPath = options.dbPath === ':memory:' ? ':memory:' : resolve(options.dbPath)
      const keyPath =
        options.encryptionKeyPath ??
        (this.dbPath !== ':memory:' ? resolve(dirname(this.dbPath), '.encryption.key') : undefined)
      this.encryptionKey = resolveEncryptionKey(keyPath)
      this.initSqlite(this.dbPath)
    }
  }

  private initSqlite(dbPath: string): void {
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true })
    }
    const db = new DatabaseSync(dbPath)
    this.db = db
    db.exec('PRAGMA journal_mode = WAL')
    db.exec('PRAGMA foreign_keys = ON')
    db.exec('PRAGMA synchronous = NORMAL')
    db.exec(`
      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY,
        ts TEXT NOT NULL,
        query TEXT NOT NULL,
        prediction INTEGER NOT NULL,
        confidence REAL NOT NULL,
        verdict TEXT NOT NULL,
        attack_type TEXT,
        source_ip TEXT,
        method TEXT,
        path TEXT,
        user_agent TEXT,
        country TEXT,
        region TEXT,
        city TEXT,
        lat REAL,
        lon REAL,
        source TEXT,
        alerted INTEGER NOT NULL DEFAULT 0,
        record_key TEXT NOT NULL UNIQUE,
        detector TEXT,
        log_line TEXT,
        log_source TEXT,
        log_path TEXT,
        domain TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
      CREATE INDEX IF NOT EXISTS idx_events_verdict ON events(verdict);

      CREATE TABLE IF NOT EXISTS settings (
        name TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        encrypted INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS model_runs (
        id TEXT PRIMARY KEY,
        sort_order INTEGER NOT NULL,
        meta_json TEXT NOT NULL,
        data_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS model_tests (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        sort_order INTEGER NOT NULL,
        test_json TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES model_runs(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_model_tests_run_id ON model_tests(run_id);
    `)

    const columns = db.prepare('PRAGMA table_info(events)').all()
    if (columns.some((column) => column.name === 'feedback')) {
      db.exec('BEGIN IMMEDIATE')
      try {
        const currentColumns = db.prepare('PRAGMA table_info(events)').all()
        if (currentColumns.some((column) => column.name === 'feedback')) {
          db.exec('DROP INDEX IF EXISTS idx_events_feedback; ALTER TABLE events DROP COLUMN feedback')
        }
        db.exec('COMMIT')
      } catch (err) {
        db.exec('ROLLBACK')
        throw err
      }
    }

    this.loadFromSqlite()
  }

  private loadFromSqlite(): void {
    if (!this.db) return

    const eventRows = this.db.prepare('SELECT * FROM events ORDER BY id ASC').all() as unknown as SqliteEventRow[]
    this.events = eventRows.map((row) => ({
      id: Number(row.id),
      ts: row.ts,
      query: row.query,
      prediction: row.prediction === 1 ? 1 : 0,
      confidence: Number(row.confidence),
      verdict: row.verdict,
      attack_type: row.attack_type ?? null,
      source_ip: row.source_ip ?? null,
      method: row.method ?? null,
      path: row.path ?? null,
      user_agent: row.user_agent ?? null,
      country: row.country ?? null,
      region: row.region ?? null,
      city: row.city ?? null,
      lat: row.lat === null || row.lat === undefined ? null : Number(row.lat),
      lon: row.lon === null || row.lon === undefined ? null : Number(row.lon),
      source: row.source ?? null,
      alerted: row.alerted === 1 ? 1 : 0,
      record_key: row.record_key,
      detector: row.detector ?? null,
      log_line: row.log_line ?? null,
      log_source: row.log_source ?? null,
      log_path: row.log_path ?? null,
      domain: row.domain ?? null,
    }))
    this.nextEventId = this.events.length > 0 ? this.events[this.events.length - 1].id + 1 : 1

    const settingRows = this.db
      .prepare('SELECT name, value_json FROM settings')
      .all() as Array<{ name: string; value_json: string }>
    for (const row of settingRows) {
      try {
        const value = this.encryptionKey
          ? unprotectSettingFromStorage(row.name, row.value_json, this.encryptionKey)
          : JSON.parse(row.value_json)
        this.settings.set(row.name, value)
      } catch {
        // Ignore corrupted individual setting rows
      }
    }

    const runRows = this.db
      .prepare('SELECT id, meta_json, data_json FROM model_runs ORDER BY sort_order ASC')
      .all() as Array<{ id: string; meta_json: string; data_json: string }>
    for (const row of runRows) {
      try {
        const meta = JSON.parse(row.meta_json) as ModelRunMeta
        const data = JSON.parse(row.data_json) as ModelRunData
        this.runMeta.set(row.id, { ...meta, tests: [] })
        this.runData.set(row.id, data)
        this.runTests.set(row.id, [])
        this.runOrder.push(row.id)
      } catch {
        // Ignore corrupted model run row
      }
    }

    const testRows = this.db
      .prepare('SELECT run_id, test_json FROM model_tests ORDER BY sort_order ASC')
      .all() as Array<{ run_id: string; test_json: string }>
    for (const row of testRows) {
      try {
        const test = JSON.parse(row.test_json) as TestResult
        const list = this.runTests.get(row.run_id)
        if (list) list.push(test)
      } catch {
        // Ignore corrupted test row
      }
    }
  }

  isPersistent(): boolean {
    return this.db !== null
  }

  getDbPath(): string | null {
    return this.dbPath
  }

  createSessionStore(): SessionStore | undefined {
    return this.db ? new SessionStore(this.db) : undefined
  }

  close(): void {
    if (this.db) {
      try {
        this.db.close()
      } catch {
        // ignore close errors
      }
      this.db = null
    }
  }

  getSetting<T>(name: string, fallback: T): T {
    return this.settings.has(name) ? (this.settings.get(name) as T) : fallback
  }

  hasSetting(name: string): boolean {
    return this.settings.has(name)
  }

  getAllSettings(): Record<string, unknown> {
    const out: Record<string, unknown> = {}
    for (const [k, v] of this.settings.entries()) {
      out[k] = structuredClone(v)
    }
    return out
  }

  setSetting(name: string, value: unknown): void {
    this.settings.set(name, value)
    if (this.db && this.encryptionKey) {
      const { serialized, encrypted } = protectSettingForStorage(name, value, this.encryptionKey)
      this.db
        .prepare(
          `INSERT INTO settings (name, value_json, encrypted, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(name) DO UPDATE SET
             value_json = excluded.value_json,
             encrypted = excluded.encrypted,
             updated_at = excluded.updated_at`,
        )
        .run(name, serialized, encrypted ? 1 : 0, eventTimestamp())
    }
  }

  deleteSetting(name: string): void {
    this.settings.delete(name)
    if (this.db) {
      this.db.prepare('DELETE FROM settings WHERE name = ?').run(name)
    }
  }

  activeModel(): string {
    return this.getSetting<string>('active_model', DEFAULT_MODEL_ID)
  }

  private persistEventInsert(event: StoredEvent): void {
    if (!this.db) return
    this.db
      .prepare(
        `INSERT OR REPLACE INTO events (
          id, ts, query, prediction, confidence, verdict, attack_type, source_ip, method, path,
          user_agent, country, region, city, lat, lon, source, alerted, record_key, detector,
          log_line, log_source, log_path, domain
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        event.id,
        event.ts,
        event.query,
        event.prediction,
        event.confidence,
        event.verdict,
        event.attack_type ?? null,
        event.source_ip ?? null,
        event.method ?? null,
        event.path ?? null,
        event.user_agent ?? null,
        event.country ?? null,
        event.region ?? null,
        event.city ?? null,
        event.lat ?? null,
        event.lon ?? null,
        event.source ?? null,
        event.alerted,
        event.record_key,
        event.detector ?? null,
        event.log_line ?? null,
        event.log_source ?? null,
        event.log_path ?? null,
        event.domain ?? null,
      )
  }

  insertEvent(input: Omit<StoredEvent, 'id' | 'record_key'> & { record_key?: string }): StoredEvent {
    const event: StoredEvent = {
      query: input.query,
      prediction: input.prediction,
      confidence: input.confidence,
      verdict: input.verdict,
      attack_type: input.attack_type,
      source_ip: input.source_ip,
      method: input.method,
      path: input.path,
      user_agent: input.user_agent,
      country: input.country,
      region: input.region,
      city: input.city,
      lat: input.lat,
      lon: input.lon,
      source: input.source,
      detector: input.detector,
      log_line: input.log_line,
      log_source: input.log_source,
      log_path: input.log_path,
      domain: input.domain,
      id: this.nextEventId++,
      ts: input.ts || eventTimestamp(),
      record_key: input.record_key || randomUUID().replace(/-/g, ''),
      alerted: input.alerted === 1 ? 1 : 0,
    }
    this.events.push(event)
    this.persistEventInsert(event)
    if (this.events.length > this.maxEvents) {
      const overflow = this.events.length - this.maxEvents
      const removed = this.events.splice(0, overflow)
      if (this.db && removed.length > 0) {
        const maxRemovedId = removed[removed.length - 1].id
        this.db.prepare('DELETE FROM events WHERE id <= ?').run(maxRemovedId)
      }
    }
    return event
  }

  getEventById(eventId: number): StoredEvent | null {
    return this.events.find((ev) => ev.id === eventId) ?? null
  }

  deleteEventById(eventId: number): boolean {
    const idx = this.events.findIndex((ev) => ev.id === eventId)
    if (idx < 0) return false
    this.events.splice(idx, 1)
    if (this.events.length === 0) {
      this.nextEventId = 1
    }
    if (this.db) {
      this.db.prepare('DELETE FROM events WHERE id = ?').run(eventId)
    }
    return true
  }

  allEvents(): StoredEvent[] {
    return [...this.events]
  }

  markEventAlerted(eventId: number): void {
    const found = this.events.find((ev) => ev.id === eventId)
    if (found) {
      found.alerted = 1
      if (this.db) {
        this.db.prepare('UPDATE events SET alerted = 1 WHERE id = ?').run(eventId)
      }
    }
  }

  clearEvents(): number {
    const count = this.events.length
    this.events = []
    this.nextEventId = 1
    if (this.db) {
      this.db.prepare('DELETE FROM events').run()
    }
    return count
  }

  countEventsByFilter(filter: ClearEventsFilter = {}): number {
    let count = 0
    for (const ev of this.events) {
      if (matchesClearEventFilter(ev, filter)) count++
    }
    return count
  }

  deleteEventsByFilter(filter: ClearEventsFilter = {}): number {
    const keep: StoredEvent[] = []
    const deletedIds: number[] = []
    for (const ev of this.events) {
      if (matchesClearEventFilter(ev, filter)) {
        deletedIds.push(ev.id)
      } else {
        keep.push(ev)
      }
    }
    if (deletedIds.length === 0) return 0
    this.events = keep
    if (this.events.length === 0) {
      this.nextEventId = 1
    }
    if (this.db) {
      if (keep.length === 0) {
        this.db.prepare('DELETE FROM events').run()
      } else {
        this.db.exec('BEGIN')
        try {
          const stmt = this.db.prepare('DELETE FROM events WHERE id = ?')
          for (const id of deletedIds) {
            stmt.run(id)
          }
          this.db.exec('COMMIT')
        } catch (err) {
          this.db.exec('ROLLBACK')
          throw err
        }
      }
    }
    return deletedIds.length
  }

  replaceEvents(events: Array<Omit<StoredEvent, 'id' | 'record_key'> & { record_key?: string }>): void {
    const sorted = [...events].sort((a, b) => Date.parse(a.ts || '') - Date.parse(b.ts || ''))
    this.events = []
    this.nextEventId = 1
    if (this.db) {
      this.db.exec('BEGIN')
      try {
        this.db.prepare('DELETE FROM events').run()
        for (const ev of sorted) {
          this.insertEvent(ev)
        }
        this.db.exec('COMMIT')
      } catch (err) {
        this.db.exec('ROLLBACK')
        throw err
      }
    } else {
      for (const ev of sorted) {
        this.insertEvent(ev)
      }
    }
  }

  eventPage(limit: number, offset: number, filters: EventFilterParams = {}): { events: StoredEvent[]; total: number } {
    const search = filters.search?.trim().toLowerCase() || ''
    const allowedSources = filters.sources !== undefined ? new Set(filters.sources) : null
    const filtered: StoredEvent[] = []

    for (let i = this.events.length - 1; i >= 0; i--) {
      const ev = this.events[i]
      if (allowedSources && !allowedSources.has(getEventSourceKey(ev))) continue
      if (filters.verdict === 'Suspicious' || filters.verdict === 'Normal') {
        if (ev.verdict !== filters.verdict) continue
      }
      if (filters.attack_type && filters.verdict === 'Suspicious') {
        if (ev.prediction !== 1 || ev.attack_type !== filters.attack_type) continue
      }
      if (filters.min_risk !== undefined && ev.confidence * 100 + 1e-9 < filters.min_risk) continue
      if (search) {
        const haystacks = [
          ev.query,
          ev.path,
          ev.source_ip,
          ev.attack_type,
          ev.method,
          ev.verdict,
          ev.log_source,
          ev.log_path,
          ev.domain,
        ]
        if (!haystacks.some((h) => (h ?? '').toLowerCase().includes(search))) continue
      }
      if (filters.from && ev.ts < filters.from) continue
      if (filters.until && ev.ts >= filters.until) continue
      if (filters.alerted === '0' || filters.alerted === '1') {
        if ((ev.alerted ?? 0) !== Number(filters.alerted)) continue
      }
      if (filters.before_id !== undefined && ev.id >= filters.before_id) continue
      filtered.push(ev)
    }

    return {
      events: filtered.slice(offset, offset + limit),
      total: filtered.length,
    }
  }

  getStats(now = new Date(), allowedSources?: string[] | null) {
    const sourceFilter = Array.isArray(allowedSources) ? new Set(allowedSources) : null
    const scopedEvents = sourceFilter
      ? this.events.filter((ev) => sourceFilter.has(getEventSourceKey(ev)))
      : this.events
    const total = scopedEvents.length
    let attacks = 0
    let alerts = 0
    const byTypeMap = new Map<string, number>()
    const byCountryMap = new Map<string, number>()
    const topIpMap = new Map<string, { count: number; country: string | null }>()
    const bucketMap = new Map<number, { attacks: number; normal: number }>()

    const BUCKET_MS = 30 * 60 * 1000
    const endBucketMs = Math.floor(now.getTime() / BUCKET_MS) * BUCKET_MS
    const startBucketMs = endBucketMs - 24 * 60 * 60 * 1000
    const start = new Date(now.getTime() - 24 * 60 * 60 * 1000)
    const startIso = eventTimestamp(start)
    const nowIso = eventTimestamp(now)

    for (const ev of scopedEvents) {
      if (ev.prediction === 1) {
        attacks++
        const typeKey = ev.attack_type || 'Unknown'
        byTypeMap.set(typeKey, (byTypeMap.get(typeKey) ?? 0) + 1)

        const countryKey = ev.country || 'Unknown'
        byCountryMap.set(countryKey, (byCountryMap.get(countryKey) ?? 0) + 1)

        const ipKey = ev.source_ip || '?'
        const existingIp = topIpMap.get(ipKey)
        if (existingIp) existingIp.count++
        else topIpMap.set(ipKey, { count: 1, country: ev.country })
      }
      if (ev.alerted === 1) alerts++

      if (ev.ts >= startIso && ev.ts <= nowIso) {
        const parsedMs = Date.parse(ev.ts)
        if (Number.isFinite(parsedMs)) {
          const bucketMs = Math.floor(parsedMs / BUCKET_MS) * BUCKET_MS
          const clampedMs = Math.max(startBucketMs, Math.min(endBucketMs, bucketMs))
          const b = bucketMap.get(clampedMs) ?? { attacks: 0, normal: 0 }
          if (ev.prediction === 1) b.attacks++
          else b.normal++
          bucketMap.set(clampedMs, b)
        }
      }
    }

    const normal = total - attacks
    const timeseries: Array<{ bucket: string; hour: string; attacks: number; normal: number }> = []
    for (let ms = startBucketMs; ms <= endBucketMs; ms += BUCKET_MS) {
      const d = new Date(ms)
      const counts = bucketMap.get(ms) ?? { attacks: 0, normal: 0 }
      const hh = String(d.getUTCHours()).padStart(2, '0')
      const mm = String(d.getUTCMinutes()).padStart(2, '0')
      timeseries.push({
        bucket: eventTimestamp(d),
        hour: `${hh}:${mm}`,
        attacks: counts.attacks,
        normal: counts.normal,
      })
    }

    const by_type = Array.from(byTypeMap.entries())
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count)

    const by_country = Array.from(byCountryMap.entries())
      .map(([country, count]) => ({ country, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10)

    const top_ips = Array.from(topIpMap.entries())
      .map(([ip, info]) => ({ ip, count: info.count, country: info.country }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8)

    return {
      totals: {
        requests: total,
        attacks,
        normal,
        alerts,
        attack_rate: total > 0 ? Math.round((1000 * attacks) / total) / 10 : 0.0,
      },
      last_24h: {
        attacks: timeseries.reduce((sum, pt) => sum + pt.attacks, 0),
      },
      timeseries,
      by_type,
      by_country,
      top_ips,
    }
  }

  modelRuns(): ModelRunMeta[] {
    return [...this.runOrder].reverse().map((id) => ({
      ...this.runMeta.get(id)!,
      tests: [...(this.runTests.get(id) ?? [])],
    }))
  }

  portableModelRuns(): PortableRun[] {
    return this.modelRuns().map((run) => ({
      run,
      ...this.modelRun(run.id),
    }))
  }

  hasModelRun(runId: string): boolean {
    return this.runData.has(runId)
  }

  modelRun(runId: string): ModelRunData {
    const data = this.runData.get(runId)
    if (!data) throw new Error('The selected training was not found.')
    return data
  }

  private persistRunTests(runId: string): void {
    if (!this.db) return
    const tests = this.runTests.get(runId) ?? []
    this.db.prepare('DELETE FROM model_tests WHERE run_id = ?').run(runId)
    const stmt = this.db.prepare(
      'INSERT INTO model_tests (id, run_id, sort_order, test_json) VALUES (?, ?, ?, ?)',
    )
    tests.forEach((test, idx) => {
      stmt.run(test.id, runId, idx, JSON.stringify(test))
    })
  }

  saveModelRun(run: ModelRunMeta, data: ModelRunData): void {
    const cleanMeta: ModelRunMeta = { ...run, tests: [] }
    this.runMeta.set(run.id, cleanMeta)
    this.runData.set(run.id, data)
    this.runTests.set(run.id, [])
    this.runOrder = this.runOrder.filter((id) => id !== run.id)
    this.runOrder.push(run.id)
    if (this.db) {
      const sortOrder = this.runOrder.length - 1
      this.db
        .prepare(
          `INSERT OR REPLACE INTO model_runs (id, sort_order, meta_json, data_json)
           VALUES (?, ?, ?, ?)`,
        )
        .run(run.id, sortOrder, JSON.stringify(cleanMeta), JSON.stringify(data))
    }
  }

  addModelTest(runId: string, result: TestResult): void {
    const existing = this.runTests.get(runId)
    if (!existing) throw new Error('The selected training was not found.')
    existing.unshift(result)
    this.persistRunTests(runId)
  }

  deleteModelRun(runId: string): boolean {
    if (!this.runMeta.has(runId)) return false
    this.runMeta.delete(runId)
    this.runData.delete(runId)
    this.runTests.delete(runId)
    this.runOrder = this.runOrder.filter((id) => id !== runId)
    if (this.db) {
      this.db.prepare('DELETE FROM model_runs WHERE id = ?').run(runId)
    }
    if (this.activeModel() === runId) {
      this.setSetting('active_model', DEFAULT_MODEL_ID)
    }
    return true
  }

  clearAllModelRuns(): number {
    const count = this.runOrder.length
    const active = this.activeModel()
    const wasCustomActive = this.runMeta.has(active)
    this.runMeta.clear()
    this.runData.clear()
    this.runTests.clear()
    this.runOrder = []
    if (this.db) {
      this.db.prepare('DELETE FROM model_tests').run()
      this.db.prepare('DELETE FROM model_runs').run()
    }
    if (wasCustomActive) {
      this.setSetting('active_model', DEFAULT_MODEL_ID)
    }
    return count
  }

  replaceModelRuns(runs: PortableRun[], activeModel?: string): void {
    this.runMeta.clear()
    this.runData.clear()
    this.runTests.clear()
    this.runOrder = []
    if (this.db) {
      this.db.prepare('DELETE FROM model_tests').run()
      this.db.prepare('DELETE FROM model_runs').run()
    }
    for (const portable of [...runs].reverse()) {
      const run = portable.run
      this.saveModelRun(
        { ...run, tests: [] },
        {
          model: portable.model,
          holdout: portable.holdout,
          fingerprints: portable.fingerprints,
        },
      )
      for (const test of [...(run.tests ?? [])].reverse()) {
        this.addModelTest(run.id, test)
      }
    }
    if (activeModel !== undefined) {
      this.setSetting('active_model', activeModel)
    }
  }

  readSnapshot(): { data: StorageSnapshot; revision: string } {
    const events = [...this.events].reverse()
    const runs: PortableRun[] = this.portableModelRuns()
    const chosen = this.hasSetting('active_model') ? this.getSetting<string>('active_model', DEFAULT_MODEL_ID) : null
    const data: StorageSnapshot = {
      events,
      runs,
      active: chosen || DEFAULT_MODEL_ID,
      active_chosen: chosen !== null,
    }
    const revision = createHash('sha256').update(stableJson(data), 'utf8').digest('hex')
    return { data, revision }
  }

  replaceSnapshot(snapshot: StorageSnapshot, expectedRevision: string): { ok: true } | { ok: false; reason: 'conflict' } {
    const { revision } = this.readSnapshot()
    if (expectedRevision !== revision) {
      return { ok: false, reason: 'conflict' }
    }
    const sanitizedEvents = snapshot.events.map((ev) => {
      const pred: 0 | 1 = ev.prediction === 1 ? 1 : 0
      const conf = Number.isFinite(ev.confidence) ? Math.max(0, Math.min(1, ev.confidence)) : 0
      return {
        ts: typeof ev.ts === 'string' ? ev.ts.slice(0, 64) : eventTimestamp(),
        query: typeof ev.query === 'string' ? ev.query : '',
        prediction: pred,
        confidence: conf,
        verdict: typeof ev.verdict === 'string' ? ev.verdict.slice(0, 32) : pred === 1 ? 'Suspicious' : 'Normal',
        attack_type: typeof ev.attack_type === 'string' ? ev.attack_type.slice(0, 80) : null,
        source_ip: typeof ev.source_ip === 'string' ? ev.source_ip.slice(0, 64) : null,
        method: typeof ev.method === 'string' ? ev.method.slice(0, 16) : null,
        path: typeof ev.path === 'string' ? ev.path.slice(0, 2048) : null,
        user_agent: typeof ev.user_agent === 'string' ? ev.user_agent.slice(0, 512) : null,
        country: typeof ev.country === 'string' ? ev.country.slice(0, 64) : null,
        region: typeof ev.region === 'string' ? ev.region.slice(0, 120) : null,
        city: typeof ev.city === 'string' ? ev.city.slice(0, 120) : null,
        lat: typeof ev.lat === 'number' && Number.isFinite(ev.lat) ? ev.lat : null,
        lon: typeof ev.lon === 'number' && Number.isFinite(ev.lon) ? ev.lon : null,
        source: typeof ev.source === 'string' ? ev.source.slice(0, 64) : null,
        alerted: (ev.alerted === 1 ? 1 : 0) as 0 | 1,
        record_key: typeof ev.record_key === 'string' ? ev.record_key.slice(0, 100) : undefined,
        detector: typeof ev.detector === 'string' ? ev.detector.slice(0, 80) : null,
        log_line: typeof ev.log_line === 'string' ? ev.log_line.slice(0, 4096) : null,
        log_source: typeof ev.log_source === 'string' ? ev.log_source.slice(0, 120) : null,
        log_path: typeof ev.log_path === 'string' ? ev.log_path.slice(0, 512) : null,
        domain: typeof ev.domain === 'string' ? ev.domain.slice(0, 253) : null,
      }
    })
    this.replaceEvents(sanitizedEvents)
    this.replaceModelRuns(snapshot.runs, snapshot.active_chosen ? snapshot.active : undefined)
    if (!snapshot.active_chosen) {
      this.deleteSetting('active_model')
    }
    return { ok: true }
  }
}
