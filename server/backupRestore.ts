import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { AuthBackupState, AuthManager, AuthUserRecord } from './auth.ts'
import {
  countBackupsByFilter,
  defaultBackupConfig,
  deleteBackupsByFilter,
  getBackupConfig,
  getBackupHistory,
  type BackupRunRecord,
  type BackupScheduleConfig,
  type ClearBackupsFilter,
} from './backups.ts'
import type { CustomLogSourceEntry } from './logDiscovery.ts'
import { DEFAULT_MODEL_ID, validateModel } from './ml.ts'
import {
  defaultChannels,
  getEmailRecipients,
  getNotificationChannels,
  getTelegramRecipients,
  type EmailChannelConfig,
  type NotificationChannels,
  type TelegramChannelConfig,
} from './notifications.ts'
import {
  matchesClearEventFilter,
  type ClearEventsFilter,
  type MemoryStore,
  type PortableRun,
  type StoredEvent,
} from './store.ts'
import { createZipBuffer, extractZipEntries, isZipBuffer } from './zip.ts'

export type DataCategory = 'events' | 'connections' | 'backups' | 'users' | 'models' | 'log_sources'

export const ALL_DATA_CATEGORIES: DataCategory[] = [
  'events',
  'connections',
  'backups',
  'users',
  'models',
  'log_sources',
]

export interface ConnectionClearFilter {
  channel?: 'all' | 'email' | 'telegram'
  scope?: 'all' | 'secrets' | 'recipients'
}

export interface SelectiveClearRequest {
  clearAll?: boolean
  events?: { enabled: boolean; filter?: ClearEventsFilter }
  connections?: { enabled: boolean; filter?: ConnectionClearFilter }
  backups?: { enabled: boolean; filter?: ClearBackupsFilter }
  users?: { enabled: boolean }
  models?: { enabled: boolean }
  log_sources?: { enabled: boolean }
}

export interface ClearPreviewItem {
  category: DataCategory
  label: string
  count: number
  unit: string
  filterSummary: string
  note?: string
}

export interface SelectiveClearPreview {
  clearAll: boolean
  items: ClearPreviewItem[]
  totalAffected: number
}

export interface SelectiveClearResult {
  cleared: {
    events: number
    connections: string[]
    backupRuns: number
    backupFiles: number
    backupScheduleReset: boolean
    usersRemoved: number
    preservedSuperadmin: string | null
    modelsRemoved: number
    logSourcesCleared: boolean
  }
  summary: string[]
}

export interface ManualBackupRequest {
  categories?: Partial<Record<DataCategory, boolean>>
  eventsFilter?: ClearEventsFilter
  connectionsFilter?: ConnectionClearFilter
  format?: 'db' | 'zip' | 'json'
}

export interface BackupLogSourcesPayload {
  custom_sources: CustomLogSourceEntry[]
  saved_monitor: { source?: string; sources?: string[]; parameter?: string }
}

export interface BackupBackupsPayload {
  schedule: BackupScheduleConfig
  history: BackupRunRecord[]
}

export interface BackupModelsPayload {
  active_model: string
  runs: PortableRun[]
}

export interface ManualBackupBundle {
  schema: 'sql-sniffer-backup-v2'
  app_version: string
  created_at: string
  categories: DataCategory[]
  events?: StoredEvent[]
  connections?: Partial<NotificationChannels>
  backups?: BackupBackupsPayload
  users?: AuthBackupState
  models?: BackupModelsPayload
  log_sources?: BackupLogSourcesPayload
}

export interface RestoreConflictItem {
  id: string
  section: DataCategory
  title: string
  subtitle: string
  reason: string
  serverSummary: string
  backupSummary: string
}

export interface RestoreSectionInspection {
  section: DataCategory
  label: string
  included: boolean
  status: 'clean' | 'merge_choice_needed' | 'conflicts'
  serverCount: number
  backupCount: number
  onlyOnServer: number
  newFromBackup: number
  conflicts: RestoreConflictItem[]
  mergeHint?: string
}

export interface BackupInspectReport {
  schema: string
  created_at: string
  categories: DataCategory[]
  isFreshServer: boolean
  needsInteraction: boolean
  totalConflicts: number
  sections: RestoreSectionInspection[]
}

export type SectionMergeStrategy = 'merge' | 'server' | 'backup'

export interface RestoreApplyPlan {
  mode: 'simple' | 'advanced'
  simplePreference?: 'backup' | 'server'
  simpleMerge?: boolean
  sectionStrategies?: Partial<Record<DataCategory, SectionMergeStrategy>>
  conflictChoices?: Record<string, 'server' | 'backup'>
}

export interface RestoreApplyReport {
  mode: 'simple' | 'advanced'
  restored: {
    eventsAdded: number
    eventsUpdated: number
    eventsTotal: number
    usersTotal: number
    modelsTotal: number
    connectionsUpdated: boolean
    logSourcesUpdated: boolean
    backupsUpdated: boolean
  }
  summary: string[]
}

const CUSTOM_LOG_SOURCES_KEY = 'custom_log_sources'

function isValidIsoOrEmpty(v: unknown): string | null {
  if (typeof v !== 'string') return null
  const trimmed = v.trim()
  if (!trimmed) return null
  if (trimmed.length > 64 || Number.isNaN(Date.parse(trimmed))) return null
  return trimmed
}

function formatClearSourceLabel(id: string): string {
  if (id === 'query_scan') return 'Query Scan'
  if (id.startsWith('log:')) {
    const logPath = id.slice(4)
    return basename(logPath) || logPath
  }
  if (id.startsWith('log_name:')) return id.slice(9)
  return id
}

function normalizeEventsFilter(raw?: ClearEventsFilter): ClearEventsFilter {
  if (!raw || typeof raw !== 'object') return {}
  const verdict = raw.verdict === 'Suspicious' || raw.verdict === 'Normal' ? raw.verdict : 'all'
  const alerted = raw.alerted === 'alerted' || raw.alerted === 'unalerted' ? raw.alerted : 'all'
  if ('feedback' in raw && raw.feedback !== 'all') {
    throw new Error('Event classification filters are no longer supported. Remove the filter and try again.')
  }
  let sources: string[] | undefined
  if (raw.sources !== undefined && raw.sources !== null) {
    if (!Array.isArray(raw.sources)) {
      throw new Error('Event source filter must be an array of source identifiers.')
    }
    const cleaned: string[] = []
    for (const item of raw.sources) {
      if (typeof item !== 'string') {
        throw new Error('Each event source identifier must be a string.')
      }
      const trimmed = item.trim()
      if (!trimmed || trimmed.length > 512 || /[\x00-\x1f\x7f]/.test(trimmed)) {
        throw new Error('Invalid event source identifier.')
      }
      if (!cleaned.includes(trimmed)) cleaned.push(trimmed)
    }
    if (cleaned.length > 100) {
      throw new Error('You can filter by up to 100 event sources at once.')
    }
    if (cleaned.length > 0) sources = cleaned
  }
  return {
    from: isValidIsoOrEmpty(raw.from),
    until: isValidIsoOrEmpty(raw.until),
    verdict,
    alerted,
    ...(sources ? { sources } : {}),
  }
}

function describeEventsFilter(f: ClearEventsFilter): string {
  const parts: string[] = []
  if (f.sources && f.sources.length > 0) {
    parts.push(`Sources: ${f.sources.map(formatClearSourceLabel).join(', ')}`)
  }
  if (f.verdict && f.verdict !== 'all') parts.push(`Verdict: ${f.verdict}`)
  if (f.alerted && f.alerted !== 'all') parts.push(f.alerted === 'alerted' ? 'Alerted only' : 'Unalerted only')
  if (f.from || f.until) parts.push(`Range: ${f.from ? f.from.slice(0, 10) : '...'} to ${f.until ? f.until.slice(0, 10) : '...'}`)
  return parts.length > 0 ? parts.join(' - ') : 'All events (no filters active)'
}

function normalizeConnectionFilter(raw?: ConnectionClearFilter): Required<ConnectionClearFilter> {
  const channel = raw?.channel === 'email' || raw?.channel === 'telegram' ? raw.channel : 'all'
  const scope = raw?.scope === 'secrets' || raw?.scope === 'recipients' ? raw.scope : 'all'
  return { channel, scope }
}

function describeConnectionFilter(f: Required<ConnectionClearFilter>): string {
  const ch = f.channel === 'all' ? 'Email & Telegram' : f.channel === 'email' ? 'Email only' : 'Telegram only'
  const sc =
    f.scope === 'all'
      ? 'All settings, secrets & recipients'
      : f.scope === 'secrets'
        ? 'Tokens / passwords only'
        : 'Recipients only'
  return `${ch} - ${sc}`
}

function normalizeBackupsFilter(raw?: ClearBackupsFilter): ClearBackupsFilter {
  if (!raw || typeof raw !== 'object') return {}
  const formats = Array.isArray(raw.formats)
    ? ([...new Set(raw.formats.filter((x): x is 'csv' | 'json' | 'pdf' => x === 'csv' || x === 'json' || x === 'pdf'))])
    : undefined
  return {
    formats: formats && formats.length > 0 ? formats : undefined,
    from: isValidIsoOrEmpty(raw.from),
    until: isValidIsoOrEmpty(raw.until),
    resetSchedule: Boolean(raw.resetSchedule),
  }
}

function describeBackupsFilter(f: ClearBackupsFilter): string {
  const parts: string[] = []
  if (f.formats && f.formats.length > 0) parts.push(`Formats: ${f.formats.map((x) => x.toUpperCase()).join(', ')}`)
  if (f.from || f.until) parts.push(`Range: ${f.from ? f.from.slice(0, 10) : '...'} to ${f.until ? f.until.slice(0, 10) : '...'}`)
  if (f.resetSchedule) parts.push('Reset backup schedule')
  return parts.length > 0 ? parts.join(' - ') : 'All backup snapshots & history (no filters active)'
}

function countConfiguredConnections(channels: NotificationChannels, filter: Required<ConnectionClearFilter>): number {
  let count = 0
  const checkEmail = filter.channel === 'all' || filter.channel === 'email'
  const checkTg = filter.channel === 'all' || filter.channel === 'telegram'
  if (checkEmail) {
    const hasEmailData =
      filter.scope === 'secrets'
        ? Boolean(channels.email.password)
        : filter.scope === 'recipients'
          ? getEmailRecipients(channels.email).length > 0
          : Boolean(channels.email.password || channels.email.username || channels.email.sender || getEmailRecipients(channels.email).length > 0 || channels.email.enabled)
    if (hasEmailData) count++
  }
  if (checkTg) {
    const hasTgData =
      filter.scope === 'secrets'
        ? Boolean(channels.telegram.token)
        : filter.scope === 'recipients'
          ? getTelegramRecipients(channels.telegram).length > 0
          : Boolean(channels.telegram.token || getTelegramRecipients(channels.telegram).length > 0 || channels.telegram.enabled)
    if (hasTgData) count++
  }
  return count
}

export function previewSelectiveClear(
  store: MemoryStore,
  auth: AuthManager,
  req: SelectiveClearRequest,
): SelectiveClearPreview {
  const clearAll = Boolean(req.clearAll)
  const items: ClearPreviewItem[] = []

  if (clearAll || req.events?.enabled) {
    const f = clearAll ? {} : normalizeEventsFilter(req.events?.filter)
    const count = store.countEventsByFilter(f)
    items.push({
      category: 'events',
      label: 'Security Events',
      count,
      unit: count === 1 ? 'event' : 'events',
      filterSummary: clearAll ? 'All stored events' : describeEventsFilter(f),
    })
  }

  if (clearAll || req.connections?.enabled) {
    const f = clearAll ? { channel: 'all' as const, scope: 'all' as const } : normalizeConnectionFilter(req.connections?.filter)
    const channels = getNotificationChannels(store)
    const count = countConfiguredConnections(channels, f)
    items.push({
      category: 'connections',
      label: 'External Connections',
      count,
      unit: count === 1 ? 'channel' : 'channels',
      filterSummary: clearAll ? 'All Email & Telegram credentials, recipients & threshold' : describeConnectionFilter(f),
    })
  }

  if (clearAll || req.backups?.enabled) {
    const f = clearAll ? { resetSchedule: true } : normalizeBackupsFilter(req.backups?.filter)
    const { runs, files } = countBackupsByFilter(store, f)
    items.push({
      category: 'backups',
      label: 'Backup Archives & History',
      count: runs,
      unit: `${runs === 1 ? 'snapshot' : 'snapshots'} (${files} ${files === 1 ? 'file' : 'files'})`,
      filterSummary: clearAll ? 'All server snapshots, history & schedule' : describeBackupsFilter(f),
    })
  }

  if (clearAll || req.users?.enabled) {
    const count = auth.countNonSuperadminUsers()
    items.push({
      category: 'users',
      label: 'Access & Accounts',
      count,
      unit: count === 1 ? 'account' : 'accounts',
      filterSummary: 'All non-superadmin users',
      note: 'Primary Superadmin account and Superadmin token are always preserved.',
    })
  }

  if (clearAll || req.models?.enabled) {
    const count = store.modelRuns().length
    items.push({
      category: 'models',
      label: 'Custom Trained Models',
      count,
      unit: count === 1 ? 'model' : 'models',
      filterSummary: 'All custom models & test runs (resets active model to default if custom)',
    })
  }

  if (clearAll || req.log_sources?.enabled) {
    const custom = store.getSetting<CustomLogSourceEntry[]>(CUSTOM_LOG_SOURCES_KEY, [])
    const saved = store.getSetting<{ sources?: string[] }>('log_source', {})
    const count = custom.length + (Array.isArray(saved.sources) && saved.sources.length > 0 ? 1 : 0)
    items.push({
      category: 'log_sources',
      label: 'Log Sources Configuration',
      count,
      unit: count === 1 ? 'configuration' : 'configurations',
      filterSummary: 'Stop active monitors and clear saved & custom log sources',
    })
  }

  return {
    clearAll,
    items,
    totalAffected: items.reduce((sum, i) => sum + i.count, 0),
  }
}

export function executeSelectiveClear(
  store: MemoryStore,
  auth: AuthManager,
  baseDir: string,
  req: SelectiveClearRequest,
  stopMonitor?: () => void,
): SelectiveClearResult {
  const clearAll = Boolean(req.clearAll)
  const summary: string[] = []
  const cleared: SelectiveClearResult['cleared'] = {
    events: 0,
    connections: [],
    backupRuns: 0,
    backupFiles: 0,
    backupScheduleReset: false,
    usersRemoved: 0,
    preservedSuperadmin: null,
    modelsRemoved: 0,
    logSourcesCleared: false,
  }

  if (clearAll || req.events?.enabled) {
    const f = clearAll ? {} : normalizeEventsFilter(req.events?.filter)
    const removed = clearAll ? store.clearEvents() : store.deleteEventsByFilter(f)
    cleared.events = removed
    summary.push(`Cleared ${removed} security event(s)`)
  }

  if (clearAll || req.connections?.enabled) {
    const f = clearAll ? { channel: 'all' as const, scope: 'all' as const } : normalizeConnectionFilter(req.connections?.filter)
    const current = structuredClone(getNotificationChannels(store))
    const defaults = defaultChannels()

    if (clearAll || (f.channel === 'all' && f.scope === 'all')) {
      store.setSetting('notifications', defaults)
      cleared.connections.push('email:all', 'telegram:all')
      summary.push('Reset all External Connection settings (Email & Telegram)')
    } else {
      const targetEmail = f.channel === 'all' || f.channel === 'email'
      const targetTg = f.channel === 'all' || f.channel === 'telegram'

      if (targetEmail) {
        if (f.scope === 'all') {
          current.email = defaults.email
          if (current.export_recipients) current.export_recipients.email = null
          cleared.connections.push('email:all')
        } else if (f.scope === 'secrets') {
          current.email = { ...current.email, password: '', enabled: false }
          cleared.connections.push('email:secrets')
        } else if (f.scope === 'recipients') {
          current.email = { ...current.email, recipient: '', recipients: [], alert_recipients: null, enabled: false }
          if (current.export_recipients) current.export_recipients.email = null
          cleared.connections.push('email:recipients')
        }
      }

      if (targetTg) {
        if (f.scope === 'all') {
          current.telegram = defaults.telegram
          if (current.export_recipients) current.export_recipients.telegram = null
          cleared.connections.push('telegram:all')
        } else if (f.scope === 'secrets') {
          current.telegram = { ...current.telegram, token: '', enabled: false }
          cleared.connections.push('telegram:secrets')
        } else if (f.scope === 'recipients') {
          current.telegram = { ...current.telegram, chat_id: '', chat_ids: [], recipients: [], alert_recipients: null, enabled: false }
          if (current.export_recipients) current.export_recipients.telegram = null
          cleared.connections.push('telegram:recipients')
        }
      }

      store.setSetting('notifications', current)
      summary.push(`Cleared External Connections (${describeConnectionFilter(f)})`)
    }
  }

  if (clearAll || req.backups?.enabled) {
    const f = clearAll ? { resetSchedule: true } : normalizeBackupsFilter(req.backups?.filter)
    const res = deleteBackupsByFilter(store, baseDir, f)
    cleared.backupRuns = res.removedRuns
    cleared.backupFiles = res.removedFiles
    cleared.backupScheduleReset = res.scheduleReset
    summary.push(`Removed ${res.removedRuns} backup snapshot(s) and ${res.removedFiles} file(s)`)
  }

  if (clearAll || req.users?.enabled) {
    const res = auth.clearNonSuperadminUsers()
    cleared.usersRemoved = res.removed
    cleared.preservedSuperadmin = res.preservedUsername
    summary.push(
      `Removed ${res.removed} user account(s) (preserved Superadmin${res.preservedUsername ? `: ${res.preservedUsername}` : ''})`,
    )
  }

  if (clearAll || req.models?.enabled) {
    const removed = store.clearAllModelRuns()
    cleared.modelsRemoved = removed
    summary.push(`Deleted ${removed} custom trained model(s)`)
  }

  if (clearAll || req.log_sources?.enabled) {
    stopMonitor?.()
    store.deleteSetting(CUSTOM_LOG_SOURCES_KEY)
    store.deleteSetting('log_source')
    cleared.logSourcesCleared = true
    summary.push('Cleared saved & custom Log Sources configuration')
  }

  return { cleared, summary }
}

function filterConnectionsForExport(
  channels: NotificationChannels,
  filter?: ConnectionClearFilter,
): Partial<NotificationChannels> {
  const f = normalizeConnectionFilter(filter)
  if (f.channel === 'all' && f.scope === 'all') {
    return structuredClone(channels)
  }
  const out: Partial<NotificationChannels> = {}
  const includeEmail = f.channel === 'all' || f.channel === 'email'
  const includeTg = f.channel === 'all' || f.channel === 'telegram'

  if (includeEmail) {
    if (f.scope === 'all') {
      out.email = structuredClone(channels.email)
    } else if (f.scope === 'secrets') {
      out.email = { ...defaultChannels().email, host: channels.email.host, port: channels.email.port, tls: channels.email.tls, username: channels.email.username, password: channels.email.password, sender: channels.email.sender }
    } else {
      out.email = { ...defaultChannels().email, recipient: channels.email.recipient, recipients: [...getEmailRecipients(channels.email)], alert_recipients: channels.email.alert_recipients ?? null }
    }
  }
  if (includeTg) {
    if (f.scope === 'all') {
      out.telegram = structuredClone(channels.telegram)
    } else if (f.scope === 'secrets') {
      out.telegram = { ...defaultChannels().telegram, token: channels.telegram.token }
    } else {
      const recs = getTelegramRecipients(channels.telegram)
      out.telegram = { ...defaultChannels().telegram, chat_id: recs[0]?.chat_id ?? '', chat_ids: recs.map((r) => r.chat_id), recipients: recs, alert_recipients: channels.telegram.alert_recipients ?? null }
    }
  }
  if (f.scope === 'all') {
    out.alert_min_risk = channels.alert_min_risk
    out.export_recipients = channels.export_recipients
  }
  return out
}

const SQLITE_MAGIC_HEADER = Buffer.from('SQLite format 3\0', 'ascii')

export function isSqliteBuffer(buffer: Buffer): boolean {
  if (!Buffer.isBuffer(buffer) || buffer.length < SQLITE_MAGIC_HEADER.length) return false
  return buffer.subarray(0, SQLITE_MAGIC_HEADER.length).equals(SQLITE_MAGIC_HEADER)
}

function serializeBundleToSqliteBuffer(bundle: ManualBackupBundle): Buffer {
  const dir = mkdtempSync(join(tmpdir(), 'sqlsniffer-dbbak-'))
  const filePath = join(dir, 'backup.db')
  let db: DatabaseSync | null = null
  try {
    db = new DatabaseSync(filePath)
    db.exec(`
      PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = OFF;
      PRAGMA foreign_keys = OFF;

      CREATE TABLE backup_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE events (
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
        record_key TEXT NOT NULL,
        detector TEXT,
        log_line TEXT,
        log_source TEXT,
        log_path TEXT,
        domain TEXT
      );

      CREATE TABLE model_runs (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        algorithm TEXT NOT NULL,
        created TEXT NOT NULL,
        meta_json TEXT NOT NULL,
        data_json TEXT NOT NULL
      );

      CREATE TABLE backup_sections (
        section TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL
      );
    `)

    db.exec('BEGIN')
    const insertMeta = db.prepare('INSERT INTO backup_meta (key, value) VALUES (?, ?)')
    insertMeta.run('schema', bundle.schema)
    insertMeta.run('app_version', bundle.app_version)
    insertMeta.run('created_at', bundle.created_at)
    insertMeta.run('categories_json', JSON.stringify(bundle.categories))

    if (bundle.categories.includes('events') && Array.isArray(bundle.events)) {
      const insertEvent = db.prepare(`
        INSERT INTO events (
          id, ts, query, prediction, confidence, verdict, attack_type,
          source_ip, method, path, user_agent, country, region, city,
          lat, lon, source, alerted, record_key, detector, log_line,
          log_source, log_path, domain
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      for (let i = 0; i < bundle.events.length; i++) {
        const ev = bundle.events[i]
        insertEvent.run(
          i + 1,
          ev.ts,
          ev.query,
          ev.prediction,
          ev.confidence,
          ev.verdict,
          ev.attack_type ?? null,
          ev.source_ip ?? null,
          ev.method ?? null,
          ev.path ?? null,
          ev.user_agent ?? null,
          ev.country ?? null,
          ev.region ?? null,
          ev.city ?? null,
          ev.lat ?? null,
          ev.lon ?? null,
          ev.source ?? null,
          ev.alerted ?? 0,
          ev.record_key,
          ev.detector ?? null,
          ev.log_line ?? null,
          ev.log_source ?? null,
          ev.log_path ?? null,
          ev.domain ?? null,
        )
      }
    }

    if (bundle.categories.includes('models') && bundle.models) {
      const insertRun = db.prepare(
        'INSERT INTO model_runs (id, name, algorithm, created, meta_json, data_json) VALUES (?, ?, ?, ?, ?, ?)',
      )
      for (const item of bundle.models.runs) {
        insertRun.run(
          item.run.id,
          item.run.name,
          item.run.algorithm,
          item.run.created,
          JSON.stringify(item.run),
          JSON.stringify({ model: item.model, holdout: item.holdout, fingerprints: item.fingerprints }),
        )
      }
    }

    const insertSection = db.prepare('INSERT INTO backup_sections (section, payload_json) VALUES (?, ?)')
    const sectionCats: Array<Exclude<DataCategory, 'events'>> = ['connections', 'backups', 'users', 'models', 'log_sources']
    for (const cat of sectionCats) {
      if (bundle.categories.includes(cat) && bundle[cat] !== undefined) {
        insertSection.run(cat, JSON.stringify(bundle[cat]))
      }
    }

    db.exec('COMMIT')
    db.close()
    db = null
    return readFileSync(filePath)
  } finally {
    if (db) {
      try {
        db.close()
      } catch {
        // ignore close errors
      }
    }
    rmSync(dir, { recursive: true, force: true })
  }
}

function parseSqliteBackupBuffer(buffer: Buffer): Record<string, unknown> {
  const dir = mkdtempSync(join(tmpdir(), 'sqlsniffer-dbrestore-'))
  const filePath = join(dir, 'uploaded.db')
  let db: DatabaseSync | null = null
  try {
    writeFileSync(filePath, buffer)
    db = new DatabaseSync(filePath, { readOnly: true })

    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all() as Array<{ name: string }>
    const tableSet = new Set(tables.map((t) => t.name))
    if (!tableSet.has('backup_meta')) {
      throw new Error('Uploaded SQLite database is missing SQL-Sniffer backup metadata.')
    }

    const metaRows = db.prepare('SELECT key, value FROM backup_meta').all() as Array<{ key: string; value: string }>
    const meta = new Map(metaRows.map((r) => [r.key, r.value]))
    const schema = meta.get('schema')
    if (schema !== 'sql-sniffer-backup-v2') {
      throw new Error('Unsupported SQLite backup schema. Upload a valid SQL-Sniffer v2 backup (.db or .zip).')
    }

    let categories: unknown = []
    try {
      categories = JSON.parse(meta.get('categories_json') || '[]')
    } catch {
      throw new Error('Backup metadata categories list is corrupted.')
    }

    const rawBundle: Record<string, unknown> = {
      schema,
      app_version: meta.get('app_version') ?? '2.0.0',
      created_at: meta.get('created_at') ?? new Date().toISOString(),
      categories,
    }

    if (tableSet.has('events')) {
      const eventRows = db.prepare('SELECT * FROM events ORDER BY id ASC').all() as Array<Record<string, unknown>>
      rawBundle.events = eventRows
    }

    if (tableSet.has('backup_sections')) {
      const sectionRows = db.prepare('SELECT section, payload_json FROM backup_sections').all() as Array<{
        section: string
        payload_json: string
      }>
      for (const row of sectionRows) {
        if (!ALL_DATA_CATEGORIES.includes(row.section as DataCategory)) continue
        try {
          rawBundle[row.section] = JSON.parse(row.payload_json)
        } catch {
          throw new Error(`Backup SQLite section "${row.section}" contains invalid JSON.`)
        }
      }
    }

    return rawBundle
  } catch (err) {
    if (err instanceof Error && (err.message.includes('SQL-Sniffer') || err.message.includes('Backup'))) {
      throw err
    }
    throw new Error('Uploaded .db file is not a valid or readable SQLite database.')
  } finally {
    if (db) {
      try {
        db.close()
      } catch {
        // ignore close errors
      }
    }
    rmSync(dir, { recursive: true, force: true })
  }
}

export function buildManualBackup(
  store: MemoryStore,
  auth: AuthManager,
  req: ManualBackupRequest = {},
  now = new Date(),
): {
  filename: string
  format: 'db' | 'zip' | 'json'
  mimeType: string
  buffer: Buffer
  bundle: ManualBackupBundle
} {
  const selectedCats: DataCategory[] = []
  for (const cat of ALL_DATA_CATEGORIES) {
    // Default is ALL checked if not explicitly set to false
    if (req.categories?.[cat] !== false) {
      selectedCats.push(cat)
    }
  }
  if (selectedCats.length === 0) {
    throw new Error('Select at least one category to back up.')
  }

  const bundle: ManualBackupBundle = {
    schema: 'sql-sniffer-backup-v2',
    app_version: '2.0.0',
    created_at: now.toISOString(),
    categories: selectedCats,
  }

  if (selectedCats.includes('events')) {
    const f = normalizeEventsFilter(req.eventsFilter)
    bundle.events = store.allEvents().filter((ev) => matchesClearEventFilter(ev, f))
  }

  if (selectedCats.includes('connections')) {
    bundle.connections = filterConnectionsForExport(getNotificationChannels(store), req.connectionsFilter)
  }

  if (selectedCats.includes('backups')) {
    bundle.backups = {
      schedule: getBackupConfig(store),
      history: getBackupHistory(store),
    }
  }

  if (selectedCats.includes('users')) {
    bundle.users = auth.exportBackupState()
  }

  if (selectedCats.includes('models')) {
    bundle.models = {
      active_model: store.activeModel(),
      runs: store.portableModelRuns(),
    }
  }

  if (selectedCats.includes('log_sources')) {
    bundle.log_sources = {
      custom_sources: store.getSetting<CustomLogSourceEntry[]>(CUSTOM_LOG_SOURCES_KEY, []),
      saved_monitor: store.getSetting<{ source?: string; sources?: string[]; parameter?: string }>('log_source', {}),
    }
  }

  const stamp = now.toISOString().replace(/[:.]/g, '-').slice(0, 19)
  const format: 'db' | 'zip' | 'json' =
    req.format === 'db' ? 'db' : req.format === 'json' ? 'json' : 'zip'

  if (format === 'json') {
    const jsonBuf = Buffer.from(JSON.stringify(bundle, null, 2) + '\n', 'utf8')
    return {
      filename: `SQL-Sniffer-Backup_${stamp}.json`,
      format: 'json',
      mimeType: 'application/json; charset=utf-8',
      buffer: jsonBuf,
      bundle,
    }
  }

  const dbBuf = serializeBundleToSqliteBuffer(bundle)

  if (format === 'db') {
    return {
      filename: `SQL-Sniffer-Backup_${stamp}.db`,
      format: 'db',
      mimeType: 'application/vnd.sqlite3',
      buffer: dbBuf,
      bundle,
    }
  }

  const entries: Array<{ name: string; data: string | Buffer }> = [
    {
      name: 'manifest.json',
      data: JSON.stringify(
        {
          schema: bundle.schema,
          app_version: bundle.app_version,
          created_at: bundle.created_at,
          categories: bundle.categories,
          database_file: 'sqlsniffer-backup.db',
          counts: {
            events: bundle.events?.length ?? 0,
            users: bundle.users?.users.length ?? 0,
            models: bundle.models?.runs.length ?? 0,
            backup_runs: bundle.backups?.history.length ?? 0,
            custom_log_sources: bundle.log_sources?.custom_sources.length ?? 0,
          },
        },
        null,
        2,
      ),
    },
    {
      name: 'sqlsniffer-backup.db',
      data: dbBuf,
    },
  ]

  const zipBuf = createZipBuffer(entries, now)
  return {
    filename: `SQL-Sniffer-Backup_${stamp}.zip`,
    format: 'zip',
    mimeType: 'application/zip',
    buffer: zipBuf,
    bundle,
  }
}

function sanitizeImportedEvent(raw: unknown, idx: number): StoredEvent | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const ev = raw as Record<string, unknown>
  if (typeof ev.query !== 'string') return null
  const pred: 0 | 1 = ev.prediction === 1 ? 1 : 0
  const conf = Number(ev.confidence)
  const ts = typeof ev.ts === 'string' && !Number.isNaN(Date.parse(ev.ts)) ? ev.ts.slice(0, 64) : new Date().toISOString()
  const recordKey =
    typeof ev.record_key === 'string' && ev.record_key.trim()
      ? ev.record_key.trim().slice(0, 100)
      : randomUUID().replace(/-/g, '')
  return {
    id: Number.isFinite(Number(ev.id)) ? Number(ev.id) : idx + 1,
    ts,
    query: ev.query.slice(0, 20000),
    prediction: pred,
    confidence: Number.isFinite(conf) ? Math.max(0, Math.min(1, conf)) : 0,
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
    alerted: ev.alerted === 1 || ev.alerted === true ? 1 : 0,
    record_key: recordKey,
    detector: typeof ev.detector === 'string' ? ev.detector.slice(0, 80) : null,
    log_line: typeof ev.log_line === 'string' ? ev.log_line.slice(0, 4096) : null,
    log_source: typeof ev.log_source === 'string' ? ev.log_source.slice(0, 120) : null,
    log_path: typeof ev.log_path === 'string' ? ev.log_path.slice(0, 512) : null,
    domain: typeof ev.domain === 'string' ? ev.domain.slice(0, 253) : null,
  }
}

export function parseBackupPayload(buffer: Buffer): ManualBackupBundle {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    throw new Error('Uploaded backup file is empty.')
  }

  let rawBundle: Record<string, unknown>

  if (isSqliteBuffer(buffer)) {
    rawBundle = parseSqliteBackupBuffer(buffer)
  } else if (isZipBuffer(buffer)) {
    const entries = extractZipEntries(buffer)
    const byName = new Map(entries.map((e) => [e.name.toLowerCase(), e.data]))
    const embeddedDb = byName.get('sqlsniffer-backup.db') ?? [...byName.entries()].find(([name]) => name.endsWith('.db'))?.[1]
    if (embeddedDb && isSqliteBuffer(embeddedDb)) {
      rawBundle = parseSqliteBackupBuffer(embeddedDb)
    } else {
      const manifestBuf = byName.get('manifest.json')
      if (!manifestBuf) {
        throw new Error('ZIP archive is missing sqlsniffer-backup.db / manifest.json and is not a valid SQL-Sniffer backup.')
      }
      let manifest: Record<string, unknown>
      try {
        manifest = JSON.parse(manifestBuf.toString('utf8')) as Record<string, unknown>
      } catch {
        throw new Error('Backup manifest.json contains invalid JSON.')
      }
      rawBundle = {
        schema: manifest.schema,
        app_version: manifest.app_version ?? '2.0.0',
        created_at: manifest.created_at ?? new Date().toISOString(),
        categories: manifest.categories,
      }
      for (const cat of ALL_DATA_CATEGORIES) {
        const catBuf = byName.get(`${cat}.json`)
        if (catBuf) {
          try {
            rawBundle[cat] = JSON.parse(catBuf.toString('utf8'))
          } catch {
            throw new Error(`Backup archive entry ${cat}.json contains invalid JSON.`)
          }
        }
      }
    }
  } else {
    try {
      const parsed = JSON.parse(buffer.toString('utf8'))
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Backup file must contain a valid SQL-Sniffer backup.')
      }
      rawBundle = parsed as Record<string, unknown>
    } catch (err) {
      throw new Error(
        err instanceof Error && err.message.includes('SQL-Sniffer')
          ? err.message
          : 'Uploaded file is not a valid SQLite (.db), ZIP (.zip), or JSON backup.',
      )
    }
  }

  if (rawBundle.schema !== 'sql-sniffer-backup-v2') {
    throw new Error('Unsupported backup file format. Upload a SQL-Sniffer v2 backup (.db, .zip, or .json).')
  }

  const categories = (Array.isArray(rawBundle.categories) ? rawBundle.categories : [])
    .filter((c): c is DataCategory => typeof c === 'string' && ALL_DATA_CATEGORIES.includes(c as DataCategory))
  const uniqueCategories = [...new Set(categories)]
  if (uniqueCategories.length === 0) {
    throw new Error('Backup file does not include any restorable categories.')
  }

  const bundle: ManualBackupBundle = {
    schema: 'sql-sniffer-backup-v2',
    app_version: typeof rawBundle.app_version === 'string' ? rawBundle.app_version : '2.0.0',
    created_at: typeof rawBundle.created_at === 'string' ? rawBundle.created_at : new Date().toISOString(),
    categories: uniqueCategories,
  }

  if (uniqueCategories.includes('events') && Array.isArray(rawBundle.events)) {
    bundle.events = rawBundle.events
      .map((item, idx) => sanitizeImportedEvent(item, idx))
      .filter((e): e is StoredEvent => e !== null)
  }

  if (uniqueCategories.includes('connections') && rawBundle.connections && typeof rawBundle.connections === 'object') {
    bundle.connections = rawBundle.connections as Partial<NotificationChannels>
  }

  if (uniqueCategories.includes('backups') && rawBundle.backups && typeof rawBundle.backups === 'object') {
    const b = rawBundle.backups as Partial<BackupBackupsPayload>
    bundle.backups = {
      schedule: b.schedule ?? defaultBackupConfig(),
      history: Array.isArray(b.history) ? b.history : [],
    }
  }

  if (uniqueCategories.includes('users') && rawBundle.users && typeof rawBundle.users === 'object') {
    const u = rawBundle.users as Partial<AuthBackupState>
    if (Array.isArray(u.users)) {
      bundle.users = {
        version: 1,
        users: u.users,
        superadminUserId: typeof u.superadminUserId === 'string' ? u.superadminUserId : null,
        superadminTokenHash: typeof u.superadminTokenHash === 'string' ? u.superadminTokenHash : null,
        tokenVersion: typeof u.tokenVersion === 'number' ? u.tokenVersion : 1,
        updatedAt: typeof u.updatedAt === 'string' ? u.updatedAt : new Date().toISOString(),
      }
    }
  }

  if (uniqueCategories.includes('models') && rawBundle.models && typeof rawBundle.models === 'object') {
    const m = rawBundle.models as Partial<BackupModelsPayload>
    const validRuns: PortableRun[] = []
    if (Array.isArray(m.runs)) {
      for (const r of m.runs) {
        if (!r || typeof r !== 'object' || !r.run || typeof r.run.id !== 'string') continue
        try {
          validateModel(r.model)
          validRuns.push(r)
        } catch {
          // skip invalid model weights
        }
      }
    }
    bundle.models = {
      active_model: typeof m.active_model === 'string' ? m.active_model : DEFAULT_MODEL_ID,
      runs: validRuns,
    }
  }

  if (uniqueCategories.includes('log_sources') && rawBundle.log_sources && typeof rawBundle.log_sources === 'object') {
    const ls = rawBundle.log_sources as Partial<BackupLogSourcesPayload>
    bundle.log_sources = {
      custom_sources: Array.isArray(ls.custom_sources) ? ls.custom_sources : [],
      saved_monitor: ls.saved_monitor && typeof ls.saved_monitor === 'object' ? ls.saved_monitor : {},
    }
  }

  return bundle
}

function eventsDiffer(a: StoredEvent, b: StoredEvent): boolean {
  return (
    a.query !== b.query ||
    a.verdict !== b.verdict ||
    a.prediction !== b.prediction ||
    Math.abs(a.confidence - b.confidence) > 0.0001 ||
    (a.attack_type ?? null) !== (b.attack_type ?? null) ||
    a.alerted !== b.alerted ||
    a.ts !== b.ts
  )
}

function isEmailNonDefault(email?: EmailChannelConfig): boolean {
  if (!email) return false
  return Boolean(email.enabled || email.password || email.username || email.sender || getEmailRecipients(email).length > 0)
}

function isTelegramNonDefault(tg?: TelegramChannelConfig): boolean {
  if (!tg) return false
  return Boolean(tg.enabled || tg.token || getTelegramRecipients(tg).length > 0)
}

function stableCompare(a: unknown, b: unknown): boolean {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null)
}

function summarizeEmail(e?: EmailChannelConfig): string {
  if (!e || !isEmailNonDefault(e)) return 'Not configured'
  const recs = getEmailRecipients(e)
  return `${e.enabled ? 'Enabled' : 'Disabled'} - ${e.host}:${e.port} - ${e.username || 'no user'} - ${recs.length} recipient(s)${e.password ? ' - secret set' : ''}`
}

function summarizeTelegram(t?: TelegramChannelConfig): string {
  if (!t || !isTelegramNonDefault(t)) return 'Not configured'
  const recs = getTelegramRecipients(t)
  return `${t.enabled ? 'Enabled' : 'Disabled'} - ${recs.length} chat recipient(s)${t.token ? ' - bot token set' : ''}`
}

export function inspectBackupRestore(
  store: MemoryStore,
  auth: AuthManager,
  bundle: ManualBackupBundle,
): BackupInspectReport {
  const serverEvents = store.allEvents()
  const serverAuth = auth.exportBackupState()
  const serverChannels = getNotificationChannels(store)
  const serverRuns = store.portableModelRuns()
  const serverBackupHistory = getBackupHistory(store)
  const serverBackupCfg = getBackupConfig(store)
  const serverCustomLogs = store.getSetting<CustomLogSourceEntry[]>(CUSTOM_LOG_SOURCES_KEY, [])
  const serverSavedMonitor = store.getSetting<{ source?: string; sources?: string[]; parameter?: string }>('log_source', {})

  const isFreshServer =
    serverEvents.length === 0 &&
    serverRuns.length === 0 &&
    serverBackupHistory.length === 0 &&
    !isEmailNonDefault(serverChannels.email) &&
    !isTelegramNonDefault(serverChannels.telegram) &&
    serverCustomLogs.length === 0 &&
    !serverAuth.users.length

  const sections: RestoreSectionInspection[] = []

  // 1. Users & Accounts
  if (bundle.categories.includes('users') && bundle.users) {
    const conflicts: RestoreConflictItem[] = []
    const srvByName = new Map(serverAuth.users.map((u) => [u.username.toLowerCase(), u]))
    const bakByName = new Map(bundle.users.users.map((u) => [u.username.toLowerCase(), u]))
    const srvSuper = serverAuth.users.find((u) => u.id === serverAuth.superadminUserId)
    const bakSuper = bundle.users.users.find((u) => u.id === bundle.users!.superadminUserId)

    let onlyOnServer = 0
    let newFromBackup = 0

    for (const [lower, srvUser] of srvByName.entries()) {
      if (!bakByName.has(lower)) onlyOnServer++
    }
    for (const [lower, bakUser] of bakByName.entries()) {
      const srvUser = srvByName.get(lower)
      if (!srvUser) {
        newFromBackup++
      } else {
        const srvIsSuper = srvUser.id === serverAuth.superadminUserId
        const bakIsSuper = bakUser.id === bundle.users.superadminUserId
        if (srvUser.passwordHash !== bakUser.passwordHash || srvIsSuper !== bakIsSuper) {
          conflicts.push({
            id: `users:account:${lower}`,
            section: 'users',
            title: `Account "${bakUser.username}"`,
            subtitle: 'Same username exists with different credentials or role',
            reason: srvUser.passwordHash !== bakUser.passwordHash ? 'Password hash differs' : 'Role differs',
            serverSummary: `Role: ${srvIsSuper ? 'Superadmin' : 'Viewer'} - Updated ${srvUser.updatedAt.slice(0, 19).replace('T', ' ')}`,
            backupSummary: `Role: ${bakIsSuper ? 'Superadmin' : 'Viewer'} - Updated ${bakUser.updatedAt.slice(0, 19).replace('T', ' ')}`,
          })
        }
      }
    }

    if (
      serverAuth.superadminTokenHash &&
      bundle.users.superadminTokenHash &&
      serverAuth.superadminTokenHash !== bundle.users.superadminTokenHash
    ) {
      conflicts.push({
        id: 'users:superadmin_token',
        section: 'users',
        title: 'Superadmin Token',
        subtitle: 'Server and backup use different Superadmin claim tokens',
        reason: 'Token hash differs',
        serverSummary: `Current server token (v${serverAuth.tokenVersion}, holder: ${srvSuper?.username ?? 'unclaimed'})`,
        backupSummary: `Backup token (v${bundle.users.tokenVersion}, holder: ${bakSuper?.username ?? 'unclaimed'})`,
      })
    }

    if (
      srvSuper &&
      bakSuper &&
      srvSuper.username.toLowerCase() !== bakSuper.username.toLowerCase()
    ) {
      conflicts.push({
        id: 'users:superadmin_holder',
        section: 'users',
        title: 'Active Superadmin Assignment',
        subtitle: 'Different accounts hold the Superadmin role',
        reason: 'Superadmin holder differs',
        serverSummary: `Superadmin on server: ${srvSuper.username}`,
        backupSummary: `Superadmin in backup: ${bakSuper.username}`,
      })
    }

    const status: RestoreSectionInspection['status'] =
      conflicts.length > 0
        ? 'conflicts'
        : onlyOnServer > 0 && (newFromBackup > 0 || serverAuth.users.length !== bundle.users.users.length)
          ? 'merge_choice_needed'
          : 'clean'

    sections.push({
      section: 'users',
      label: 'Access & Accounts',
      included: true,
      status,
      serverCount: serverAuth.users.length,
      backupCount: bundle.users.users.length,
      onlyOnServer,
      newFromBackup,
      conflicts,
      ...(status === 'merge_choice_needed'
        ? {
            mergeHint: `No direct account conflicts detected. Server has ${onlyOnServer} account(s) not in backup, and backup has ${newFromBackup} new account(s).`,
          }
        : {}),
    })
  }

  // 2. Security Events
  if (bundle.categories.includes('events') && Array.isArray(bundle.events)) {
    const conflicts: RestoreConflictItem[] = []
    const srvByKey = new Map(serverEvents.map((e) => [e.record_key, e]))
    const srvByTs = new Map<string, StoredEvent[]>()
    for (const ev of serverEvents) {
      const list = srvByTs.get(ev.ts) ?? []
      list.push(ev)
      srvByTs.set(ev.ts, list)
    }
    const bakKeys = new Set(bundle.events.map((e) => e.record_key))

    let onlyOnServer = 0
    for (const ev of serverEvents) {
      if (!bakKeys.has(ev.record_key)) onlyOnServer++
    }

    let newFromBackup = 0
    for (const bakEv of bundle.events) {
      const srvSameKey = srvByKey.get(bakEv.record_key)
      if (srvSameKey) {
        if (eventsDiffer(srvSameKey, bakEv)) {
          conflicts.push({
            id: `events:key:${bakEv.record_key}`,
            section: 'events',
            title: `Event #${srvSameKey.id} (${bakEv.ts.slice(0, 19).replace('T', ' ')})`,
            subtitle: bakEv.query.slice(0, 72),
            reason: 'Same event ID has different event details',
            serverSummary: `${srvSameKey.verdict} (${(srvSameKey.confidence * 100).toFixed(1)}%) - Alerted: ${srvSameKey.alerted ? 'Yes' : 'No'}`,
            backupSummary: `${bakEv.verdict} (${(bakEv.confidence * 100).toFixed(1)}%) - Alerted: ${bakEv.alerted ? 'Yes' : 'No'}`,
          })
        }
      } else {
        const sameTsMatches = (srvByTs.get(bakEv.ts) ?? []).filter((s) => s.record_key !== bakEv.record_key)
        if (sameTsMatches.length > 0) {
          const s = sameTsMatches[0]
          conflicts.push({
            id: `events:ts:${bakEv.record_key}`,
            section: 'events',
            title: `Timestamp collision (${bakEv.ts.slice(0, 19).replace('T', ' ')})`,
            subtitle: 'Two different events share the exact same timestamp',
            reason: 'Identical event timestamp',
            serverSummary: `${s.verdict} - "${s.query.slice(0, 60)}" (IP: ${s.source_ip ?? '-'})`,
            backupSummary: `${bakEv.verdict} - "${bakEv.query.slice(0, 60)}" (IP: ${bakEv.source_ip ?? '-'})`,
          })
        } else {
          newFromBackup++
        }
      }
    }

    const status: RestoreSectionInspection['status'] =
      conflicts.length > 0
        ? 'conflicts'
        : onlyOnServer > 0 && newFromBackup > 0
          ? 'merge_choice_needed'
          : 'clean'

    sections.push({
      section: 'events',
      label: 'Security Events',
      included: true,
      status,
      serverCount: serverEvents.length,
      backupCount: bundle.events.length,
      onlyOnServer,
      newFromBackup,
      conflicts,
      ...(status === 'merge_choice_needed'
        ? {
            mergeHint: `No direct event conflicts. Server has ${onlyOnServer} existing event(s) and backup adds ${newFromBackup} event(s).`,
          }
        : {}),
    })
  }

  // 3. External Connections
  if (bundle.categories.includes('connections') && bundle.connections) {
    const conflicts: RestoreConflictItem[] = []
    if (bundle.connections.email && isEmailNonDefault(serverChannels.email) && !stableCompare(serverChannels.email, bundle.connections.email)) {
      conflicts.push({
        id: 'connections:email',
        section: 'connections',
        title: 'Email SMTP Channel',
        subtitle: 'SMTP credentials, recipients, or status differ',
        reason: 'Email channel configuration differs',
        serverSummary: summarizeEmail(serverChannels.email),
        backupSummary: summarizeEmail(bundle.connections.email),
      })
    }
    if (bundle.connections.telegram && isTelegramNonDefault(serverChannels.telegram) && !stableCompare(serverChannels.telegram, bundle.connections.telegram)) {
      conflicts.push({
        id: 'connections:telegram',
        section: 'connections',
        title: 'Telegram Bot Channel',
        subtitle: 'Bot token, recipients, or status differ',
        reason: 'Telegram channel configuration differs',
        serverSummary: summarizeTelegram(serverChannels.telegram),
        backupSummary: summarizeTelegram(bundle.connections.telegram),
      })
    }
    if (
      typeof bundle.connections.alert_min_risk === 'number' &&
      store.hasSetting('notifications') &&
      serverChannels.alert_min_risk !== bundle.connections.alert_min_risk
    ) {
      conflicts.push({
        id: 'connections:alert_min_risk',
        section: 'connections',
        title: 'Minimum Alert Risk Score',
        subtitle: 'Alert threshold percentage differs',
        reason: 'Threshold differs',
        serverSummary: `${serverChannels.alert_min_risk ?? 50}%`,
        backupSummary: `${bundle.connections.alert_min_risk}%`,
      })
    }

    const srvConfigured = (isEmailNonDefault(serverChannels.email) ? 1 : 0) + (isTelegramNonDefault(serverChannels.telegram) ? 1 : 0)
    const bakConfigured = (isEmailNonDefault(bundle.connections.email) ? 1 : 0) + (isTelegramNonDefault(bundle.connections.telegram) ? 1 : 0)
    sections.push({
      section: 'connections',
      label: 'External Connections',
      included: true,
      status: conflicts.length > 0 ? 'conflicts' : 'clean',
      serverCount: srvConfigured,
      backupCount: bakConfigured,
      onlyOnServer: 0,
      newFromBackup: Math.max(0, bakConfigured - conflicts.length),
      conflicts,
    })
  }

  // 4. Custom Models
  if (bundle.categories.includes('models') && bundle.models) {
    const conflicts: RestoreConflictItem[] = []
    const srvById = new Map(serverRuns.map((r) => [r.run.id, r]))
    const bakIds = new Set(bundle.models.runs.map((r) => r.run.id))
    let onlyOnServer = 0
    for (const r of serverRuns) {
      if (!bakIds.has(r.run.id)) onlyOnServer++
    }
    let newFromBackup = 0
    for (const bakRun of bundle.models.runs) {
      const srvMatch = srvById.get(bakRun.run.id)
      if (!srvMatch) {
        newFromBackup++
      } else if (!stableCompare(srvMatch.run, bakRun.run) || !stableCompare(srvMatch.model, bakRun.model)) {
        conflicts.push({
          id: `models:run:${bakRun.run.id}`,
          section: 'models',
          title: `Custom Model "${bakRun.run.name}"`,
          subtitle: `Algorithm: ${bakRun.run.algorithm}`,
          reason: 'Model weights or test history differ',
          serverSummary: `${srvMatch.run.training_rows} rows - ${srvMatch.run.tests.length} test(s) - Created ${srvMatch.run.created.slice(0, 10)}`,
          backupSummary: `${bakRun.run.training_rows} rows - ${bakRun.run.tests.length} test(s) - Created ${bakRun.run.created.slice(0, 10)}`,
        })
      }
    }

    if (
      store.hasSetting('active_model') &&
      bundle.models.active_model &&
      store.activeModel() !== bundle.models.active_model
    ) {
      conflicts.push({
        id: 'models:active_model',
        section: 'models',
        title: 'Active Detector Selection',
        subtitle: 'Different default or custom detector is active',
        reason: 'Active model differs',
        serverSummary: store.activeModel(),
        backupSummary: bundle.models.active_model,
      })
    }

    const status: RestoreSectionInspection['status'] =
      conflicts.length > 0
        ? 'conflicts'
        : onlyOnServer > 0 && newFromBackup > 0
          ? 'merge_choice_needed'
          : 'clean'

    sections.push({
      section: 'models',
      label: 'Custom Trained Models',
      included: true,
      status,
      serverCount: serverRuns.length,
      backupCount: bundle.models.runs.length,
      onlyOnServer,
      newFromBackup,
      conflicts,
      ...(status === 'merge_choice_needed'
        ? {
            mergeHint: `No model conflicts. Server has ${onlyOnServer} custom model(s) and backup adds ${newFromBackup} custom model(s).`,
          }
        : {}),
    })
  }

  // 5. Log Sources
  if (bundle.categories.includes('log_sources') && bundle.log_sources) {
    const conflicts: RestoreConflictItem[] = []
    const srvByPath = new Map(serverCustomLogs.map((s) => [s.path, s]))
    const bakPaths = new Set(bundle.log_sources.custom_sources.map((s) => s.path))
    let onlyOnServer = 0
    for (const s of serverCustomLogs) {
      if (!bakPaths.has(s.path)) onlyOnServer++
    }
    let newFromBackup = 0
    for (const bakSrc of bundle.log_sources.custom_sources) {
      const srv = srvByPath.get(bakSrc.path)
      if (!srv) {
        newFromBackup++
      } else if (srv.label !== bakSrc.label) {
        conflicts.push({
          id: `log_sources:path:${bakSrc.id}`,
          section: 'log_sources',
          title: `Log Path ${bakSrc.path}`,
          subtitle: 'Same file path registered under a different label',
          reason: 'Label differs',
          serverSummary: srv.label,
          backupSummary: bakSrc.label,
        })
      }
    }

    const srvHasSaved = Boolean(serverSavedMonitor?.sources?.length || serverSavedMonitor?.source)
    const bakHasSaved = Boolean(bundle.log_sources.saved_monitor?.sources?.length || bundle.log_sources.saved_monitor?.source)
    if (srvHasSaved && bakHasSaved && !stableCompare(serverSavedMonitor, bundle.log_sources.saved_monitor)) {
      conflicts.push({
        id: 'log_sources:saved_monitor',
        section: 'log_sources',
        title: 'Saved Monitor Target Selection',
        subtitle: 'Monitored log source selection or parameter differs',
        reason: 'Monitor configuration differs',
        serverSummary: `${serverSavedMonitor.sources?.length ?? 1} source(s), param: "${serverSavedMonitor.parameter ?? ''}"`,
        backupSummary: `${bundle.log_sources.saved_monitor.sources?.length ?? 1} source(s), param: "${bundle.log_sources.saved_monitor.parameter ?? ''}"`,
      })
    }

    const status: RestoreSectionInspection['status'] =
      conflicts.length > 0
        ? 'conflicts'
        : onlyOnServer > 0 && newFromBackup > 0
          ? 'merge_choice_needed'
          : 'clean'

    sections.push({
      section: 'log_sources',
      label: 'Log Sources Configuration',
      included: true,
      status,
      serverCount: serverCustomLogs.length,
      backupCount: bundle.log_sources.custom_sources.length,
      onlyOnServer,
      newFromBackup,
      conflicts,
      ...(status === 'merge_choice_needed'
        ? {
            mergeHint: `No log path conflicts. Server has ${onlyOnServer} custom path(s) and backup adds ${newFromBackup}.`,
          }
        : {}),
    })
  }

  // 6. Backup Schedule & History
  if (bundle.categories.includes('backups') && bundle.backups) {
    const conflicts: RestoreConflictItem[] = []
    if (store.hasSetting('backup_schedule') && !stableCompare(serverBackupCfg, bundle.backups.schedule)) {
      conflicts.push({
        id: 'backups:schedule',
        section: 'backups',
        title: 'Scheduled Backup Configuration',
        subtitle: 'Frequency, destinations, or time differ',
        reason: 'Backup schedule differs',
        serverSummary: `${serverBackupCfg.enabled ? 'Enabled' : 'Disabled'} - ${serverBackupCfg.frequency} at ${serverBackupCfg.time_tehran}`,
        backupSummary: `${bundle.backups.schedule.enabled ? 'Enabled' : 'Disabled'} - ${bundle.backups.schedule.frequency} at ${bundle.backups.schedule.time_tehran}`,
      })
    }

    const srvIds = new Set(serverBackupHistory.map((h) => h.id))
    const bakIds = new Set(bundle.backups.history.map((h) => h.id))
    const onlyOnServer = serverBackupHistory.filter((h) => !bakIds.has(h.id)).length
    const newFromBackup = bundle.backups.history.filter((h) => !srvIds.has(h.id)).length

    const status: RestoreSectionInspection['status'] =
      conflicts.length > 0
        ? 'conflicts'
        : onlyOnServer > 0 && newFromBackup > 0
          ? 'merge_choice_needed'
          : 'clean'

    sections.push({
      section: 'backups',
      label: 'Scheduled Backups',
      included: true,
      status,
      serverCount: serverBackupHistory.length,
      backupCount: bundle.backups.history.length,
      onlyOnServer,
      newFromBackup,
      conflicts,
      ...(status === 'merge_choice_needed'
        ? {
            mergeHint: `No schedule conflict. Server has ${onlyOnServer} history record(s) and backup adds ${newFromBackup}.`,
          }
        : {}),
    })
  }

  const totalConflicts = sections.reduce((sum, s) => sum + s.conflicts.length, 0)
  const needsInteraction = sections.some((s) => s.status !== 'clean')

  return {
    schema: bundle.schema,
    created_at: bundle.created_at,
    categories: bundle.categories,
    isFreshServer,
    needsInteraction,
    totalConflicts,
    sections,
  }
}

export function applyBackupRestore(
  store: MemoryStore,
  auth: AuthManager,
  bundle: ManualBackupBundle,
  plan: RestoreApplyPlan,
  stopMonitor?: () => void,
): RestoreApplyReport {
  const mode = plan.mode === 'advanced' ? 'advanced' : 'simple'
  const defaultPref: 'backup' | 'server' = plan.simplePreference === 'server' ? 'server' : 'backup'
  const mergeByDefault = plan.simpleMerge !== false

  const pickConflict = (conflictId: string): 'server' | 'backup' => {
    if (mode === 'advanced') {
      return plan.conflictChoices?.[conflictId] === 'server' ? 'server' : 'backup'
    }
    if (!mergeByDefault) return 'backup'
    return defaultPref
  }

  const pickSectionStrategy = (section: DataCategory): SectionMergeStrategy => {
    if (mode === 'advanced') {
      const s = plan.sectionStrategies?.[section]
      if (s === 'merge' || s === 'server' || s === 'backup') return s
      return 'merge'
    }
    if (mergeByDefault) return 'merge'
    return 'backup'
  }

  const report: RestoreApplyReport = {
    mode,
    restored: {
      eventsAdded: 0,
      eventsUpdated: 0,
      eventsTotal: store.allEvents().length,
      usersTotal: auth.listUsers().length,
      modelsTotal: store.modelRuns().length,
      connectionsUpdated: false,
      logSourcesUpdated: false,
      backupsUpdated: false,
    },
    summary: [],
  }

  // 1. Users & Superadmin
  if (bundle.categories.includes('users') && bundle.users) {
    const strategy = pickSectionStrategy('users')
    const srv = auth.exportBackupState()
    const bak = bundle.users

    if (strategy === 'server') {
      report.restored.usersTotal = srv.users.length
      report.summary.push(`Kept existing server accounts (${srv.users.length})`)
    } else if (strategy === 'backup') {
      auth.applyBackupState(bak)
      report.restored.usersTotal = auth.listUsers().length
      report.summary.push(`Restored ${report.restored.usersTotal} account(s) & Superadmin token from backup`)
    } else {
      const mergedMap = new Map<string, AuthUserRecord>()
      for (const u of srv.users) mergedMap.set(u.username.toLowerCase(), { ...u })

      let nextSuperId = srv.superadminUserId
      for (const bakUser of bak.users) {
        const lower = bakUser.username.toLowerCase()
        const existing = mergedMap.get(lower)
        if (!existing) {
          mergedMap.set(lower, { ...bakUser })
        } else {
          const choice = pickConflict(`users:account:${lower}`)
          if (choice === 'backup') {
            mergedMap.set(lower, { ...bakUser })
            if (srv.superadminUserId === existing.id) {
              nextSuperId = bakUser.id
            }
          }
        }
      }

      const tokenChoice = pickConflict('users:superadmin_token')
      const nextTokenHash =
        !srv.superadminTokenHash || tokenChoice === 'backup'
          ? bak.superadminTokenHash ?? srv.superadminTokenHash
          : srv.superadminTokenHash
      const nextTokenVer =
        !srv.superadminTokenHash || tokenChoice === 'backup'
          ? Math.max(srv.tokenVersion, bak.tokenVersion)
          : srv.tokenVersion

      const srvSuper = srv.users.find((u) => u.id === srv.superadminUserId)
      const bakSuper = bak.users.find((u) => u.id === bak.superadminUserId)
      if (!srvSuper && bakSuper) {
        const resolved = mergedMap.get(bakSuper.username.toLowerCase())
        nextSuperId = resolved?.id ?? bak.superadminUserId
      } else if (srvSuper && bakSuper && srvSuper.username.toLowerCase() !== bakSuper.username.toLowerCase()) {
        const holderChoice = pickConflict('users:superadmin_holder')
        const winnerName = holderChoice === 'backup' ? bakSuper.username.toLowerCase() : srvSuper.username.toLowerCase()
        nextSuperId = mergedMap.get(winnerName)?.id ?? nextSuperId
      }

      auth.applyBackupState({
        version: 1,
        users: [...mergedMap.values()],
        superadminUserId: nextSuperId,
        superadminTokenHash: nextTokenHash,
        tokenVersion: nextTokenVer,
        updatedAt: new Date().toISOString(),
      })
      report.restored.usersTotal = auth.listUsers().length
      report.summary.push(`Merged accounts (${report.restored.usersTotal} total account(s))`)
    }
  }

  // 2. Events
  if (bundle.categories.includes('events') && Array.isArray(bundle.events)) {
    const strategy = pickSectionStrategy('events')
    const srvEvents = store.allEvents()

    if (strategy === 'server') {
      report.restored.eventsTotal = srvEvents.length
      report.summary.push(`Kept existing server events (${srvEvents.length})`)
    } else if (strategy === 'backup') {
      store.replaceEvents(bundle.events)
      report.restored.eventsAdded = bundle.events.length
      report.restored.eventsTotal = store.allEvents().length
      report.summary.push(`Restored ${report.restored.eventsTotal} event(s) from backup`)
    } else {
      const byKey = new Map<string, StoredEvent>()
      const byTs = new Map<string, StoredEvent>()
      for (const ev of srvEvents) {
        byKey.set(ev.record_key, ev)
        byTs.set(ev.ts, ev)
      }

      let added = 0
      let updated = 0
      for (const bakEv of bundle.events) {
        const existingKey = byKey.get(bakEv.record_key)
        if (existingKey) {
          if (eventsDiffer(existingKey, bakEv)) {
            if (pickConflict(`events:key:${bakEv.record_key}`) === 'backup') {
              byKey.set(bakEv.record_key, bakEv)
              updated++
            }
          }
          continue
        }
        const existingTs = byTs.get(bakEv.ts)
        if (existingTs && existingTs.record_key !== bakEv.record_key) {
          if (pickConflict(`events:ts:${bakEv.record_key}`) === 'backup') {
            byKey.delete(existingTs.record_key)
            byKey.set(bakEv.record_key, bakEv)
            byTs.set(bakEv.ts, bakEv)
            updated++
          }
          continue
        }
        byKey.set(bakEv.record_key, bakEv)
        byTs.set(bakEv.ts, bakEv)
        added++
      }

      store.replaceEvents([...byKey.values()])
      report.restored.eventsAdded = added
      report.restored.eventsUpdated = updated
      report.restored.eventsTotal = store.allEvents().length
      report.summary.push(`Restored events (+${added} added, ${updated} updated, ${report.restored.eventsTotal} total)`)
    }
  }

  // 3. Connections
  if (bundle.categories.includes('connections') && bundle.connections) {
    const strategy = pickSectionStrategy('connections')
    const srv = structuredClone(getNotificationChannels(store))
    const bak = bundle.connections

    if (strategy !== 'server') {
      let changed = false
      if (bak.email) {
        const emailConflict = isEmailNonDefault(srv.email) && !stableCompare(srv.email, bak.email)
        if (strategy === 'backup' || !emailConflict || pickConflict('connections:email') === 'backup') {
          srv.email = structuredClone(bak.email)
          changed = true
        }
      }
      if (bak.telegram) {
        const tgConflict = isTelegramNonDefault(srv.telegram) && !stableCompare(srv.telegram, bak.telegram)
        if (strategy === 'backup' || !tgConflict || pickConflict('connections:telegram') === 'backup') {
          srv.telegram = structuredClone(bak.telegram)
          changed = true
        }
      }
      if (typeof bak.alert_min_risk === 'number') {
        const riskConflict = store.hasSetting('notifications') && srv.alert_min_risk !== bak.alert_min_risk
        if (strategy === 'backup' || !riskConflict || pickConflict('connections:alert_min_risk') === 'backup') {
          srv.alert_min_risk = bak.alert_min_risk
          changed = true
        }
      }
      if (bak.export_recipients) {
        srv.export_recipients = structuredClone(bak.export_recipients)
      }
      if (changed) {
        store.setSetting('notifications', srv)
        report.restored.connectionsUpdated = true
        report.summary.push('Restored External Connections settings (encrypted at rest)')
      }
    }
  }

  // 4. Models
  if (bundle.categories.includes('models') && bundle.models) {
    const strategy = pickSectionStrategy('models')
    const srvRuns = store.portableModelRuns()
    if (strategy === 'server') {
      report.restored.modelsTotal = srvRuns.length
      report.summary.push(`Kept existing server models (${srvRuns.length})`)
    } else if (strategy === 'backup') {
      store.replaceModelRuns(bundle.models.runs, bundle.models.active_model || DEFAULT_MODEL_ID)
      report.restored.modelsTotal = store.modelRuns().length
      report.summary.push(`Restored ${report.restored.modelsTotal} custom model(s) from backup`)
    } else {
      const map = new Map<string, PortableRun>()
      for (const r of srvRuns) map.set(r.run.id, r)
      for (const bakRun of bundle.models.runs) {
        const existing = map.get(bakRun.run.id)
        if (!existing || pickConflict(`models:run:${bakRun.run.id}`) === 'backup') {
          map.set(bakRun.run.id, bakRun)
        }
      }
      let nextActive = store.activeModel()
      if (!store.hasSetting('active_model') || pickConflict('models:active_model') === 'backup') {
        nextActive = bundle.models.active_model || DEFAULT_MODEL_ID
      }
      store.replaceModelRuns([...map.values()], nextActive)
      report.restored.modelsTotal = store.modelRuns().length
      report.summary.push(`Merged custom models (${report.restored.modelsTotal} total)`)
    }
  }

  // 5. Log Sources
  if (bundle.categories.includes('log_sources') && bundle.log_sources) {
    const strategy = pickSectionStrategy('log_sources')
    if (strategy !== 'server') {
      stopMonitor?.()
      const srvCustom = store.getSetting<CustomLogSourceEntry[]>(CUSTOM_LOG_SOURCES_KEY, [])
      const srvSaved = store.getSetting<{ source?: string; sources?: string[]; parameter?: string }>('log_source', {})

      if (strategy === 'backup') {
        store.setSetting(CUSTOM_LOG_SOURCES_KEY, bundle.log_sources.custom_sources)
        store.setSetting('log_source', bundle.log_sources.saved_monitor)
      } else {
        const byPath = new Map(srvCustom.map((s) => [s.path, s]))
        for (const bakSrc of bundle.log_sources.custom_sources) {
          const existing = byPath.get(bakSrc.path)
          if (!existing || pickConflict(`log_sources:path:${bakSrc.id}`) === 'backup') {
            byPath.set(bakSrc.path, bakSrc)
          }
        }
        store.setSetting(CUSTOM_LOG_SOURCES_KEY, [...byPath.values()])
        const srvHasSaved = Boolean(srvSaved?.sources?.length || srvSaved?.source)
        if (!srvHasSaved || pickConflict('log_sources:saved_monitor') === 'backup') {
          store.setSetting('log_source', bundle.log_sources.saved_monitor)
        }
      }
      report.restored.logSourcesUpdated = true
      report.summary.push('Restored Log Sources configuration')
    }
  }

  // 6. Backup Schedule & History
  if (bundle.categories.includes('backups') && bundle.backups) {
    const strategy = pickSectionStrategy('backups')
    if (strategy !== 'server') {
      const srvHist = getBackupHistory(store)
      if (strategy === 'backup') {
        store.setSetting('backup_schedule', bundle.backups.schedule)
        store.setSetting('backup_history', bundle.backups.history)
      } else {
        if (!store.hasSetting('backup_schedule') || pickConflict('backups:schedule') === 'backup') {
          store.setSetting('backup_schedule', bundle.backups.schedule)
        }
        const byId = new Map(srvHist.map((h) => [h.id, h]))
        for (const h of bundle.backups.history) {
          if (!byId.has(h.id)) byId.set(h.id, h)
        }
        const merged = [...byId.values()].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)).slice(0, 60)
        store.setSetting('backup_history', merged)
      }
      report.restored.backupsUpdated = true
      report.summary.push('Restored Scheduled Backup settings & history')
    }
  }

  return report
}
