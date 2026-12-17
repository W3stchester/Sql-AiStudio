import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { resolve, sep } from 'node:path'
import { jsPDF } from 'jspdf'
import autoTable from 'jspdf-autotable'
import type { MemoryStore, StoredEvent } from './store.ts'
import {
  getEmailRecipients,
  getNotificationChannels,
  getTelegramRecipients,
  sendExportPackage,
  type ExportAttachmentFile,
  type ExportAttachmentFormat,
  type ExportAttachmentSender,
} from './notifications.ts'
import { formatTehranTimestamp, resolveEventOrigin, resolveModelLabel, type ExportReportMeta } from './messageTemplates.ts'
import { defaultScheduler, TaskPriority } from './priorityScheduler.ts'

export type BackupFrequency = 'hourly' | 'every_6h' | 'every_12h' | 'daily' | 'weekly'
export type BackupWindow = 'all' | 'since_last' | 'last_24h' | 'last_7d' | 'last_30d'
export type BackupVerdictScope = 'all' | 'Suspicious' | 'Normal'

export interface BackupScheduleConfig {
  enabled: boolean
  frequency: BackupFrequency
  time_tehran: string // HH:MM
  weekday: number // 0 (Sun) .. 6 (Sat)
  formats: ExportAttachmentFormat[]
  destinations: {
    server: boolean
    telegram: boolean
    email: boolean
  }
  recipients?: {
    email: string[] | null
    telegram: string[] | null
  }
  scope: {
    verdict: BackupVerdictScope
    window: BackupWindow
    skip_empty: boolean
  }
  retention_count: number
  last_run_at: string | null
  next_run_at: string | null
}

export interface BackupFileMeta {
  filename: string
  format: ExportAttachmentFormat
  size_bytes: number
  saved_on_server: boolean
}

export interface BackupDeliveryOutcome {
  target: 'server' | 'telegram' | 'email'
  status: 'saved' | 'sent' | 'failed' | 'skipped'
  detail?: string
}

export interface BackupRunRecord {
  id: string
  trigger: 'scheduled' | 'manual'
  created_at: string
  record_count: number
  suspicious_count: number
  normal_count: number
  alerted_count: number
  formats: ExportAttachmentFormat[]
  files: BackupFileMeta[]
  deliveries: BackupDeliveryOutcome[]
  status: 'completed' | 'partial' | 'failed' | 'skipped'
}

const BACKUP_CONFIG_KEY = 'backup_schedule'
const BACKUP_HISTORY_KEY = 'backup_history'
const MAX_HISTORY_ITEMS = 60

const WEEKDAY_NAMES = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']

const tehranPartsFmt = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'Asia/Tehran',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  weekday: 'short',
  hourCycle: 'h23',
  calendar: 'gregory',
})

const regionNames = (() => {
  try {
    return new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' })
  } catch {
    return null
  }
})()

function getTehranClock(date: Date) {
  const parts = tehranPartsFmt.formatToParts(date)
  const get = (t: string) => parts.find((p) => p.type === t)?.value ?? '00'
  const wdMap: Record<string, number> = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 }
  return {
    year: Number(get('year')),
    month: Number(get('month')),
    day: Number(get('day')),
    hour: Number(get('hour')),
    minute: Number(get('minute')),
    second: Number(get('second')),
    weekday: wdMap[get('weekday')] ?? 0,
  }
}

export function formatBackupFilename(format: ExportAttachmentFormat, date: Date = new Date()): string {
  const c = getTehranClock(date)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `SQL-Sniffer_${c.year}-${pad(c.month)}-${pad(c.day)}_${pad(c.hour)}-${pad(c.minute)}-${pad(c.second)}.${format}`
}

export function describeSchedule(config: BackupScheduleConfig): string {
  if (config.frequency === 'hourly') return 'Every hour'
  if (config.frequency === 'every_6h') return 'Every 6 hours'
  if (config.frequency === 'every_12h') return 'Every 12 hours'
  if (config.frequency === 'weekly') {
    const day = WEEKDAY_NAMES[config.weekday] ?? 'Friday'
    return `Weekly on ${day} at ${config.time_tehran} Tehran`
  }
  return `Daily at ${config.time_tehran} Tehran`
}

function tehranDateTimeToUtc(year: number, month: number, day: number, hour: number, minute: number): Date {
  const targetUtcApprox = Date.UTC(year, month - 1, day, hour, minute, 0)
  let guess = targetUtcApprox - 3.5 * 3600 * 1000
  for (let i = 0; i < 4; i++) {
    const c = getTehranClock(new Date(guess))
    const currentWall = Date.UTC(c.year, c.month - 1, c.day, c.hour, c.minute, 0)
    const diff = targetUtcApprox - currentWall
    if (diff === 0) break
    guess += diff
  }
  return new Date(guess)
}

export function computeNextRunAt(config: Pick<BackupScheduleConfig, 'enabled' | 'frequency' | 'time_tehran' | 'weekday'>, now: Date = new Date()): string | null {
  if (!config.enabled) return null

  const c = getTehranClock(now)

  if (config.frequency === 'hourly' || config.frequency === 'every_6h' || config.frequency === 'every_12h') {
    const stepHours = config.frequency === 'hourly' ? 1 : config.frequency === 'every_6h' ? 6 : 12
    const nextHour = Math.floor(c.hour / stepHours) * stepHours + stepHours
    const extraDays = Math.floor(nextHour / 24)
    const hourMod = nextHour % 24
    const base = new Date(Date.UTC(c.year, c.month - 1, c.day + extraDays))
    return tehranDateTimeToUtc(base.getUTCFullYear(), base.getUTCMonth() + 1, base.getUTCDate(), hourMod, 0).toISOString()
  }

  const [hhRaw, mmRaw] = config.time_tehran.split(':')
  const hh = Math.max(0, Math.min(23, Number(hhRaw) || 0))
  const mm = Math.max(0, Math.min(59, Number(mmRaw) || 0))

  if (config.frequency === 'daily') {
    let candidate = tehranDateTimeToUtc(c.year, c.month, c.day, hh, mm)
    if (candidate.getTime() <= now.getTime() + 1000) {
      const tomorrow = new Date(Date.UTC(c.year, c.month - 1, c.day + 1))
      candidate = tehranDateTimeToUtc(tomorrow.getUTCFullYear(), tomorrow.getUTCMonth() + 1, tomorrow.getUTCDate(), hh, mm)
    }
    return candidate.toISOString()
  }

  // Weekly
  const targetWeekday = Math.max(0, Math.min(6, Math.round(config.weekday)))
  let deltaDays = (targetWeekday - c.weekday + 7) % 7
  const targetDate = new Date(Date.UTC(c.year, c.month - 1, c.day + deltaDays))
  let candidate = tehranDateTimeToUtc(targetDate.getUTCFullYear(), targetDate.getUTCMonth() + 1, targetDate.getUTCDate(), hh, mm)
  if (candidate.getTime() <= now.getTime() + 1000) {
    deltaDays += 7
    const nextWeek = new Date(Date.UTC(c.year, c.month - 1, c.day + deltaDays))
    candidate = tehranDateTimeToUtc(nextWeek.getUTCFullYear(), nextWeek.getUTCMonth() + 1, nextWeek.getUTCDate(), hh, mm)
  }
  return candidate.toISOString()
}

export function defaultBackupConfig(): BackupScheduleConfig {
  return {
    enabled: false,
    frequency: 'daily',
    time_tehran: '02:00',
    weekday: 5,
    formats: ['json', 'csv'],
    destinations: {
      server: true,
      telegram: false,
      email: false,
    },
    recipients: {
      email: null,
      telegram: null,
    },
    scope: {
      verdict: 'all',
      window: 'last_24h',
      skip_empty: false,
    },
    retention_count: 14,
    last_run_at: null,
    next_run_at: null,
  }
}

export function getBackupConfig(store: MemoryStore): BackupScheduleConfig {
  const cfg = store.getSetting<BackupScheduleConfig>(BACKUP_CONFIG_KEY, defaultBackupConfig())
  return {
    ...cfg,
    recipients: {
      email: Array.isArray(cfg.recipients?.email) ? cfg.recipients.email : null,
      telegram: Array.isArray(cfg.recipients?.telegram) ? cfg.recipients.telegram : null,
    },
  }
}

export function getBackupHistory(store: MemoryStore): BackupRunRecord[] {
  return store.getSetting<BackupRunRecord[]>(BACKUP_HISTORY_KEY, [])
}

export function validateBackupConfigUpdate(body: unknown, prev: BackupScheduleConfig): BackupScheduleConfig {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new Error('Missing backup configuration.')
  }
  const data = body as Record<string, unknown>

  const enabled = typeof data.enabled === 'boolean' ? data.enabled : prev.enabled
  const frequency = data.frequency
  if (frequency !== 'hourly' && frequency !== 'every_6h' && frequency !== 'every_12h' && frequency !== 'daily' && frequency !== 'weekly') {
    throw new Error('Choose a valid backup frequency.')
  }

  const timeTehran = typeof data.time_tehran === 'string' ? data.time_tehran.trim() : prev.time_tehran
  if (!/^([01]\d|2[0-3]):([0-5]\d)$/.test(timeTehran)) {
    throw new Error('Enter a valid 24-hour Tehran time (HH:MM).')
  }

  const rawWeekday = data.weekday === undefined ? prev.weekday : data.weekday
  const weekday =
    typeof rawWeekday === 'number'
      ? rawWeekday
      : typeof rawWeekday === 'string' && /^\d$/.test(rawWeekday.trim())
        ? Number.parseInt(rawWeekday.trim(), 10)
        : NaN
  if (!Number.isInteger(weekday) || weekday < 0 || weekday > 6) {
    throw new Error('Choose a valid day of the week (0–6).')
  }

  if (!Array.isArray(data.formats)) {
    throw new Error('Select at least one backup file format.')
  }
  const hasUnsupportedFormat = data.formats.some((f) => f !== 'json' && f !== 'csv' && f !== 'pdf')
  if (hasUnsupportedFormat) {
    throw new Error('Select only supported backup file formats (JSON, CSV, or PDF).')
  }
  const formats = [...new Set(data.formats)] as ExportAttachmentFormat[]
  if (formats.length === 0) {
    throw new Error('Select at least one backup file format (JSON, CSV, or PDF).')
  }

  const dest = (data.destinations && typeof data.destinations === 'object' ? data.destinations : {}) as Record<string, unknown>
  const destinations = {
    server: Boolean(dest.server),
    telegram: Boolean(dest.telegram),
    email: Boolean(dest.email),
  }
  if (!destinations.server && !destinations.telegram && !destinations.email) {
    throw new Error('Enable at least one destination (Server, Telegram, or Email).')
  }

  const rawScope = (data.scope && typeof data.scope === 'object' ? data.scope : {}) as Record<string, unknown>
  const verdict = rawScope.verdict
  if (verdict !== 'all' && verdict !== 'Suspicious' && verdict !== 'Normal') {
    throw new Error('Choose a valid record verdict scope.')
  }
  const window = rawScope.window
  if (window !== 'all' && window !== 'since_last' && window !== 'last_24h' && window !== 'last_7d' && window !== 'last_30d') {
    throw new Error('Choose a valid backup time window.')
  }
  const skip_empty = Boolean(rawScope.skip_empty)

  const rawRetention = data.retention_count === undefined ? prev.retention_count : data.retention_count
  const retention =
    typeof rawRetention === 'number'
      ? rawRetention
      : typeof rawRetention === 'string' && /^\d{1,3}$/.test(rawRetention.trim())
        ? Number.parseInt(rawRetention.trim(), 10)
        : NaN
  if (!Number.isInteger(retention) || retention < 1 || retention > 100) {
    throw new Error('Retention limit must be an integer between 1 and 100 server snapshots.')
  }

  const prevRecipients = {
    email: Array.isArray(prev.recipients?.email) ? prev.recipients.email : null,
    telegram: Array.isArray(prev.recipients?.telegram) ? prev.recipients.telegram : null,
  }
  const rawRec =
    data.recipients && typeof data.recipients === 'object' && !Array.isArray(data.recipients)
      ? (data.recipients as Record<string, unknown>)
      : null
  const parseListOrNull = (val: unknown, fallback: string[] | null, maxLen: number): string[] | null => {
    if (val === undefined) return fallback
    if (val === null) return null
    if (!Array.isArray(val)) throw new Error('Invalid backup recipient selection.')
    return [...new Set(val.filter((x): x is string => typeof x === 'string' && x.trim().length > 0 && x.length <= maxLen).map((x) => x.trim()))]
  }
  const recipients = {
    email: parseListOrNull(rawRec?.email, prevRecipients.email, 254),
    telegram: parseListOrNull(rawRec?.telegram, prevRecipients.telegram, 20),
  }

  const next: BackupScheduleConfig = {
    enabled,
    frequency,
    time_tehran: timeTehran,
    weekday,
    formats,
    destinations,
    recipients,
    scope: { verdict, window, skip_empty },
    retention_count: retention,
    last_run_at: prev.last_run_at,
    next_run_at: computeNextRunAt({ enabled, frequency, time_tehran: timeTehran, weekday }),
  }
  return next
}

export function getBackupsDir(baseDir: string): string {
  return resolve(baseDir, 'data', 'backups')
}

export function resolveSafeBackupFilePath(baseDir: string, runId: string, filename: string): string | null {
  if (!/^[a-f0-9]{16,64}$/.test(runId)) return null
  if (!/^[A-Za-z0-9._-]{1,120}\.(csv|json|pdf)$/.test(filename) || filename.includes('..')) return null
  const backupsDir = getBackupsDir(baseDir)
  const runDir = resolve(backupsDir, runId)
  if (!runDir.startsWith(backupsDir + sep)) return null
  const filePath = resolve(runDir, filename)
  if (!filePath.startsWith(runDir + sep)) return null
  return filePath
}

function resolveCountryName(code?: string | null): string | null {
  if (!code) return null
  const upper = code.trim().toUpperCase()
  if (!upper || upper === 'ZZ') return null
  if (upper === 'LO' || upper === 'LOCAL') return 'Local'
  if (/^[A-Z]{2}$/.test(upper)) return regionNames?.of(upper) ?? null
  return code.trim()
}

function classifySeverity(confidence: number): 'Critical' | 'High' | 'Moderate' | 'Safe' {
  const pct = Math.max(0, Math.min(100, confidence * 100))
  if (pct >= 90) return 'Critical'
  if (pct >= 70) return 'High'
  if (pct >= 50) return 'Moderate'
  return 'Safe'
}

function buildServerJsonBackup(
  events: StoredEvent[],
  customModelNames: Record<string, string>,
  config: BackupScheduleConfig,
  trigger: 'scheduled' | 'manual',
  now: Date,
): Buffer {
  let suspicious = 0
  let normal = 0
  let alerted = 0
  let peakRisk = 0
  let riskSum = 0
  const severity = { critical: 0, high: 0, moderate: 0, safe: 0 }
  const attackCounts = new Map<string, number>()
  const ipCounts = new Map<string, { total: number; suspicious: number; country_code: string | null; country_name: string | null }>()

  const fullEvents = events.map((ev) => {
    const riskPct = Number(Math.max(0, Math.min(100, ev.confidence * 100)).toFixed(2))
    if (riskPct > peakRisk) peakRisk = riskPct
    if (ev.prediction === 1) {
      suspicious += 1
      riskSum += riskPct
      const at = ev.attack_type?.trim() || 'Generic / Obfuscated'
      attackCounts.set(at, (attackCounts.get(at) ?? 0) + 1)
    } else {
      normal += 1
    }
    if (ev.alerted) alerted += 1
    const sev = classifySeverity(ev.confidence)
    if (sev === 'Critical') severity.critical += 1
    else if (sev === 'High') severity.high += 1
    else if (sev === 'Moderate') severity.moderate += 1
    else severity.safe += 1

    const countryCode = ev.country?.trim() || null
    const countryName = resolveCountryName(countryCode)
    if (ev.source_ip?.trim()) {
      const ip = ev.source_ip.trim()
      const rec = ipCounts.get(ip) ?? { total: 0, suspicious: 0, country_code: countryCode, country_name: countryName }
      rec.total += 1
      if (ev.prediction === 1) rec.suspicious += 1
      ipCounts.set(ip, rec)
    }
    const endpoint = [ev.method?.trim(), ev.path?.trim()].filter(Boolean).join(' ') || null
    const detectorId = ev.detector?.trim() || 'default-logistic'
    const unixMs = Date.parse(ev.ts)

    return {
      id: ev.id,
      record_key: ev.record_key || null,
      time_tehran: formatTehranTimestamp(ev.ts),
      time_utc: ev.ts,
      timestamp_unix_ms: Number.isFinite(unixMs) ? unixMs : null,
      verdict: ev.verdict,
      prediction: ev.prediction,
      confidence: ev.confidence,
      risk_score_pct: riskPct,
      severity: sev,
      attack_type: ev.attack_type ?? null,
      detector_id: detectorId,
      model: resolveModelLabel(ev.detector, customModelNames),
      method: ev.method ?? null,
      path: ev.path ?? null,
      endpoint,
      query: ev.query,
      query_length: ev.query.length,
      source_ip: ev.source_ip ?? null,
      location: {
        country_code: countryCode,
        country_name: countryName,
        region: ev.region ?? null,
        city: ev.city ?? null,
        label: [ev.city, ev.region, countryName || countryCode].filter(Boolean).join(', ') || null,
        latitude: ev.lat ?? null,
        longitude: ev.lon ?? null,
      },
      user_agent: ev.user_agent ?? null,
      origin: resolveEventOrigin(ev),
      domain: ev.domain ?? null,
      source: ev.source ?? null,
      log_source: ev.log_source ?? null,
      log_path: ev.log_path ?? null,
      log_line: ev.log_line || null,
      alerted: Boolean(ev.alerted),
    }
  })

  const payload = {
    schema_version: 2,
    application: 'SQL-Sniffer',
    backup: {
      trigger,
      schedule: describeSchedule(config),
      scope: config.scope,
    },
    exported_at_tehran: formatTehranTimestamp(now),
    exported_at_utc: now.toISOString(),
    timezone: 'Asia/Tehran',
    summary: {
      total_records: events.length,
      suspicious,
      normal,
      alerted,
      attack_rate_pct: events.length ? Number(((suspicious / events.length) * 100).toFixed(2)) : 0,
      avg_suspicious_risk_pct: suspicious ? Number((riskSum / suspicious).toFixed(2)) : 0,
      peak_risk_pct: peakRisk,
      severity_buckets: severity,
      attack_types: [...attackCounts.entries()]
        .sort((a, b) => b[1] - a[1])
        .map(([type, count]) => ({ type, count })),
      source_ips: [...ipCounts.entries()]
        .sort((a, b) => b[1].suspicious - a[1].suspicious || b[1].total - a[1].total)
        .map(([ip, info]) => ({ ip, ...info })),
    },
    events: fullEvents,
  }

  return Buffer.from(JSON.stringify(payload, null, 2), 'utf8')
}

function escapeCsvCell(value: string | number | boolean | null | undefined): string {
  const text = typeof value === 'string' && /^(?:[\t\r\n]|\s*[=+\-@])/.test(value) ? "'" + value : String(value ?? '')
  return /[",\r\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text
}

function buildServerCsvBackup(events: StoredEvent[], customModelNames: Record<string, string>): Buffer {
  const cols = [
    'id',
    'record_key',
    'time_tehran',
    'time_utc',
    'timestamp_unix_ms',
    'verdict',
    'prediction',
    'confidence',
    'risk_score_pct',
    'severity',
    'attack_type',
    'detector_id',
    'model',
    'method',
    'path',
    'endpoint',
    'query',
    'query_length',
    'source_ip',
    'country_code',
    'country_name',
    'region',
    'city',
    'location_label',
    'latitude',
    'longitude',
    'user_agent',
    'origin',
    'domain',
    'source',
    'log_source',
    'log_path',
    'log_line',
    'alerted',
  ]
  const rows = events.map((ev) => {
    const riskPct = Number(Math.max(0, Math.min(100, ev.confidence * 100)).toFixed(2))
    const countryCode = ev.country?.trim() || null
    const countryName = resolveCountryName(countryCode)
    const unixMs = Date.parse(ev.ts)
    const endpoint = [ev.method?.trim(), ev.path?.trim()].filter(Boolean).join(' ') || null
    const locLabel = [ev.city, ev.region, countryName || countryCode].filter(Boolean).join(', ') || null
    return [
      ev.id,
      ev.record_key || null,
      formatTehranTimestamp(ev.ts),
      ev.ts,
      Number.isFinite(unixMs) ? unixMs : null,
      ev.verdict,
      ev.prediction,
      ev.confidence,
      riskPct,
      classifySeverity(ev.confidence),
      ev.attack_type ?? null,
      ev.detector?.trim() || 'default-logistic',
      resolveModelLabel(ev.detector, customModelNames),
      ev.method ?? null,
      ev.path ?? null,
      endpoint,
      ev.query,
      ev.query.length,
      ev.source_ip ?? null,
      countryCode,
      countryName,
      ev.region ?? null,
      ev.city ?? null,
      locLabel,
      ev.lat ?? null,
      ev.lon ?? null,
      ev.user_agent ?? null,
      resolveEventOrigin(ev),
      ev.domain ?? null,
      ev.source ?? null,
      ev.log_source ?? null,
      ev.log_path ?? null,
      ev.log_line || null,
      Boolean(ev.alerted),
    ]
      .map(escapeCsvCell)
      .join(',')
  })
  return Buffer.from('\uFEFF' + [cols.join(','), ...rows].join('\r\n'), 'utf8')
}

function asciiSafe(text: string, maxLen = 120): string {
  const clean = text.replace(/[^\x20-\x7E]/g, ' ').replace(/\s+/g, ' ').trim()
  return clean.length <= maxLen ? clean : clean.slice(0, maxLen - 3) + '...'
}

function buildServerPdfBackup(
  events: StoredEvent[],
  customModelNames: Record<string, string>,
  config: BackupScheduleConfig,
  trigger: 'scheduled' | 'manual',
  now: Date,
): Buffer {
  const doc = new jsPDF({ orientation: 'landscape', unit: 'mm', format: 'a4', compress: true })
  const w = doc.internal.pageSize.getWidth()
  const h = doc.internal.pageSize.getHeight()
  const paintBg = () => {
    doc.setFillColor(11, 14, 20)
    doc.rect(0, 0, w, h, 'F')
    doc.setFillColor(14, 18, 27)
    doc.rect(0, 0, w, 17, 'F')
    doc.setDrawColor(36, 48, 68)
    doc.setLineWidth(0.25)
    doc.line(0, 17, w, 17)
    doc.setFont('helvetica', 'bold').setFontSize(11).setTextColor(248, 250, 252)
    doc.text('SQL-Sniffer', 11, 10.5)
    doc.setFont('helvetica', 'normal').setFontSize(8.5).setTextColor(148, 163, 184)
    doc.text(`|  ${trigger === 'scheduled' ? 'Scheduled Backup Report' : 'Manual Backup Report'}`, 36, 10.5)
    doc.text(`${formatTehranTimestamp(now)} Tehran`, w - 11, 10.5, { align: 'right' })
  }

  paintBg()

  const suspicious = events.filter((e) => e.prediction === 1).length
  const normal = events.length - suspicious
  const alerted = events.filter((e) => e.alerted === 1).length

  const cards = [
    { label: 'Total records', value: String(events.length), color: [56, 189, 248] as const },
    { label: 'Flagged requests', value: String(suspicious), color: [251, 113, 133] as const },
    { label: 'Normal traffic', value: String(normal), color: [52, 211, 153] as const },
    { label: 'Alerts sent', value: String(alerted), color: [251, 191, 36] as const },
  ]
  const cardW = (w - 22 - 12) / 4
  cards.forEach((c, idx) => {
    const x = 11 + idx * (cardW + 4)
    doc.setFillColor(18, 23, 33)
    doc.setDrawColor(36, 48, 68)
    doc.roundedRect(x, 22, cardW, 20, 2, 2, 'FD')
    doc.setFont('helvetica', 'normal').setFontSize(8).setTextColor(148, 163, 184)
    doc.text(c.label, x + 4, 28)
    doc.setFont('helvetica', 'bold').setFontSize(14).setTextColor(c.color[0], c.color[1], c.color[2])
    doc.text(c.value, x + 4, 37)
  })

  doc.setFont('helvetica', 'normal').setFontSize(8.5).setTextColor(148, 163, 184)
  doc.text(`Schedule: ${describeSchedule(config)}  |  Scope: ${config.scope.verdict} (${config.scope.window})`, 11, 48.5)

  autoTable(doc, {
    startY: 52,
    margin: { left: 11, right: 11, top: 22, bottom: 14 },
    head: [['Recorded (Tehran)', 'Verdict', 'Risk', 'Attack type', 'Origin & Domain', 'Source IP', 'Endpoint & Payload']],
    body: events.slice(0, 500).map((ev) => {
      const originParts = [resolveEventOrigin(ev)]
      if (ev.domain) originParts.push(ev.domain)
      return [
        formatTehranTimestamp(ev.ts),
        ev.verdict,
        `${(ev.confidence * 100).toFixed(1)}%`,
        asciiSafe(ev.attack_type || '-', 24),
        asciiSafe(originParts.join(' - '), 30),
        asciiSafe(ev.source_ip || '-', 18),
        asciiSafe(
          `${ev.method || ''} ${ev.path || ''} | ${ev.query}${ev.log_path ? ` [Path: ${ev.log_path}]` : ''}`,
          84,
        ),
      ]
    }),
    theme: 'plain',
    styles: {
      font: 'helvetica',
      fontSize: 7.4,
      textColor: [226, 232, 240],
      fillColor: [18, 23, 33],
      cellPadding: { top: 2.6, right: 2.5, bottom: 2.6, left: 2.5 },
      lineWidth: 0,
    },
    headStyles: {
      fillColor: [24, 31, 45],
      textColor: [148, 163, 184],
      fontStyle: 'bold',
    },
    alternateRowStyles: {
      fillColor: [15, 20, 30],
    },
    didDrawPage: (data) => {
      if (data.pageNumber > 1) paintBg()
    },
  })

  return Buffer.from(doc.output('arraybuffer'))
}

function filterEventsForBackup(events: StoredEvent[], config: BackupScheduleConfig, now: Date): StoredEvent[] {
  let minMs = 0
  if (config.scope.window === 'last_24h') minMs = now.getTime() - 24 * 3600 * 1000
  else if (config.scope.window === 'last_7d') minMs = now.getTime() - 7 * 24 * 3600 * 1000
  else if (config.scope.window === 'last_30d') minMs = now.getTime() - 30 * 24 * 3600 * 1000
  else if (config.scope.window === 'since_last' && config.last_run_at) {
    const parsed = Date.parse(config.last_run_at)
    if (Number.isFinite(parsed)) minMs = parsed
  }

  return events.filter((ev) => {
    if (config.scope.verdict !== 'all' && ev.verdict !== config.scope.verdict) return false
    if (minMs > 0) {
      const tsMs = Date.parse(ev.ts)
      if (Number.isFinite(tsMs) && tsMs < minMs) return false
    }
    return true
  })
}

function pruneServerSnapshots(baseDir: string, history: BackupRunRecord[], retentionCount: number): void {
  const backupsDir = getBackupsDir(baseDir)
  const serverRuns = history.filter((run) => run.files.some((f) => f.saved_on_server))
  if (serverRuns.length <= retentionCount) return

  const toPrune = serverRuns.slice(retentionCount)
  for (const old of toPrune) {
    const runDir = resolve(backupsDir, old.id)
    if (runDir.startsWith(backupsDir + sep) && existsSync(runDir)) {
      try {
        rmSync(runDir, { recursive: true, force: true })
      } catch {
        // ignore fs cleanup failures
      }
    }
    for (const file of old.files) {
      file.saved_on_server = false
    }
  }
}

export function deleteBackupRun(store: MemoryStore, baseDir: string, runId: string): boolean {
  if (!/^[a-f0-9]{16,64}$/.test(runId)) return false
  const history = getBackupHistory(store)
  const index = history.findIndex((r) => r.id === runId)
  if (index === -1) return false

  const backupsDir = getBackupsDir(baseDir)
  const runDir = resolve(backupsDir, runId)
  if (runDir.startsWith(backupsDir + sep) && existsSync(runDir)) {
    try {
      rmSync(runDir, { recursive: true, force: true })
    } catch {
      // ignore
    }
  }
  const next = history.filter((r) => r.id !== runId)
  store.setSetting(BACKUP_HISTORY_KEY, next)
  return true
}

export interface ClearBackupsFilter {
  formats?: Array<'csv' | 'json' | 'pdf'>
  from?: string | null
  until?: string | null
  resetSchedule?: boolean
}

function runMatchesBackupDate(run: BackupRunRecord, from?: string | null, until?: string | null): boolean {
  if (from && run.created_at < from) return false
  if (until && run.created_at > until) return false
  return true
}

export function countBackupsByFilter(
  store: MemoryStore,
  filter: ClearBackupsFilter = {},
): { runs: number; files: number } {
  const history = getBackupHistory(store)
  const formatSet = filter.formats && filter.formats.length > 0 ? new Set<string>(filter.formats) : null
  let runs = 0
  let files = 0
  for (const run of history) {
    if (!runMatchesBackupDate(run, filter.from, filter.until)) continue
    if (!formatSet) {
      runs += 1
      files += run.files.length
    } else {
      const matchedFiles = run.files.filter((f) => formatSet.has(f.format))
      if (matchedFiles.length > 0) {
        runs += 1
        files += matchedFiles.length
      }
    }
  }
  return { runs, files }
}

export function deleteBackupsByFilter(
  store: MemoryStore,
  baseDir: string,
  filter: ClearBackupsFilter = {},
): { removedRuns: number; removedFiles: number; scheduleReset: boolean } {
  const history = getBackupHistory(store)
  const formatSet = filter.formats && filter.formats.length > 0 ? new Set<string>(filter.formats) : null
  const backupsDir = getBackupsDir(baseDir)
  let removedRuns = 0
  let removedFiles = 0
  const nextHistory: BackupRunRecord[] = []

  for (const run of history) {
    if (!runMatchesBackupDate(run, filter.from, filter.until)) {
      nextHistory.push(run)
      continue
    }
    if (!formatSet) {
      const runDir = resolve(backupsDir, run.id)
      if (runDir.startsWith(backupsDir + sep) && existsSync(runDir)) {
        try {
          rmSync(runDir, { recursive: true, force: true })
        } catch {
          // ignore
        }
      }
      removedRuns += 1
      removedFiles += run.files.length
      continue
    }

    const keptFiles: BackupFileMeta[] = []
    let runRemovedAny = false
    for (const f of run.files) {
      if (formatSet.has(f.format)) {
        runRemovedAny = true
        removedFiles += 1
        if (f.saved_on_server) {
          const safeFile = resolveSafeBackupFilePath(baseDir, run.id, f.filename)
          if (safeFile && existsSync(safeFile)) {
            try {
              rmSync(safeFile, { force: true })
            } catch {
              // ignore
            }
          }
        }
      } else {
        keptFiles.push(f)
      }
    }

    if (!runRemovedAny) {
      nextHistory.push(run)
    } else if (keptFiles.length === 0) {
      const runDir = resolve(backupsDir, run.id)
      if (runDir.startsWith(backupsDir + sep) && existsSync(runDir)) {
        try {
          rmSync(runDir, { recursive: true, force: true })
        } catch {
          // ignore
        }
      }
      removedRuns += 1
    } else {
      nextHistory.push({
        ...run,
        files: keptFiles,
        formats: [...new Set(keptFiles.map((f) => f.format))],
      })
    }
  }

  store.setSetting(BACKUP_HISTORY_KEY, nextHistory)
  let scheduleReset = false
  if (filter.resetSchedule) {
    store.setSetting(BACKUP_CONFIG_KEY, defaultBackupConfig())
    scheduleReset = true
  }
  return { removedRuns, removedFiles, scheduleReset }
}

export function getServerBackupStats(baseDir: string, history: BackupRunRecord[]): { snapshotCount: number; totalBytes: number } {
  let snapshotCount = 0
  let totalBytes = 0

  for (const run of history) {
    let hasFile = false
    for (const f of run.files) {
      if (!f.saved_on_server) continue
      const fullPath = resolveSafeBackupFilePath(baseDir, run.id, f.filename)
      if (fullPath && existsSync(fullPath)) {
        hasFile = true
        try {
          totalBytes += statSync(fullPath).size
        } catch {
          totalBytes += f.size_bytes
        }
      }
    }
    if (hasFile) snapshotCount += 1
  }

  return { snapshotCount, totalBytes }
}

const backupExecutionQueues = new WeakMap<MemoryStore, Promise<unknown>>()

export function executeBackup(
  store: MemoryStore,
  baseDir: string,
  options: {
    trigger: 'scheduled' | 'manual'
    now?: Date
    overrideEvents?: StoredEvent[]
    sender?: ExportAttachmentSender
  },
): Promise<BackupRunRecord> {
  const prev = backupExecutionQueues.get(store) ?? Promise.resolve()
  const taskLabel = options.trigger === 'scheduled' ? 'Scheduled backup' : 'Manual backup'
  const runPromise = prev
    .catch(() => undefined)
    .then(() =>
      defaultScheduler.run(TaskPriority.HIGH, taskLabel, () => runBackupSerialized(store, baseDir, options)),
    )
  const tail = runPromise.finally(() => {
    if (backupExecutionQueues.get(store) === tail) {
      backupExecutionQueues.delete(store)
    }
  })
  backupExecutionQueues.set(store, tail)
  return runPromise
}

async function runBackupSerialized(
  store: MemoryStore,
  baseDir: string,
  options: {
    trigger: 'scheduled' | 'manual'
    now?: Date
    overrideEvents?: StoredEvent[]
    sender?: ExportAttachmentSender
  },
): Promise<BackupRunRecord> {
  const now = options.now ?? new Date()
  const config = getBackupConfig(store)
  const runId = randomUUID().replace(/-/g, '')
  const allEvents = options.overrideEvents ?? store.readSnapshot().data.events
  const matched = filterEventsForBackup(allEvents, config, now)

  const customModelNames: Record<string, string> = {}
  for (const r of typeof store.modelRuns === 'function' ? store.modelRuns() : []) {
    customModelNames[r.id] = r.name
  }

  const recordSkipped = (): BackupRunRecord => {
    const run: BackupRunRecord = {
      id: runId,
      trigger: options.trigger,
      created_at: now.toISOString(),
      record_count: 0,
      suspicious_count: 0,
      normal_count: 0,
      alerted_count: 0,
      formats: [...config.formats],
      files: [],
      deliveries: [
        ...(config.destinations.server ? [{ target: 'server' as const, status: 'skipped' as const, detail: 'No matching records' }] : []),
        ...(config.destinations.telegram ? [{ target: 'telegram' as const, status: 'skipped' as const, detail: 'No matching records' }] : []),
        ...(config.destinations.email ? [{ target: 'email' as const, status: 'skipped' as const, detail: 'No matching records' }] : []),
      ],
      status: 'skipped',
    }
    const nextConfig: BackupScheduleConfig = {
      ...config,
      last_run_at: now.toISOString(),
      next_run_at: computeNextRunAt(config, now),
    }
    store.setSetting(BACKUP_CONFIG_KEY, nextConfig)
    const history = [run, ...getBackupHistory(store)].slice(0, MAX_HISTORY_ITEMS)
    store.setSetting(BACKUP_HISTORY_KEY, history)
    return run
  }

  if (matched.length === 0 && config.scope.skip_empty) {
    return recordSkipped()
  }

  const attachments: ExportAttachmentFile[] = []
  for (const format of config.formats) {
    const filename = formatBackupFilename(format, now)
    if (format === 'json') {
      attachments.push({
        filename,
        format,
        content: buildServerJsonBackup(matched, customModelNames, config, options.trigger, now),
        mimeType: 'application/json; charset=utf-8',
      })
    } else if (format === 'csv') {
      attachments.push({
        filename,
        format,
        content: buildServerCsvBackup(matched, customModelNames),
        mimeType: 'text/csv; charset=utf-8',
      })
    } else if (format === 'pdf') {
      attachments.push({
        filename,
        format,
        content: buildServerPdfBackup(matched, customModelNames, config, options.trigger, now),
        mimeType: 'application/pdf',
      })
    }
  }

  const suspiciousCount = matched.filter((e) => e.prediction === 1).length
  const normalCount = matched.length - suspiciousCount
  const alertedCount = matched.filter((e) => e.alerted === 1).length
  const peakRiskPct = matched.reduce((max, e) => Math.max(max, Math.min(100, e.confidence * 100)), 0)

  const attackCounts = new Map<string, number>()
  const ipCounts = new Map<string, number>()
  for (const ev of matched) {
    if (ev.prediction === 1) {
      const at = ev.attack_type?.trim() || 'Generic / Obfuscated'
      attackCounts.set(at, (attackCounts.get(at) ?? 0) + 1)
      if (ev.source_ip?.trim()) {
        ipCounts.set(ev.source_ip.trim(), (ipCounts.get(ev.source_ip.trim()) ?? 0) + 1)
      }
    }
  }

  const deliveries: BackupDeliveryOutcome[] = []
  const fileMetas: BackupFileMeta[] = attachments.map((a) => ({
    filename: a.filename,
    format: a.format,
    size_bytes: a.content.length,
    saved_on_server: false,
  }))

  // 1. Server storage destination
  if (config.destinations.server) {
    try {
      const backupsDir = getBackupsDir(baseDir)
      const runDir = resolve(backupsDir, runId)
      if (!runDir.startsWith(backupsDir + sep)) {
        throw new Error('Invalid backup directory path.')
      }
      mkdirSync(runDir, { recursive: true })
      for (let i = 0; i < attachments.length; i++) {
        const file = attachments[i]
        const target = resolveSafeBackupFilePath(baseDir, runId, file.filename)
        if (!target) throw new Error('Invalid backup filename.')
        writeFileSync(target, file.content)
        fileMetas[i].saved_on_server = true
      }
      deliveries.push({ target: 'server', status: 'saved', detail: `${attachments.length} file(s) stored` })
    } catch (err) {
      deliveries.push({
        target: 'server',
        status: 'failed',
        detail: err instanceof Error ? err.message : 'Failed to write server backup.',
      })
    }
  }

  // 2. Remote channels (Telegram / Email)
  const remoteChannels: Array<'telegram' | 'email'> = []
  if (config.destinations.telegram) remoteChannels.push('telegram')
  if (config.destinations.email) remoteChannels.push('email')

  if (remoteChannels.length > 0) {
    const meta: ExportReportMeta = {
      kind: 'backup',
      trigger: options.trigger,
      totalRecords: matched.length,
      suspiciousCount,
      normalCount,
      alertedCount,
      peakRiskPct,
      topAttackTypes: [...attackCounts.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([type, count]) => ({ type, count })),
      topSourceIps: [...ipCounts.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([ip, count]) => ({ ip, count })),
      scheduleSummary: describeSchedule(config),
      files: attachments.map((a) => ({ filename: a.filename, format: a.format, sizeBytes: a.content.length })),
      generatedAt: now,
    }
    const remoteResults = await sendExportPackage(store, remoteChannels, attachments, meta, {
      sender: options.sender,
      recipients: config.recipients,
    })
    for (const res of remoteResults) {
      deliveries.push({
        target: res.channel,
        status: res.status === 'sent' ? 'sent' : 'failed',
        detail: res.status === 'sent' ? 'Delivered' : res.error,
      })
    }
  }

  const succeeded = deliveries.filter((d) => d.status === 'saved' || d.status === 'sent').length
  const failed = deliveries.filter((d) => d.status === 'failed').length
  const status: BackupRunRecord['status'] =
    failed === 0 ? 'completed' : succeeded > 0 ? 'partial' : 'failed'

  const run: BackupRunRecord = {
    id: runId,
    trigger: options.trigger,
    created_at: now.toISOString(),
    record_count: matched.length,
    suspicious_count: suspiciousCount,
    normal_count: normalCount,
    alerted_count: alertedCount,
    formats: [...config.formats],
    files: fileMetas,
    deliveries,
    status,
  }

  const latestConfig = getBackupConfig(store)
  const nextConfig: BackupScheduleConfig = {
    ...latestConfig,
    last_run_at: now.toISOString(),
    next_run_at: computeNextRunAt(latestConfig, now),
  }
  store.setSetting(BACKUP_CONFIG_KEY, nextConfig)

  const history = [run, ...getBackupHistory(store)].slice(0, MAX_HISTORY_ITEMS)
  if (config.destinations.server) {
    pruneServerSnapshots(baseDir, history, latestConfig.retention_count)
  }
  store.setSetting(BACKUP_HISTORY_KEY, history)
  return run
}

export function startBackupScheduler(store: MemoryStore, baseDir: string): () => void {
  let running = false
  const timer = setInterval(() => {
    if (running) return
    const config = getBackupConfig(store)
    if (!config.enabled || !config.next_run_at) return
    const nextMs = Date.parse(config.next_run_at)
    if (!Number.isFinite(nextMs) || Date.now() < nextMs) return

    running = true
    void executeBackup(store, baseDir, { trigger: 'scheduled' })
      .catch(() => undefined)
      .finally(() => {
        running = false
      })
  }, 15_000)

  timer.unref?.()
  return () => clearInterval(timer)
}

export function serializeBackupStatus(store: MemoryStore, baseDir: string) {
  const config = getBackupConfig(store)
  const history = getBackupHistory(store)
  const channels = getNotificationChannels(store)
  const { snapshotCount, totalBytes } = getServerBackupStats(baseDir, history)
  return {
    config,
    history,
    channels: {
      email_enabled: Boolean(channels.email.enabled),
      telegram_enabled: Boolean(channels.telegram.enabled),
      email_recipients: getEmailRecipients(channels.email),
      telegram_recipients: getTelegramRecipients(channels.telegram),
    },
    storage_dir_label: 'data/backups',
    server_snapshot_count: snapshotCount,
    total_server_bytes: totalBytes,
  }
}
