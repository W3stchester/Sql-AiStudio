import type { AlertChannelDelivery, AlertDeliveryJob, ScanEvent } from '../types'
import type { EventQuery } from './eventFilters'
import { absoluteTime } from './format'
import { resolveModelName, serializeAppliedFilters, summarizeReport } from './reportSummary'

const TIMEZONE = 'Asia/Tehran'

const regionDisplay = (() => {
  try {
    return new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' })
  } catch {
    return null
  }
})()

export type RiskSeverity = 'Critical' | 'High' | 'Moderate' | 'Safe'

export function resolveCountryName(code?: string | null): string | null {
  if (!code) return null
  const trimmed = code.trim()
  if (!trimmed) return null
  const upper = trimmed.toUpperCase()
  if (upper === 'ZZ' || upper === 'LO' || upper === 'LOCAL' || upper === 'PRIVATE') {
    return upper === 'LO' || upper === 'LOCAL' ? 'Local' : upper === 'PRIVATE' ? 'Private' : null
  }
  if (/^[A-Z]{2}$/.test(upper)) {
    return regionDisplay?.of(upper) ?? null
  }
  return trimmed
}

export function classifyRiskSeverity(confidence: number): RiskSeverity {
  const pct = Math.max(0, Math.min(100, confidence * 100))
  if (pct >= 90) return 'Critical'
  if (pct >= 70) return 'High'
  if (pct >= 50) return 'Moderate'
  return 'Safe'
}

function roundPct(value: number, digits = 2): number {
  return Number(value.toFixed(digits))
}

function formatEndpoint(method?: string | null, path?: string | null): string | null {
  const parts = [method?.trim(), path?.trim()].filter(Boolean)
  return parts.length ? parts.join(' ') : null
}

function formatLocationLabel(
  city?: string | null,
  region?: string | null,
  countryName?: string | null,
  countryCode?: string | null,
): string | null {
  const country = countryName || countryCode?.trim() || null
  const parts = [city?.trim(), region?.trim(), country].filter(Boolean)
  return parts.length ? parts.join(', ') : null
}

function parseUnixMs(ts: string): number | null {
  const ms = Date.parse(ts)
  return Number.isFinite(ms) ? ms : null
}

function findChannel(delivery: AlertDeliveryJob | null | undefined, name: 'email' | 'telegram'): AlertChannelDelivery | null {
  if (!delivery?.channels?.length) return null
  return delivery.channels.find((ch) => ch.channel === name) ?? null
}

export function resolveEventOrigin(
  event: Pick<ScanEvent, 'source' | 'log_source' | 'log_path'>,
): string {
  if (event.source === 'batch_scan') {
    if (event.log_source?.trim()) return event.log_source.trim()
    return 'Batch Scan'
  }
  if (event.source === 'monitor' || event.source === 'access_log' || Boolean(event.log_path)) {
    if (event.log_source?.trim()) return `Log Monitor - ${event.log_source.trim()}`
    if (event.log_path?.trim()) return `Log Monitor - ${event.log_path.trim()}`
    return 'Server Log Monitor'
  }
  if (event.source === 'console') return 'Console Test'
  if (event.log_source?.trim()) return event.log_source.trim()
  return 'Query Scan'
}

export interface FullJsonEvent {
  id: number | string
  record_key: string | null
  time_tehran: string
  time_utc: string
  timestamp_unix_ms: number | null
  verdict: string
  prediction: 0 | 1
  confidence: number
  risk_score_pct: number
  severity: RiskSeverity
  attack_type: string | null
  detector_id: string
  model: string
  method: string | null
  path: string | null
  endpoint: string | null
  query: string
  query_length: number
  source_ip: string | null
  location: {
    country_code: string | null
    country_name: string | null
    region: string | null
    city: string | null
    label: string | null
    latitude: number | null
    longitude: number | null
  }
  user_agent: string | null
  origin: string
  domain: string | null
  source: string | null
  log_source: string | null
  log_path: string | null
  log_line: string | null
  alerted: boolean
  alert_delivery: AlertDeliveryJob | null
}

export function buildFullJsonEvent(event: ScanEvent, modelNames?: Record<string, string>): FullJsonEvent {
  const riskScorePct = roundPct(Math.max(0, Math.min(100, event.confidence * 100)), 2)
  const countryCode = event.country?.trim() || null
  const countryName = resolveCountryName(countryCode)
  const region = event.region?.trim() || null
  const city = event.city?.trim() || null
  const detectorId = event.detector?.trim() || 'default-logistic'

  return {
    id: event.id,
    record_key: event.record_key ?? null,
    time_tehran: absoluteTime(event.ts),
    time_utc: event.ts,
    timestamp_unix_ms: parseUnixMs(event.ts),
    verdict: event.verdict,
    prediction: event.prediction,
    confidence: event.confidence,
    risk_score_pct: riskScorePct,
    severity: classifyRiskSeverity(event.confidence),
    attack_type: event.attack_type ?? null,
    detector_id: detectorId,
    model: resolveModelName(event.detector, modelNames),
    method: event.method ?? null,
    path: event.path ?? null,
    endpoint: formatEndpoint(event.method, event.path),
    query: event.query,
    query_length: event.query.length,
    source_ip: event.source_ip ?? null,
    location: {
      country_code: countryCode,
      country_name: countryName,
      region,
      city,
      label: formatLocationLabel(city, region, countryName, countryCode),
      latitude: event.lat ?? null,
      longitude: event.lon ?? null,
    },
    user_agent: event.user_agent ?? null,
    origin: resolveEventOrigin(event),
    domain: event.domain?.trim() || null,
    source: event.source ?? null,
    log_source: event.log_source ?? null,
    log_path: event.log_path ?? null,
    log_line: event.log_line || null,
    alerted: Boolean(event.alerted),
    alert_delivery: event.alert_delivery ?? null,
  }
}

export function buildJsonExportPayload(
  events: ScanEvent[],
  modelNames?: Record<string, string>,
  filters?: EventQuery,
  exportedAt: Date = new Date(),
) {
  const baseSummary = summarizeReport(events)
  const fullEvents = events.map((ev) => buildFullJsonEvent(ev, modelNames))

  const attackMap = new Map<string, number>()
  const endpointMap = new Map<string, { total: number; suspicious: number }>()
  const ipMap = new Map<
    string,
    { total: number; suspicious: number; country_code: string | null; country_name: string | null; region: string | null; city: string | null }
  >()
  const countryMap = new Map<string, { country_code: string; country_name: string | null; total: number; suspicious: number }>()
  const modelMap = new Map<string, { detector_id: string; model: string; total: number; suspicious: number }>()
  const sourceMap = new Map<string, number>()
  const logSourceMap = new Map<string, { log_source: string | null; log_path: string | null; total: number; suspicious: number }>()
  const domainMap = new Map<string, { domain: string; total: number; suspicious: number }>()

  let startUtc: string | null = null
  let endUtc: string | null = null

  for (const ev of fullEvents) {
    if (ev.time_utc) {
      if (!startUtc || ev.time_utc < startUtc) startUtc = ev.time_utc
      if (!endUtc || ev.time_utc > endUtc) endUtc = ev.time_utc
    }

    if (ev.prediction === 1) {
      const attackType = ev.attack_type?.trim() || 'Generic / Obfuscated'
      attackMap.set(attackType, (attackMap.get(attackType) ?? 0) + 1)
    }

    if (ev.endpoint) {
      const ep = endpointMap.get(ev.endpoint) ?? { total: 0, suspicious: 0 }
      ep.total += 1
      if (ev.prediction === 1) ep.suspicious += 1
      endpointMap.set(ev.endpoint, ep)
    }

    if (ev.source_ip) {
      const rec = ipMap.get(ev.source_ip) ?? {
        total: 0,
        suspicious: 0,
        country_code: null,
        country_name: null,
        region: null,
        city: null,
      }
      rec.total += 1
      if (ev.prediction === 1) rec.suspicious += 1
      if (!rec.country_code && ev.location.country_code) rec.country_code = ev.location.country_code
      if (!rec.country_name && ev.location.country_name) rec.country_name = ev.location.country_name
      if (!rec.region && ev.location.region) rec.region = ev.location.region
      if (!rec.city && ev.location.city) rec.city = ev.location.city
      ipMap.set(ev.source_ip, rec)
    }

    if (ev.location.country_code) {
      const code = ev.location.country_code.toUpperCase()
      const rec = countryMap.get(code) ?? {
        country_code: code,
        country_name: ev.location.country_name,
        total: 0,
        suspicious: 0,
      }
      rec.total += 1
      if (ev.prediction === 1) rec.suspicious += 1
      countryMap.set(code, rec)
    }

    const mRec = modelMap.get(ev.detector_id) ?? {
      detector_id: ev.detector_id,
      model: ev.model,
      total: 0,
      suspicious: 0,
    }
    mRec.total += 1
    if (ev.prediction === 1) mRec.suspicious += 1
    modelMap.set(ev.detector_id, mRec)

    if (ev.source) {
      sourceMap.set(ev.source, (sourceMap.get(ev.source) ?? 0) + 1)
    }

    if (ev.log_source || ev.log_path) {
      const logKey = `${ev.log_source ?? ''}::${ev.log_path ?? ''}`
      const lRec = logSourceMap.get(logKey) ?? {
        log_source: ev.log_source,
        log_path: ev.log_path,
        total: 0,
        suspicious: 0,
      }
      lRec.total += 1
      if (ev.prediction === 1) lRec.suspicious += 1
      logSourceMap.set(logKey, lRec)
    }

    if (ev.domain) {
      const dRec = domainMap.get(ev.domain) ?? { domain: ev.domain, total: 0, suspicious: 0 }
      dRec.total += 1
      if (ev.prediction === 1) dRec.suspicious += 1
      domainMap.set(ev.domain, dRec)
    }
  }

  const appliedFiltersBase = serializeAppliedFilters(filters)
  let appliedFilters: Record<string, string> | undefined
  if (appliedFiltersBase) {
    appliedFilters = { ...appliedFiltersBase }
    if (filters?.from) appliedFilters.from_utc = filters.from
    if (filters?.until) appliedFilters.until_utc = filters.until
  }

  const flaggedIpCount = [...ipMap.values()].filter((item) => item.suspicious > 0).length

  const payload: Record<string, unknown> = {
    schema_version: 2,
    application: 'SQL-Sniffer',
    exported_at_tehran: absoluteTime(exportedAt.toISOString()),
    exported_at_utc: exportedAt.toISOString(),
    timezone: TIMEZONE,
  }

  if (appliedFilters) {
    payload.applied_filters = appliedFilters
  }

  payload.summary = {
    total_records: baseSummary.total,
    suspicious: baseSummary.suspicious,
    normal: baseSummary.normal,
    alerted: baseSummary.alerted,
    attack_rate_pct: roundPct(baseSummary.attackRate, 2),
    normal_share_pct: roundPct(baseSummary.normalShare, 2),
    alert_coverage_pct: roundPct(baseSummary.alertCoverage, 2),
    avg_suspicious_risk_pct: roundPct(baseSummary.avgSuspiciousRisk, 2),
    peak_risk_pct: roundPct(baseSummary.peakRisk, 2),
    unique_source_ips: ipMap.size,
    flagged_source_ips_count: flaggedIpCount,
    time_range: {
      start_tehran: baseSummary.timeStart,
      end_tehran: baseSummary.timeEnd,
      start_utc: startUtc,
      end_utc: endUtc,
    },
    severity_buckets: baseSummary.severity,
    models_used: [...modelMap.values()].sort((a, b) => b.total - a.total || a.model.localeCompare(b.model)),
    attack_types: [...attackMap.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([type, count]) => ({
        type,
        count,
        share_pct: baseSummary.suspicious > 0 ? roundPct((count / baseSummary.suspicious) * 100, 2) : 0,
      })),
    endpoints: [...endpointMap.entries()]
      .sort((a, b) => b[1].suspicious - a[1].suspicious || b[1].total - a[1].total || a[0].localeCompare(b[0]))
      .map(([endpoint, counts]) => ({ endpoint, total: counts.total, suspicious: counts.suspicious })),
    source_ips: [...ipMap.entries()]
      .sort((a, b) => b[1].suspicious - a[1].suspicious || b[1].total - a[1].total || a[0].localeCompare(b[0]))
      .map(([ip, info]) => ({ ip, ...info })),
    countries: [...countryMap.values()].sort(
      (a, b) => b.suspicious - a.suspicious || b.total - a.total || a.country_code.localeCompare(b.country_code),
    ),
    sources: [...sourceMap.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([source, count]) => ({ source, count })),
    log_sources: [...logSourceMap.values()].sort(
      (a, b) => b.total - a.total || (a.log_path ?? '').localeCompare(b.log_path ?? ''),
    ),
    domains: [...domainMap.values()].sort(
      (a, b) => b.suspicious - a.suspicious || b.total - a.total || a.domain.localeCompare(b.domain),
    ),
  }

  payload.events = fullEvents
  return payload
}

export const CSV_COLUMNS = [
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
  'alert_delivery_id',
  'alert_delivery_done',
  'alert_delivery_created_at',
  'alert_email_status',
  'alert_email_error',
  'alert_telegram_status',
  'alert_telegram_error',
] as const

export type CsvColumn = (typeof CSV_COLUMNS)[number]

export function buildCsvRowObject(event: ScanEvent, modelNames?: Record<string, string>): Record<CsvColumn, string | number | boolean | null> {
  const full = buildFullJsonEvent(event, modelNames)
  const emailCh = findChannel(full.alert_delivery, 'email')
  const telegramCh = findChannel(full.alert_delivery, 'telegram')

  return {
    id: full.id,
    record_key: full.record_key,
    time_tehran: full.time_tehran,
    time_utc: full.time_utc,
    timestamp_unix_ms: full.timestamp_unix_ms,
    verdict: full.verdict,
    prediction: full.prediction,
    confidence: full.confidence,
    risk_score_pct: full.risk_score_pct,
    severity: full.severity,
    attack_type: full.attack_type,
    detector_id: full.detector_id,
    model: full.model,
    method: full.method,
    path: full.path,
    endpoint: full.endpoint,
    query: full.query,
    query_length: full.query_length,
    source_ip: full.source_ip,
    country_code: full.location.country_code,
    country_name: full.location.country_name,
    region: full.location.region,
    city: full.location.city,
    location_label: full.location.label,
    latitude: full.location.latitude,
    longitude: full.location.longitude,
    user_agent: full.user_agent,
    origin: full.origin,
    domain: full.domain,
    source: full.source,
    log_source: full.log_source,
    log_path: full.log_path,
    log_line: full.log_line,
    alerted: full.alerted,
    alert_delivery_id: full.alert_delivery?.id ?? null,
    alert_delivery_done: full.alert_delivery ? full.alert_delivery.done : null,
    alert_delivery_created_at: full.alert_delivery?.created_at ?? null,
    alert_email_status: emailCh?.status ?? null,
    alert_email_error: emailCh?.error ?? null,
    alert_telegram_status: telegramCh?.status ?? null,
    alert_telegram_error: telegramCh?.error ?? null,
  }
}

function escapeCsvCell(value: string | number | boolean | null): string {
  const text = typeof value === 'string' && /^(?:[\t\r\n]|\s*[=+\-@])/.test(value) ? "'" + value : String(value ?? '')
  return /[",\r\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text
}

export function buildCsvText(events: ScanEvent[], modelNames?: Record<string, string>): string {
  const header = CSV_COLUMNS.join(',')
  const body = events.map((event) => {
    const row = buildCsvRowObject(event, modelNames)
    return CSV_COLUMNS.map((col) => escapeCsvCell(row[col])).join(',')
  })
  return '\uFEFF' + [header, ...body].join('\r\n')
}
