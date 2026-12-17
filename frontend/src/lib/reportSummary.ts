import type { ScanEvent } from '../types'
import type { EventQuery } from './eventFilters'
import { absoluteTime } from './format'

export interface AttackTypeSummary {
  type: string
  count: number
  share: number
}

export interface EndpointSummary {
  endpoint: string
  total: number
  suspicious: number
}

export interface IpSummary {
  ip: string
  count: number
  country: string | null
}

export interface SeverityBuckets {
  critical: number // >= 90%
  high: number     // 70% - 89.9%
  moderate: number // 50% - 69.9%
  safe: number     // < 50%
}

export interface ReportSummary {
  total: number
  suspicious: number
  normal: number
  alerted: number
  attackRate: number
  normalShare: number
  alertCoverage: number
  avgSuspiciousRisk: number
  peakRisk: number
  timeStart: string | null
  timeEnd: string | null
  topAttackTypes: AttackTypeSummary[]
  topEndpoints: EndpointSummary[]
  topSourceIps: IpSummary[]
  severity: SeverityBuckets
}

export function summarizeReport(events: ScanEvent[]): ReportSummary {
  const total = events.length
  let suspicious = 0
  let normal = 0
  let alerted = 0
  let suspiciousRiskSum = 0
  let peakRisk = 0

  const attackCounts = new Map<string, number>()
  const endpointCounts = new Map<string, { total: number; suspicious: number }>()
  const ipCounts = new Map<string, { count: number; country: string | null }>()
  const severity: SeverityBuckets = { critical: 0, high: 0, moderate: 0, safe: 0 }

  let earliestTs: string | null = null
  let latestTs: string | null = null

  for (const ev of events) {
    const riskPct = Math.max(0, Math.min(100, ev.confidence * 100))
    if (riskPct > peakRisk) peakRisk = riskPct

    if (ev.prediction === 1) {
      suspicious += 1
      suspiciousRiskSum += riskPct
      const type = ev.attack_type?.trim() || 'Generic / Obfuscated'
      attackCounts.set(type, (attackCounts.get(type) ?? 0) + 1)

      if (ev.source_ip && ev.source_ip.trim()) {
        const ip = ev.source_ip.trim()
        const prev = ipCounts.get(ip) ?? { count: 0, country: null }
        prev.count += 1
        const code = ev.country?.trim().toUpperCase()
        if (!prev.country && code && /^[A-Z]{2}$/.test(code) && code !== 'ZZ') {
          prev.country = code
        }
        ipCounts.set(ip, prev)
      }
    } else {
      normal += 1
    }

    if (ev.alerted) alerted += 1

    if (riskPct >= 90) severity.critical += 1
    else if (riskPct >= 70) severity.high += 1
    else if (riskPct >= 50) severity.moderate += 1
    else severity.safe += 1

    const endpoint = [ev.method?.trim(), ev.path?.trim()].filter(Boolean).join(' ')
    if (endpoint) {
      const current = endpointCounts.get(endpoint) ?? { total: 0, suspicious: 0 }
      current.total += 1
      if (ev.prediction === 1) current.suspicious += 1
      endpointCounts.set(endpoint, current)
    }

    if (ev.ts) {
      if (!earliestTs || ev.ts < earliestTs) earliestTs = ev.ts
      if (!latestTs || ev.ts > latestTs) latestTs = ev.ts
    }
  }

  const topAttackTypes: AttackTypeSummary[] = [...attackCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 5)
    .map(([type, count]) => ({
      type,
      count,
      share: suspicious > 0 ? (count / suspicious) * 100 : 0,
    }))

  const topEndpoints: EndpointSummary[] = [...endpointCounts.entries()]
    .sort((a, b) => b[1].suspicious - a[1].suspicious || b[1].total - a[1].total || a[0].localeCompare(b[0]))
    .slice(0, 4)
    .map(([endpoint, counts]) => ({
      endpoint,
      total: counts.total,
      suspicious: counts.suspicious,
    }))

  const topSourceIps: IpSummary[] = [...ipCounts.entries()]
    .sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0]))
    .slice(0, 4)
    .map(([ip, info]) => ({ ip, count: info.count, country: info.country }))

  return {
    total,
    suspicious,
    normal,
    alerted,
    attackRate: total > 0 ? (suspicious / total) * 100 : 0,
    normalShare: total > 0 ? (normal / total) * 100 : 0,
    alertCoverage: suspicious > 0 ? Math.min(100, (alerted / suspicious) * 100) : 0,
    avgSuspiciousRisk: suspicious > 0 ? suspiciousRiskSum / suspicious : 0,
    peakRisk,
    timeStart: earliestTs ? absoluteTime(earliestTs) : null,
    timeEnd: latestTs ? absoluteTime(latestTs) : null,
    topAttackTypes,
    topEndpoints,
    topSourceIps,
    severity,
  }
}

export const BUILTIN_MODEL_NAMES: Record<string, string> = {
  'default-logistic': 'Default Logistic Regression',
  'default-svm': 'Default Linear SVM',
  'default-forest': 'Default Random Forest',
  'default-bayes': 'Default Complement Naive Bayes',
}

export function resolveModelName(detectorId?: string | null, customNames?: Record<string, string>): string {
  const id = detectorId?.trim()
  if (!id) return BUILTIN_MODEL_NAMES['default-logistic']
  if (customNames && Object.prototype.hasOwnProperty.call(customNames, id) && customNames[id]) return customNames[id]
  if (Object.prototype.hasOwnProperty.call(BUILTIN_MODEL_NAMES, id)) return BUILTIN_MODEL_NAMES[id]
  return id
}

export interface AppliedFilterItem {
  key: string
  label: string
  value: string
}

export function formatExportFilename(format: 'csv' | 'json' | 'pdf', date: Date = new Date()): string {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Tehran',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(date)
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? '00'
  return `SQL-Sniffer_${get('year')}-${get('month')}-${get('day')}_${get('hour')}-${get('minute')}-${get('second')}.${format}`
}

export function summarizeAppliedFilters(query?: EventQuery): AppliedFilterItem[] {
  if (!query) return []
  const items: AppliedFilterItem[] = []
  if (query.verdict && query.verdict !== 'all') {
    items.push({ key: 'verdict', label: 'Verdict', value: query.verdict })
  }
  if (query.attack_type?.trim()) {
    items.push({ key: 'attack_type', label: 'Attack type', value: query.attack_type.trim() })
  }
  if (query.alerted === '1' || query.alerted === '0') {
    items.push({ key: 'alerted', label: 'Alert', value: query.alerted === '1' ? 'Sent only' : 'Not sent' })
  }
  if (query.from) {
    items.push({ key: 'from', label: 'From', value: absoluteTime(query.from) })
  }
  if (query.until) {
    items.push({ key: 'until', label: 'Until', value: absoluteTime(query.until) })
  }
  if (query.search?.trim()) {
    items.push({ key: 'search', label: 'Search', value: query.search.trim() })
  }
  if (query.sources?.length) {
    items.push({
      key: 'sources',
      label: 'Sources',
      value: query.sources
        .map((s) => (s === 'query_scan' ? 'Query Scan' : s.replace(/^log:/, '').replace(/^log_name:/, '')))
        .join(', '),
    })
  }
  return items
}

export function serializeAppliedFilters(query?: EventQuery): Record<string, string> | undefined {
  const items = summarizeAppliedFilters(query)
  if (!items.length) return undefined
  const out: Record<string, string> = {}
  for (const item of items) {
    out[item.key] = item.value
  }
  return out
}

export function formatPayloadPreview(query: string, maxLength = 150): string {
  const clean = query.replace(/\r\n/g, '\n').replace(/\s+/g, ' ').trim()
  if (clean.length <= maxLength) return clean
  return clean.slice(0, maxLength - 1).trimEnd() + '…'
}
