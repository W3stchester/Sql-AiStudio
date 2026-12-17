import type { ScanEvent } from '../types'

export type VerdictFilter = 'all' | 'Normal' | 'Suspicious'
export type AlertFilter = 'all' | '1' | '0'

export interface EventFilters {
  verdict: VerdictFilter
  attackType: string
  alerted: AlertFilter
  from: string
  until: string
  sources: string[]
}

export interface EventQuery {
  verdict?: VerdictFilter
  attack_type?: string
  alerted?: '1' | '0'
  from?: string
  until?: string
  search?: string
  sources?: string[]
}

export const emptyFilters: EventFilters = {
  verdict: 'all',
  attackType: '',
  alerted: 'all',
  from: '',
  until: '',
  sources: [],
}

export function getEventSourceKey(
  ev: Pick<ScanEvent, 'source' | 'log_source' | 'log_path'>,
): string {
  if (ev.log_path && ev.log_path.trim()) return `log:${ev.log_path.trim()}`
  if (ev.source === 'monitor' || ev.source === 'access_log') {
    const label = ev.log_source?.trim()
    return label ? `log_name:${label}` : 'log_name:Server Log Monitor'
  }
  return 'query_scan'
}

export function isQueryScanEvent(
  ev: Pick<ScanEvent, 'source' | 'log_source' | 'log_path'>,
): boolean {
  return getEventSourceKey(ev) === 'query_scan'
}

export const attackFamilies = [
  'Comment Injection', 'Tautology / Auth Bypass', 'Union-based', 'Time-based Blind', 'Error-based',
  'Stacked Queries', 'Command Execution', 'Schema Enumeration', 'Generic / Obfuscated',
]

export function localDateTimeToIso(value: string, afterMinute = false): string | undefined {
  const trimmed = value.trim()
  if (!trimmed) return undefined
  const ms = Date.parse(trimmed)
  if (!Number.isFinite(ms)) return undefined
  return new Date(ms + (afterMinute ? 60_000 : 0)).toISOString().replace('.000Z', 'Z')
}

export function eventQuery(filters: EventFilters, search: string): EventQuery {
  return {
    verdict: filters.verdict !== 'all' ? filters.verdict : undefined,
    attack_type: filters.verdict !== 'Normal' ? filters.attackType || undefined : undefined,
    alerted: filters.alerted !== 'all' ? filters.alerted : undefined,
    from: localDateTimeToIso(filters.from),
    until: localDateTimeToIso(filters.until, true),
    search: search.trim() || undefined,
    sources: filters.sources.length > 0 ? filters.sources : undefined,
  }
}

export function matchingEvents(events: ScanEvent[], query: EventQuery): ScanEvent[] {
  const search = query.search?.toLowerCase()
  const start = query.from ? Date.parse(query.from) : -Infinity
  const end = query.until ? Date.parse(query.until) : Infinity
  const hasAny = Object.values(query).some((v) => (Array.isArray(v) ? v.length > 0 : Boolean(v)))
  if (!hasAny) return events
  return events.filter((event) => {
    if (query.verdict && event.verdict !== query.verdict) return false
    if (query.attack_type && (event.prediction !== 1 || event.attack_type !== query.attack_type)) return false
    if (query.alerted !== undefined && Number(!!event.alerted) !== Number(query.alerted)) return false
    if (query.sources?.length && !query.sources.includes(getEventSourceKey(event))) return false
    const time = Date.parse(event.ts)
    if (time < start || time >= end) return false
    return !search || [event.query, event.path, event.source_ip, event.attack_type, event.method, event.verdict, event.log_source, event.log_path]
      .some((value) => value?.toLowerCase().includes(search))
  })
}
