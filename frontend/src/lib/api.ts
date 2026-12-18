// Thin fetch wrappers around the SQL-Sniffer Flask API.
// All paths are RELATIVE so they work in dev (Vite proxy) and prod (same origin).

import type {
  AlertDeliveryJob,
  EventsResponse,
  HealthResponse,
  ModelResponse,
  ScanEvent,
  StatsResponse,
  TelemetrySourceOption,
  TelemetrySourcesResponse,
} from '../types'
import { getAuthHeaders } from './auth'
import type { EventQuery } from './eventFilters'
import { adminHeaders } from './storage'

async function getJson<T>(url: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, {
    signal,
    credentials: 'include',
    cache: 'no-store',
    headers: { Accept: 'application/json', ...getAuthHeaders() },
  })
  if (!res.ok) {
    throw new Error(`Request failed (${res.status}) for ${url}`)
  }
  return (await res.json()) as T
}

export function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return getJson<HealthResponse>('/api/health', signal)
}

export function getStats(signal?: AbortSignal): Promise<StatsResponse> {
  return getJson<StatsResponse>('/api/stats', signal)
}

export function getModel(signal?: AbortSignal): Promise<ModelResponse> {
  return getJson<ModelResponse>('/api/model', signal)
}

export function getEvents(
  limit = 50,
  verdict?: 'Suspicious' | 'Normal',
  signal?: AbortSignal,
): Promise<EventsResponse> {
  const params = new URLSearchParams({ limit: String(limit) })
  if (verdict) params.set('verdict', verdict)
  return getJson<EventsResponse>(`/api/events?${params.toString()}`, signal)
}

export function getEventPage(query: EventQuery, limit: number, offset: number, signal?: AbortSignal, beforeId?: number) {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) })
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue
    if (key === 'sources' && Array.isArray(value)) {
      for (const src of value) {
        if (src) params.append('source', src)
      }
    } else if (typeof value === 'string' || typeof value === 'number') {
      params.set(key, String(value))
    }
  }
  if (beforeId !== undefined) params.set('before_id', String(beforeId))
  return getJson<EventsResponse & { total: number }>(`/api/events?${params.toString()}`, signal)
}

export async function deleteEvent(id: number | string): Promise<{ deleted: boolean; id: number }> {
  const res = await fetch(`/api/events/${encodeURIComponent(String(id))}`, {
    method: 'DELETE',
    credentials: 'include',
    headers: { Accept: 'application/json', ...adminHeaders() },
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Delete failed (${res.status})`)
  }
  return data as { deleted: boolean; id: number }
}

export function getTelemetrySources(signal?: AbortSignal): Promise<TelemetrySourcesResponse> {
  return getJson<TelemetrySourcesResponse>('/api/telemetry-sources', signal)
}

export async function getTelemetryScope(signal?: AbortSignal): Promise<{ scope: string[] | null; sources: TelemetrySourceOption[] }> {
  const res = await fetch('/api/preferences/telemetry-scope', {
    signal,
    credentials: 'include',
    cache: 'no-store',
    headers: { Accept: 'application/json', ...adminHeaders() },
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Could not load telemetry scope (${res.status})`)
  }
  return data as { scope: string[] | null; sources: TelemetrySourceOption[] }
}

export async function updateTelemetryScope(scope: string[] | null): Promise<{ scope: string[] | null; sources: TelemetrySourceOption[] }> {
  const res = await fetch('/api/preferences/telemetry-scope', {
    method: 'PUT',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...adminHeaders() },
    body: JSON.stringify({ scope }),
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Could not save telemetry scope (${res.status})`)
  }
  return data as { scope: string[] | null; sources: TelemetrySourceOption[] }
}

export async function postScan(
  query: string,
  sourceIp?: string,
  signal?: AbortSignal,
): Promise<ScanEvent> {
  const res = await fetch('/api/scan', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...getAuthHeaders() },
    body: JSON.stringify({ query, ...(sourceIp ? { source_ip: sourceIp } : {}) }),
    signal,
  })
  if (!res.ok) {
    const response = await res.json().catch(() => null)
    throw new Error(response?.error || `Scan failed (${res.status})`)
  }
  return (await res.json()) as ScanEvent
}

export function getAlertDelivery(jobId: string, signal?: AbortSignal): Promise<AlertDeliveryJob> {
  return getJson<AlertDeliveryJob>(`/api/alerts/${encodeURIComponent(jobId)}`, signal)
}


export async function getActiveJobsSummary(signal?: AbortSignal): Promise<import('../types').ActiveJobsSummary> {
  return getJson<import('../types').ActiveJobsSummary>('/api/jobs/active-summary', signal)
}

export async function getActiveBatchJob(signal?: AbortSignal): Promise<{ job: import('../types').BatchScanJob | null }> {
  return getJson<{ job: import('../types').BatchScanJob | null }>('/api/scan/batch/jobs/active', signal)
}

export async function getBatchJobStatus(
  jobId: string,
  includePreview = true,
  signal?: AbortSignal,
): Promise<{ job: import('../types').BatchScanJob }> {
  const qs = includePreview ? '' : '?preview=0'
  return getJson<{ job: import('../types').BatchScanJob }>(
    `/api/scan/batch/jobs/${encodeURIComponent(jobId)}${qs}`,
    signal,
  )
}

export async function initBatchScanJob(payload: {
  file_name: string
  total_bytes: number
  model_id: string
  model_name?: string
  trained_model?: Record<string, unknown>
}): Promise<{ job: import('../types').BatchScanJob }> {
  const res = await fetch('/api/scan/batch/jobs', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...getAuthHeaders() },
    body: JSON.stringify(payload),
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Could not start batch scan (${res.status})`)
  }
  return data as { job: import('../types').BatchScanJob }
}

export async function uploadBatchScanChunk(
  jobId: string,
  chunk: Blob,
  offset: number,
  signal?: AbortSignal,
): Promise<{ job: import('../types').BatchScanJob }> {
  const res = await fetch(`/api/scan/batch/jobs/${encodeURIComponent(jobId)}/chunk`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/octet-stream',
      Accept: 'application/json',
      'X-Chunk-Offset': String(offset),
      ...getAuthHeaders(),
    },
    body: chunk,
    signal,
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Chunk upload failed (${res.status})`)
  }
  return data as { job: import('../types').BatchScanJob }
}

export async function finishBatchScanUpload(
  jobId: string,
  signal?: AbortSignal,
): Promise<{ job: import('../types').BatchScanJob }> {
  const res = await fetch(`/api/scan/batch/jobs/${encodeURIComponent(jobId)}/finish-upload`, {
    method: 'POST',
    credentials: 'include',
    headers: { Accept: 'application/json', ...getAuthHeaders() },
    signal,
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Could not finalize upload (${res.status})`)
  }
  return data as { job: import('../types').BatchScanJob }
}

export async function cancelBatchScanJob(jobId: string): Promise<{ job: import('../types').BatchScanJob }> {
  const res = await fetch(`/api/scan/batch/jobs/${encodeURIComponent(jobId)}/cancel`, {
    method: 'POST',
    credentials: 'include',
    headers: { Accept: 'application/json', ...getAuthHeaders() },
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Could not cancel batch scan (${res.status})`)
  }
  return data as { job: import('../types').BatchScanJob }
}

export async function deleteBatchScanJob(jobId: string): Promise<{ deleted: boolean }> {
  const res = await fetch(`/api/scan/batch/jobs/${encodeURIComponent(jobId)}`, {
    method: 'DELETE',
    credentials: 'include',
    headers: { Accept: 'application/json', ...getAuthHeaders() },
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Could not clear batch scan (${res.status})`)
  }
  return data as { deleted: boolean }
}

export async function downloadBatchScanExport(
  jobId: string,
  outputBaseName: string,
  format: 'csv' | 'json',
): Promise<void> {
  const res = await fetch(
    `/api/scan/batch/jobs/${encodeURIComponent(jobId)}/export?format=${encodeURIComponent(format)}`,
    {
      method: 'GET',
      credentials: 'include',
      headers: { ...getAuthHeaders() },
    },
  )
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new Error(data?.error || `Export download failed (${res.status})`)
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `${outputBaseName}.${format}`
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 2000)
}

export function getResearchBenchmark(signal?: AbortSignal): Promise<import('../types').ResearchBenchmark> {
  return getJson<import('../types').ResearchBenchmark>('/api/model/research', signal)
}

export async function runResearchBenchmark(): Promise<import('../types').ResearchBenchmark> {
  const res = await fetch('/api/model/research/run', {
    method: 'POST',
    credentials: 'include',
    headers: { Accept: 'application/json', ...adminHeaders() },
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Benchmark failed (${res.status})`)
  }
  return data as import('../types').ResearchBenchmark
}

export async function postExplainQuery(query: string, signal?: AbortSignal): Promise<import('../types').QueryExplanation> {
  const res = await fetch('/api/scan/explain', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...getAuthHeaders() },
    body: JSON.stringify({ query }),
    signal,
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Explanation failed (${res.status})`)
  }
  return data as import('../types').QueryExplanation
}

export function getBlockedIps(signal?: AbortSignal): Promise<{ blocks: import('../types').BlockedIpEntry[]; prevention_note: string }> {
  return getJson<{ blocks: import('../types').BlockedIpEntry[]; prevention_note: string }>('/api/mitigation/blocks', signal)
}

export async function postBlockIp(payload: {
  ip: string
  ttl_minutes: number
  reason?: string
}): Promise<{ block: import('../types').BlockedIpEntry; blocks: import('../types').BlockedIpEntry[] }> {
  const res = await fetch('/api/mitigation/blocks', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...adminHeaders() },
    body: JSON.stringify(payload),
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Block failed (${res.status})`)
  }
  return data as { block: import('../types').BlockedIpEntry; blocks: import('../types').BlockedIpEntry[] }
}

export async function deleteBlockedIp(ip: string): Promise<{ ok: boolean; blocks: import('../types').BlockedIpEntry[] }> {
  const res = await fetch(`/api/mitigation/blocks/${encodeURIComponent(ip)}`, {
    method: 'DELETE',
    credentials: 'include',
    headers: { Accept: 'application/json', ...adminHeaders() },
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Unblock failed (${res.status})`)
  }
  return data as { ok: boolean; blocks: import('../types').BlockedIpEntry[] }
}

export function getWafRules(signal?: AbortSignal): Promise<import('../types').WafRuleBundle> {
  return getJson<import('../types').WafRuleBundle>('/api/mitigation/waf-rules', signal)
}

export async function postRunE2eLab(): Promise<import('../types').LabRunReport> {
  const res = await fetch('/api/lab/run-e2e', {
    method: 'POST',
    credentials: 'include',
    headers: { Accept: 'application/json', ...adminHeaders() },
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Lab run failed (${res.status})`)
  }
  return data as import('../types').LabRunReport
}


