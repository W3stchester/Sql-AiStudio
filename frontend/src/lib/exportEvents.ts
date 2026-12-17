import type { ScanEvent } from '../types'
import type { EventQuery } from './eventFilters'
import { buildCsvText, buildJsonExportPayload } from './eventExportData'
import type { ExportDeliveryModes, ExportFormat } from './exportAction'
import { apiRequest, type Catalog } from './modelLab'
import {
  BUILTIN_MODEL_NAMES,
  formatExportFilename,
  serializeAppliedFilters,
  summarizeReport,
} from './reportSummary'
import { adminHeaders } from './storage'

export type { ExportDeliveryModes, ExportFormat }

export interface GeneratedExportFile {
  format: ExportFormat
  filename: string
  blob: Blob
}

export interface ExportChannelResult {
  channel: 'telegram' | 'email'
  label: string
  status: 'sent' | 'failed'
  error?: string
}

export interface ExportExecutionSummary {
  downloadedFormats: ExportFormat[]
  deliveryResults: ExportChannelResult[]
}

async function loadDetectorNameMap(events: ScanEvent[], signal?: AbortSignal): Promise<Record<string, string>> {
  const names: Record<string, string> = { ...BUILTIN_MODEL_NAMES }
  const needsCustomLookup = events.some((ev) => {
    const id = ev.detector?.trim()
    return !!id && !BUILTIN_MODEL_NAMES[id]
  })
  if (!needsCustomLookup) return names

  const serverCatalog = await apiRequest<Catalog>('/api/model-lab', { signal }).catch(() => null)
  if (serverCatalog) {
    for (const model of serverCatalog.defaults ?? []) {
      names[model.id] = model.name
    }
    for (const run of serverCatalog.runs ?? []) {
      names[run.id] = run.name
    }
  }
  return names
}

export function warmPdfExport() {
  void import('./eventReport').then((mod) => mod.preloadReportAssets()).catch(() => {})
}

export function eventExport(
  events: ScanEvent[],
  format: 'csv' | 'json',
  modelNames?: Record<string, string>,
  filters?: EventQuery,
): Blob {
  if (format === 'json') {
    const payload = buildJsonExportPayload(events, modelNames, filters)
    return new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' })
  }
  const csvText = buildCsvText(events, modelNames)
  return new Blob([csvText], { type: 'text/csv;charset=utf-8' })
}

async function blobToBase64(blob: Blob): Promise<string> {
  const buffer = new Uint8Array(await blob.arrayBuffer())
  let binary = ''
  for (let i = 0; i < buffer.length; i += 8192) {
    binary += String.fromCharCode(...buffer.subarray(i, i + 8192))
  }
  return btoa(binary)
}

function triggerFileDownload(file: GeneratedExportFile): void {
  const url = URL.createObjectURL(file.blob)
  const link = document.createElement('a')
  link.href = url
  link.download = file.filename
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1500)
}

export async function executeEventsExport(
  events: ScanEvent[],
  formats: ExportFormat[],
  modes: ExportDeliveryModes,
  signal?: AbortSignal,
  filters?: EventQuery,
  recipients?: { email?: string[] | null; telegram?: string[] | null },
): Promise<ExportExecutionSummary> {
  const uniqueFormats = [...new Set(formats)]
  const needsPdf = uniqueFormats.includes('pdf')
  const [pdfMod, modelNames] = await Promise.all([
    needsPdf ? import('./eventReport') : Promise.resolve(null),
    loadDetectorNameMap(events, signal),
  ])
  if (signal?.aborted) return { downloadedFormats: [], deliveryResults: [] }

  const timestamp = new Date()
  const generated: GeneratedExportFile[] = await Promise.all(
    uniqueFormats.map(async (format) => {
      const filename = formatExportFilename(format, timestamp)
      if (format === 'pdf') {
        const blob = await pdfMod!.eventReport(events, signal, modelNames, filters)
        return { format, filename, blob }
      }
      return { format, filename, blob: eventExport(events, format, modelNames, filters) }
    }),
  )
  if (signal?.aborted) return { downloadedFormats: [], deliveryResults: [] }

  const downloadedFormats: ExportFormat[] = []
  if (modes.browser) {
    for (let i = 0; i < generated.length; i++) {
      if (i > 0) await new Promise((r) => window.setTimeout(r, 140))
      if (signal?.aborted) break
      triggerFileDownload(generated[i])
      downloadedFormats.push(generated[i].format)
    }
  }

  const channels: Array<'telegram' | 'email'> = []
  if (modes.telegram) channels.push('telegram')
  if (modes.email) channels.push('email')

  let deliveryResults: ExportChannelResult[] = []
  if (channels.length > 0 && !signal?.aborted) {
    const summary = summarizeReport(events)
    const appliedFilters = serializeAppliedFilters(filters)
    const filesPayload = await Promise.all(
      generated.map(async (item) => ({
        filename: item.filename,
        format: item.format,
        content_base64: await blobToBase64(item.blob),
      })),
    )
    const response = await apiRequest<{ results: ExportChannelResult[] }>('/api/notifications/send-export', {
      method: 'POST',
      headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({
        channels,
        ...(recipients ? { recipients } : {}),
        files: filesPayload,
        meta: {
          kind: 'export',
          trigger: 'manual',
          totalRecords: summary.total,
          suspiciousCount: summary.suspicious,
          normalCount: summary.normal,
          alertedCount: summary.alerted,
          peakRiskPct: summary.peakRisk,
          topAttackTypes: summary.topAttackTypes.map((a) => ({ type: a.type, count: a.count })),
          topSourceIps: summary.topSourceIps.map((ip) => ({ ip: ip.ip, count: ip.count })),
          ...(appliedFilters ? { appliedFilters } : {}),
        },
      }),
      signal,
    })
    deliveryResults = response.results ?? []
  }

  return { downloadedFormats, deliveryResults }
}
