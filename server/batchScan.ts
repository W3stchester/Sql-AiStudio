import { randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import { performance } from 'node:perf_hooks'
import { normalizeDomain } from './accesslog.ts'
import { geolocate } from './geoip.ts'
import {
  CSV_LABELS,
  MAX_QUERY,
  detectWithDefault,
  detectionResult,
  evaluatePredictions,
  nowIso,
  scoreQueries,
  type DatasetRow,
  type EvaluationMetrics,
  type PortableModel,
} from './ml.ts'
import { defaultScheduler, TaskPriority, type PriorityTaskScheduler } from './priorityScheduler.ts'
import type { PythonMlBridge } from './pythonMl.ts'
import type { StoredEvent } from './store.ts'

export const MAX_BATCH_FILE_BYTES = 5 * 1024 * 1024 // 5 MiB
export const MAX_BATCH_ROWS = 10_000

export type BatchCsvMode = 'rich' | 'simple-header' | 'simple-raw'

export interface BatchParsedRow {
  rowNumber: number
  query: string
  path: string
  sourceIp: string | null
  method: string
  domain: string | null
  userAgent: string | null
  timestamp: string | null
  label: 0 | 1 | null
}

export interface BatchParseResult {
  mode: BatchCsvMode
  detectedColumns: string[]
  rows: BatchParsedRow[]
  skippedRows: number
  warnings: string[]
}

export interface BatchScanSummary {
  total: number
  suspicious: number
  normal: number
  attack_rate: number
  peak_risk: number
  avg_risk: number
  skipped_rows: number
  mode: BatchCsvMode
  detected_columns: string[]
  by_type: Array<{ type: string; count: number }>
  top_ips: Array<{ ip: string; count: number; country: string | null }>
  by_domain: Array<{ domain: string; count: number }>
  evaluation: EvaluationMetrics | null
  warnings: string[]
}

export interface BatchScanEvent extends Omit<StoredEvent, 'id'> {
  id: string
  row_number: number
  expected_label: 0 | 1 | null
}

export interface BatchScanResponse {
  model_id: string
  model_name: string
  file: string
  scanned_at: string
  duration_ms: number
  summary: BatchScanSummary
  events: BatchScanEvent[]
}

const QUERY_ALIASES = new Set(['query', 'payload', 'text', 'sql', 'input', 'sentence', 'q'])
const ENDPOINT_ALIASES = new Set(['endpoint', 'path', 'url', 'uri', 'route', 'request_path'])
const IP_ALIASES = new Set(['ip', 'source_ip', 'client_ip', 'remote_addr', 'src_ip'])
const METHOD_ALIASES = new Set(['method', 'http_method', 'verb'])
const DOMAIN_ALIASES = new Set(['domain', 'host', 'hostname', 'site', 'vhost', 'server_name'])
const UA_ALIASES = new Set(['user_agent', 'ua', 'agent', 'http_user_agent'])
const TS_ALIASES = new Set(['timestamp', 'ts', 'time', 'date', 'created_at'])
const LABEL_ALIASES = new Set(['label', 'class', 'target', 'verdict', 'is_sqli', 'expected'])

function cleanControl(raw: string, maxLen: number): string {
  return raw.replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim().slice(0, maxLen)
}

function normalizeMethod(raw: string): string {
  const up = cleanControl(raw, 12).toUpperCase()
  return /^[A-Z]{1,12}$/.test(up) ? up : 'GET'
}

function normalizeEndpointAndDomain(
  rawEndpoint: string,
  rawDomain: string,
): { path: string; domain: string | null } {
  const cleanEndpoint = cleanControl(rawEndpoint, 2048)
  let domain = normalizeDomain(cleanControl(rawDomain, 253) || null)
  if (!cleanEndpoint) {
    return { path: '/batch-scan', domain }
  }
  if (/^https?:\/\//i.test(cleanEndpoint)) {
    try {
      const parsed = new URL(cleanEndpoint)
      if (!domain) domain = normalizeDomain(parsed.hostname)
      const pathPart = `${parsed.pathname || '/'}${parsed.search || ''}`
      return { path: pathPart.slice(0, 2048), domain }
    } catch {
      return { path: '/batch-scan', domain }
    }
  }
  const normalizedPath = cleanEndpoint.startsWith('/')
    ? cleanEndpoint.replace(/\s+/g, '%20')
    : `/${cleanEndpoint.replace(/\s+/g, '%20')}`
  return { path: normalizedPath.slice(0, 2048), domain }
}

function parseCsvRecords(text: string): string[][] {
  const records: string[][] = []
  let row: string[] = []
  let field = ''
  let inQuotes = false
  let prevWasQuote = false
  let skipNextLf = false

  const source = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text
  for (let i = 0; i < source.length; i++) {
    const ch = source[i]
    if (skipNextLf) {
      skipNextLf = false
      if (ch === '\n') continue
    }
    if (prevWasQuote) {
      prevWasQuote = false
      if (ch === '"') {
        field += '"'
        continue
      }
      inQuotes = false
    }
    if (inQuotes) {
      if (ch === '"') {
        prevWasQuote = true
      } else {
        field += ch
      }
    } else if (ch === '"') {
      if (field.length > 0) {
        field += '"'
      } else {
        inQuotes = true
      }
    } else if (ch === ',') {
      row.push(field)
      if (row.length > 64) {
        throw new Error('Batch CSV has too many columns (max 64).')
      }
      field = ''
    } else if (ch === '\r' || ch === '\n') {
      row.push(field)
      field = ''
      records.push(row)
      row = []
      if (records.length > MAX_BATCH_ROWS + 500) {
        throw new Error(`Batch CSV exceeds the maximum limit of ${MAX_BATCH_ROWS.toLocaleString('en-US')} rows per scan.`)
      }
      if (ch === '\r') skipNextLf = true
    } else {
      field += ch
    }
  }

  if (prevWasQuote) inQuotes = false
  if (inQuotes) {
    throw new Error('Batch CSV contains an unclosed quoted field. Ensure quotes are balanced or doubled ("").')
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field)
    records.push(row)
  }
  return records
}

function normalizeHeaderName(cell: string): string {
  return cell
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
}

function parseOptionalLabel(raw: string): 0 | 1 | null {
  const key = raw.trim().toLowerCase()
  if (!key) return null
  if (Object.hasOwn(CSV_LABELS, key)) return CSV_LABELS[key]
  if (key === 'suspicious' || key === 'sqli' || key === 'malicious' || key === 'attack' || key === 'true' || key === 'yes') {
    return 1
  }
  if (key === 'normal' || key === 'benign' || key === 'safe' || key === 'clean' || key === 'false' || key === 'no') {
    return 0
  }
  return null
}

/**
 * Parses either:
 * 1) A rich structured CSV with a header (`query` + optional `endpoint`, `ip`, `method`, `domain`, `user_agent`, `timestamp`, `label`),
 * 2) A simple 1-column CSV with a `query` header, or
 * 3) A headerless raw CSV with one query per row.
 */
export function parseBatchCsv(input: Buffer | string): BatchParseResult {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input
  if (buf.length === 0) {
    throw new Error('The uploaded CSV file is empty.')
  }
  if (buf.length > MAX_BATCH_FILE_BYTES) {
    throw new Error(`Batch CSV files must be no larger than ${Math.floor(MAX_BATCH_FILE_BYTES / (1024 * 1024))} MiB.`)
  }
  if (buf.includes(0)) {
    throw new Error('The uploaded file appears to be binary. Upload a UTF-8 CSV text file.')
  }

  const text = buf.toString('utf8')
  const nonEmptyRecords = parseCsvRecords(text).filter((r) => r.some((cell) => cell.trim() !== ''))
  if (nonEmptyRecords.length === 0) {
    throw new Error('The uploaded CSV file has no queries to scan.')
  }

  const firstRowNorm = nonEmptyRecords[0].map(normalizeHeaderName)
  const queryIdx = firstRowNorm.findIndex((c) => QUERY_ALIASES.has(c))
  const endpointIdx = firstRowNorm.findIndex((c) => ENDPOINT_ALIASES.has(c))
  const ipIdx = firstRowNorm.findIndex((c) => IP_ALIASES.has(c))
  const methodIdx = firstRowNorm.findIndex((c) => METHOD_ALIASES.has(c))
  const domainIdx = firstRowNorm.findIndex((c) => DOMAIN_ALIASES.has(c))
  const uaIdx = firstRowNorm.findIndex((c) => UA_ALIASES.has(c))
  const tsIdx = firstRowNorm.findIndex((c) => TS_ALIASES.has(c))
  const labelIdx = firstRowNorm.findIndex((c) => LABEL_ALIASES.has(c))

  const hasHeader = queryIdx >= 0
  const hasMetadataCols = endpointIdx >= 0 || ipIdx >= 0 || methodIdx >= 0 || domainIdx >= 0 || uaIdx >= 0 || tsIdx >= 0 || labelIdx >= 0

  const mode: BatchCsvMode = hasHeader ? (hasMetadataCols ? 'rich' : 'simple-header') : 'simple-raw'
  const detectedColumns: string[] = hasHeader
    ? [
        'query',
        ...(endpointIdx >= 0 ? ['endpoint'] : []),
        ...(ipIdx >= 0 ? ['ip'] : []),
        ...(methodIdx >= 0 ? ['method'] : []),
        ...(domainIdx >= 0 ? ['domain'] : []),
        ...(uaIdx >= 0 ? ['user_agent'] : []),
        ...(tsIdx >= 0 ? ['timestamp'] : []),
        ...(labelIdx >= 0 ? ['label'] : []),
      ]
    : ['query']

  const dataRecords = hasHeader ? nonEmptyRecords.slice(1) : nonEmptyRecords
  if (dataRecords.length === 0) {
    throw new Error('The uploaded CSV file only contains a header row and no queries to scan.')
  }

  const rows: BatchParsedRow[] = []
  let skippedRows = 0
  let truncatedCount = 0
  let invalidIpCount = 0

  for (let i = 0; i < dataRecords.length; i++) {
    const rec = dataRecords[i]
    const rowNumber = hasHeader ? i + 2 : i + 1

    const rawQuery = hasHeader ? (rec[queryIdx] ?? '') : rec.length > 1 ? rec.join(',') : (rec[0] ?? '')
    let query = rawQuery.trim()
    if (!query) {
      skippedRows++
      continue
    }
    if (query.length > MAX_QUERY) {
      query = query.slice(0, MAX_QUERY)
      truncatedCount++
    }

    if (rows.length >= MAX_BATCH_ROWS) {
      throw new Error(
        `Batch CSV contains more than ${MAX_BATCH_ROWS.toLocaleString('en-US')} queries. Split the file into batches of up to ${MAX_BATCH_ROWS.toLocaleString('en-US')} rows.`,
      )
    }

    const rawIp = ipIdx >= 0 ? cleanControl(rec[ipIdx] ?? '', 64) : ''
    let sourceIp: string | null = null
    if (rawIp) {
      if (isIP(rawIp)) {
        sourceIp = rawIp
      } else {
        invalidIpCount++
      }
    }

    const { path, domain } = normalizeEndpointAndDomain(
      endpointIdx >= 0 ? (rec[endpointIdx] ?? '') : '',
      domainIdx >= 0 ? (rec[domainIdx] ?? '') : '',
    )
    const method = methodIdx >= 0 ? normalizeMethod(rec[methodIdx] ?? '') : 'GET'
    const userAgent = uaIdx >= 0 ? cleanControl(rec[uaIdx] ?? '', 512) || null : null
    const rawTs = tsIdx >= 0 ? cleanControl(rec[tsIdx] ?? '', 64) : ''
    const timestamp = rawTs && !Number.isNaN(Date.parse(rawTs)) ? new Date(Date.parse(rawTs)).toISOString() : null
    const label = labelIdx >= 0 ? parseOptionalLabel(rec[labelIdx] ?? '') : null

    rows.push({
      rowNumber,
      query,
      path,
      sourceIp,
      method,
      domain,
      userAgent,
      timestamp,
      label,
    })
  }

  if (rows.length === 0) {
    throw new Error('No non-empty queries were found in the uploaded CSV file.')
  }

  const warnings: string[] = []
  if (truncatedCount > 0) {
    warnings.push(`${truncatedCount} query row(s) exceeded ${MAX_QUERY} characters and were truncated before scoring.`)
  }
  if (invalidIpCount > 0) {
    warnings.push(`${invalidIpCount} row(s) had invalid IP addresses and were scored without IP geolocation.`)
  }

  return {
    mode,
    detectedColumns,
    rows,
    skippedRows,
    warnings,
  }
}

export interface ExecuteBatchScanParams {
  parsed: BatchParseResult
  modelId: string
  modelName: string
  portable: PortableModel | null
  baseDir: string
  fileName: string
  scheduler?: PriorityTaskScheduler
  pythonBridge?: PythonMlBridge
}

function finalizeBatchResponse(
  params: ExecuteBatchScanParams,
  events: BatchScanEvent[],
  probs: number[],
  suspicious: number,
  riskSum: number,
  peakRisk: number,
  byTypeMap: Map<string, number>,
  byIpMap: Map<string, { count: number; country: string | null }>,
  byDomainMap: Map<string, number>,
  labeledRows: DatasetRow[],
  labeledProbs: number[],
  started: number,
): BatchScanResponse {
  const { parsed, modelId, modelName, fileName } = params
  const total = events.length
  const normal = total - suspicious
  const evaluation =
    labeledRows.length > 0 && labeledRows.length === labeledProbs.length
      ? evaluatePredictions(labeledRows, labeledProbs)
      : null

  const by_type = [...byTypeMap.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([type, count]) => ({ type, count }))

  const top_ips = [...byIpMap.entries()]
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 10)
    .map(([ip, info]) => ({ ip, count: info.count, country: info.country }))

  const by_domain = [...byDomainMap.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([domain, count]) => ({ domain, count }))

  return {
    model_id: modelId,
    model_name: modelName,
    file: fileName,
    scanned_at: nowIso(),
    duration_ms: Math.max(1, Math.round(performance.now() - started)),
    summary: {
      total,
      suspicious,
      normal,
      attack_rate: total > 0 ? Number(((100 * suspicious) / total).toFixed(2)) : 0,
      peak_risk: Number(peakRisk.toFixed(2)),
      avg_risk: total > 0 ? Number((riskSum / total).toFixed(2)) : 0,
      skipped_rows: parsed.skippedRows,
      mode: parsed.mode,
      detected_columns: parsed.detectedColumns,
      by_type,
      top_ips,
      by_domain,
      evaluation,
      warnings: parsed.warnings,
    },
    events,
  }
}

export function executeBatchScan(params: ExecuteBatchScanParams): BatchScanResponse {
  const { parsed, modelId, portable, baseDir, fileName } = params
  const started = performance.now()
  const scanTs = nowIso()

  const queries = parsed.rows.map((r) => r.query)
  const probs = portable
    ? scoreQueries(portable, queries)
    : queries.map((q) => detectWithDefault(q, baseDir).confidence)

  const events: BatchScanEvent[] = []
  const byTypeMap = new Map<string, number>()
  const byIpMap = new Map<string, { count: number; country: string | null }>()
  const byDomainMap = new Map<string, number>()
  const labeledRows: DatasetRow[] = []
  const labeledProbs: number[] = []

  let suspicious = 0
  let riskSum = 0
  let peakRisk = 0

  for (let i = 0; i < parsed.rows.length; i++) {
    const row = parsed.rows[i]
    const prob = probs[i]
    const det = detectionResult(row.query, prob, modelId)
    const riskPct = det.confidence * 100
    riskSum += riskPct
    if (riskPct > peakRisk) peakRisk = riskPct

    const geo = row.sourceIp
      ? geolocate(row.sourceIp)
      : { country: null, region: null, city: null, lat: null, lon: null }

    if (det.prediction === 1) {
      suspicious++
      const attackType = det.attack_type || 'Generic / Obfuscated'
      byTypeMap.set(attackType, (byTypeMap.get(attackType) ?? 0) + 1)
      if (row.sourceIp) {
        const prev = byIpMap.get(row.sourceIp)
        byIpMap.set(row.sourceIp, { count: (prev?.count ?? 0) + 1, country: geo.country })
      }
      if (row.domain) {
        byDomainMap.set(row.domain, (byDomainMap.get(row.domain) ?? 0) + 1)
      }
    }

    if (row.label !== null) {
      labeledRows.push([row.query, row.label])
      labeledProbs.push(prob)
    }

    const id = `batch-${row.rowNumber}-${randomUUID().slice(0, 8)}`
    events.push({
      ...det,
      ...geo,
      id,
      record_key: id,
      row_number: row.rowNumber,
      expected_label: row.label,
      ts: row.timestamp || scanTs,
      source_ip: row.sourceIp,
      method: row.method,
      path: row.path,
      user_agent: row.userAgent,
      source: 'batch_scan',
      log_source: `Batch Scan - ${fileName}`,
      log_path: null,
      domain: row.domain,
      log_line: null,
      alerted: 0,
    })
  }

  return finalizeBatchResponse(
    params,
    events,
    probs,
    suspicious,
    riskSum,
    peakRisk,
    byTypeMap,
    byIpMap,
    byDomainMap,
    labeledRows,
    labeledProbs,
    started,
  )
}

/**
 * Cooperative async version of executeBatchScan that yields between small chunks
 * so CRITICAL operations (live Query Scan, real-time alerts) preempt seamlessly.
 */
export async function executeBatchScanAsync(params: ExecuteBatchScanParams): Promise<BatchScanResponse> {
  const { parsed, modelId, portable, baseDir, fileName } = params
  const scheduler = params.scheduler ?? defaultScheduler
  const started = performance.now()
  const scanTs = nowIso()
  const lastYieldAt = { value: performance.now() }

  const events: BatchScanEvent[] = []
  const probs: number[] = new Array(parsed.rows.length)
  const byTypeMap = new Map<string, number>()
  const byIpMap = new Map<string, { count: number; country: string | null }>()
  const byDomainMap = new Map<string, number>()
  const labeledRows: DatasetRow[] = []
  const labeledProbs: number[] = []

  let suspicious = 0
  let riskSum = 0
  let peakRisk = 0

  const CHUNK_SIZE = 200
  for (let start = 0; start < parsed.rows.length; start += CHUNK_SIZE) {
    const end = Math.min(parsed.rows.length, start + CHUNK_SIZE)
    const sliceQueries: string[] = []
    for (let i = start; i < end; i++) sliceQueries.push(parsed.rows[i].query)

    const sliceProbs = params.pythonBridge
      ? portable
        ? await params.pythonBridge.scoreQueries(portable, sliceQueries)
        : (await params.pythonBridge.detectDefaultBatch(sliceQueries, baseDir)).map((d) => d.confidence)
      : portable
        ? scoreQueries(portable, sliceQueries)
        : sliceQueries.map((q) => detectWithDefault(q, baseDir).confidence)

    for (let k = 0; k < sliceProbs.length; k++) {
      const i = start + k
      const row = parsed.rows[i]
      const prob = sliceProbs[k]
      probs[i] = prob

      const det = detectionResult(row.query, prob, modelId)
      const riskPct = det.confidence * 100
      riskSum += riskPct
      if (riskPct > peakRisk) peakRisk = riskPct

      const geo = row.sourceIp
        ? geolocate(row.sourceIp)
        : { country: null, region: null, city: null, lat: null, lon: null }

      if (det.prediction === 1) {
        suspicious++
        const attackType = det.attack_type || 'Generic / Obfuscated'
        byTypeMap.set(attackType, (byTypeMap.get(attackType) ?? 0) + 1)
        if (row.sourceIp) {
          const prev = byIpMap.get(row.sourceIp)
          byIpMap.set(row.sourceIp, { count: (prev?.count ?? 0) + 1, country: geo.country })
        }
        if (row.domain) {
          byDomainMap.set(row.domain, (byDomainMap.get(row.domain) ?? 0) + 1)
        }
      }

      if (row.label !== null) {
        labeledRows.push([row.query, row.label])
        labeledProbs.push(prob)
      }

      const id = `batch-${row.rowNumber}-${randomUUID().slice(0, 8)}`
      events.push({
        ...det,
        ...geo,
        id,
        record_key: id,
        row_number: row.rowNumber,
        expected_label: row.label,
        ts: row.timestamp || scanTs,
        source_ip: row.sourceIp,
        method: row.method,
        path: row.path,
        user_agent: row.userAgent,
        source: 'batch_scan',
        log_source: `Batch Scan - ${fileName}`,
        log_path: null,
        domain: row.domain,
        log_line: null,
        alerted: 0,
      })
    }

    if (end < parsed.rows.length) {
      await scheduler.checkpoint(TaskPriority.BACKGROUND, { sliceMs: 8, lastYieldAt })
    }
  }

  return finalizeBatchResponse(
    params,
    events,
    probs,
    suspicious,
    riskSum,
    peakRisk,
    byTypeMap,
    byIpMap,
    byDomainMap,
    labeledRows,
    labeledProbs,
    started,
  )
}
