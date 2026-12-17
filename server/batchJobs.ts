import { randomUUID } from 'node:crypto'
import {
  createReadStream,
  createWriteStream,
  existsSync,
  mkdirSync,
  rmSync,
  type WriteStream,
} from 'node:fs'
import { appendFile, open } from 'node:fs/promises'
import { isIP } from 'node:net'
import { basename, join, resolve, sep } from 'node:path'
import { performance } from 'node:perf_hooks'
import { createInterface } from 'node:readline'
import { StringDecoder } from 'node:string_decoder'
import type { Response } from 'express'
import { normalizeDomain } from './accesslog.ts'
import type { BatchCsvMode, BatchParsedRow, BatchScanEvent, BatchScanSummary } from './batchScan.ts'
import { geolocate } from './geoip.ts'
import {
  CSV_LABELS,
  MAX_QUERY,
  detectWithDefault,
  detectionResult,
  nowIso,
  scoreQueries,
  type EvaluationMetrics,
  type PortableModel,
} from './ml.ts'
import { defaultScheduler, TaskPriority, type PriorityTaskScheduler } from './priorityScheduler.ts'
import type { PythonMlBridge } from './pythonMl.ts'

/** Silent server-side safety ceiling (1 GiB). Intentionally not displayed as a hard limit in the UI. */
export const MAX_BATCH_STREAM_BYTES = 1024 * 1024 * 1024
export const MAX_BATCH_CHUNK_BYTES = 8 * 1024 * 1024
const MAX_FIELD_CHARS = Math.max(MAX_QUERY * 4, 65_536)
const MAX_CSV_COLUMNS = 64
const MAX_PREVIEW_EVENTS = 2_000
const MAX_TRACKED_KEYS = 5_000
const READ_SLICE_BYTES = 64 * 1024
const SCORE_BATCH_ROWS = 128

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

function normalizeHeaderName(cell: string): string {
  return cell
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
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
 * Formats the output download base name as `<INPUT_NAME>-scanned` (extension stripped, safely sanitized).
 */
export function formatBatchOutputBaseName(fileName: string): string {
  const base = basename(String(fileName || 'batch.csv')).trim()
  const withoutExt = base.replace(/\.[^./\\]+$/, '') || base || 'batch'
  const cleaned = withoutExt
    .replace(/[\\/:*?"<>|\r\n\t\x00-\x1f\x7f]+/g, '_')
    .replace(/^\.+/, '')
    .trim()
    .slice(0, 120)
  return `${cleaned || 'batch'}-scanned`
}

function safeAsciiFilename(name: string): string {
  const cleaned = name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_').trim()
  return cleaned || 'batch-scanned'
}

/**
 * Stateful, constant-memory RFC-4180 CSV parser that handles arbitrary chunk boundaries,
 * multi-byte UTF-8 characters split across chunks, quoted fields/newlines, and automatic
 * rich vs. simple CSV header detection.
 */
export class IncrementalBatchCsvParser {
  private readonly decoder = new StringDecoder('utf8')
  private firstChunk = true
  private headerResolved = false
  private hasHeader = false
  private mode: BatchCsvMode = 'simple-raw'
  private detectedColumns: string[] = ['query']

  private queryIdx = -1
  private endpointIdx = -1
  private ipIdx = -1
  private methodIdx = -1
  private domainIdx = -1
  private uaIdx = -1
  private tsIdx = -1
  private labelIdx = -1

  private row: string[] = []
  private field = ''
  private inQuotes = false
  private prevWasQuote = false
  private skipNextLf = false

  private physicalRowNumber = 0
  public parsedRows = 0
  public skippedRows = 0
  public truncatedCount = 0
  public invalidIpCount = 0

  getMode(): BatchCsvMode {
    return this.mode
  }

  getDetectedColumns(): string[] {
    return this.detectedColumns
  }

  getWarnings(): string[] {
    const warnings: string[] = []
    if (this.truncatedCount > 0) {
      warnings.push(`${this.truncatedCount.toLocaleString('en-US')} query row(s) exceeded ${MAX_QUERY} characters and were truncated before scoring.`)
    }
    if (this.invalidIpCount > 0) {
      warnings.push(`${this.invalidIpCount.toLocaleString('en-US')} row(s) had invalid IP addresses and were scored without IP geolocation.`)
    }
    return warnings
  }

  private commitRecord(rec: string[], out: BatchParsedRow[]): void {
    if (!rec.some((cell) => cell.trim() !== '')) return
    this.physicalRowNumber += 1

    if (!this.headerResolved) {
      this.headerResolved = true
      const norm = rec.map(normalizeHeaderName)
      this.queryIdx = norm.findIndex((c) => QUERY_ALIASES.has(c))
      this.endpointIdx = norm.findIndex((c) => ENDPOINT_ALIASES.has(c))
      this.ipIdx = norm.findIndex((c) => IP_ALIASES.has(c))
      this.methodIdx = norm.findIndex((c) => METHOD_ALIASES.has(c))
      this.domainIdx = norm.findIndex((c) => DOMAIN_ALIASES.has(c))
      this.uaIdx = norm.findIndex((c) => UA_ALIASES.has(c))
      this.tsIdx = norm.findIndex((c) => TS_ALIASES.has(c))
      this.labelIdx = norm.findIndex((c) => LABEL_ALIASES.has(c))

      this.hasHeader = this.queryIdx >= 0
      const hasMeta =
        this.endpointIdx >= 0 ||
        this.ipIdx >= 0 ||
        this.methodIdx >= 0 ||
        this.domainIdx >= 0 ||
        this.uaIdx >= 0 ||
        this.tsIdx >= 0 ||
        this.labelIdx >= 0

      this.mode = this.hasHeader ? (hasMeta ? 'rich' : 'simple-header') : 'simple-raw'
      this.detectedColumns = this.hasHeader
        ? [
            'query',
            ...(this.endpointIdx >= 0 ? ['endpoint'] : []),
            ...(this.ipIdx >= 0 ? ['ip'] : []),
            ...(this.methodIdx >= 0 ? ['method'] : []),
            ...(this.domainIdx >= 0 ? ['domain'] : []),
            ...(this.uaIdx >= 0 ? ['user_agent'] : []),
            ...(this.tsIdx >= 0 ? ['timestamp'] : []),
            ...(this.labelIdx >= 0 ? ['label'] : []),
          ]
        : ['query']

      if (this.hasHeader) {
        return
      }
    }

    const rawQuery = this.hasHeader
      ? (rec[this.queryIdx] ?? '')
      : rec.length > 1
        ? rec.join(',')
        : (rec[0] ?? '')
    let query = rawQuery.trim()
    if (!query) {
      this.skippedRows += 1
      return
    }
    if (query.length > MAX_QUERY) {
      query = query.slice(0, MAX_QUERY)
      this.truncatedCount += 1
    }

    const rawIp = this.ipIdx >= 0 ? cleanControl(rec[this.ipIdx] ?? '', 64) : ''
    let sourceIp: string | null = null
    if (rawIp) {
      if (isIP(rawIp)) {
        sourceIp = rawIp
      } else {
        this.invalidIpCount += 1
      }
    }

    const { path, domain } = normalizeEndpointAndDomain(
      this.endpointIdx >= 0 ? (rec[this.endpointIdx] ?? '') : '',
      this.domainIdx >= 0 ? (rec[this.domainIdx] ?? '') : '',
    )
    const method = this.methodIdx >= 0 ? normalizeMethod(rec[this.methodIdx] ?? '') : 'GET'
    const userAgent = this.uaIdx >= 0 ? cleanControl(rec[this.uaIdx] ?? '', 512) || null : null
    const rawTs = this.tsIdx >= 0 ? cleanControl(rec[this.tsIdx] ?? '', 64) : ''
    const timestamp = rawTs && !Number.isNaN(Date.parse(rawTs)) ? new Date(Date.parse(rawTs)).toISOString() : null
    const label = this.labelIdx >= 0 ? parseOptionalLabel(rec[this.labelIdx] ?? '') : null

    this.parsedRows += 1
    out.push({
      rowNumber: this.physicalRowNumber,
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

  private feedString(chunk: string, out: BatchParsedRow[]): void {
    let source = chunk
    if (this.firstChunk) {
      this.firstChunk = false
      if (source.charCodeAt(0) === 0xfeff) source = source.slice(1)
    }

    for (let i = 0; i < source.length; i++) {
      const ch = source[i]
      if (this.skipNextLf) {
        this.skipNextLf = false
        if (ch === '\n') continue
      }
      if (this.prevWasQuote) {
        this.prevWasQuote = false
        if (ch === '"') {
          this.field += '"'
          if (this.field.length > MAX_FIELD_CHARS) {
            throw new Error(`CSV field exceeds safe length (${MAX_FIELD_CHARS} characters).`)
          }
          continue
        }
        this.inQuotes = false
      }
      if (this.inQuotes) {
        if (ch === '"') {
          this.prevWasQuote = true
        } else {
          this.field += ch
          if (this.field.length > MAX_FIELD_CHARS) {
            throw new Error(`CSV field exceeds safe length (${MAX_FIELD_CHARS} characters).`)
          }
        }
      } else if (ch === '"') {
        if (this.field.length > 0) {
          this.field += '"'
        } else {
          this.inQuotes = true
        }
      } else if (ch === ',') {
        this.row.push(this.field)
        if (this.row.length > MAX_CSV_COLUMNS) {
          throw new Error(`Batch CSV has too many columns (max ${MAX_CSV_COLUMNS}).`)
        }
        this.field = ''
      } else if (ch === '\r' || ch === '\n') {
        this.row.push(this.field)
        this.field = ''
        this.commitRecord(this.row, out)
        this.row = []
        if (ch === '\r') this.skipNextLf = true
      } else {
        this.field += ch
        if (this.field.length > MAX_FIELD_CHARS) {
          throw new Error(`CSV field exceeds safe length (${MAX_FIELD_CHARS} characters).`)
        }
      }
    }
  }

  pushBuffer(buf: Buffer): BatchParsedRow[] {
    const out: BatchParsedRow[] = []
    if (buf.length === 0) return out
    const text = this.decoder.write(buf)
    if (text) this.feedString(text, out)
    return out
  }

  flush(): BatchParsedRow[] {
    const out: BatchParsedRow[] = []
    const tail = this.decoder.end()
    if (tail) this.feedString(tail, out)
    if (this.prevWasQuote) {
      this.prevWasQuote = false
      this.inQuotes = false
    }
    if (this.inQuotes) {
      throw new Error('Batch CSV contains an unclosed quoted field. Ensure quotes are balanced or doubled ("").')
    }
    if (this.field.length > 0 || this.row.length > 0) {
      this.row.push(this.field)
      this.field = ''
      this.commitRecord(this.row, out)
      this.row = []
    }
    return out
  }
}

export type BatchJobStatus = 'uploading' | 'scanning' | 'completed' | 'failed' | 'canceled'

export interface BatchScanJobView {
  id: string
  owner_id: string
  file: string
  output_base_name: string
  model_id: string
  model_name: string
  status: BatchJobStatus
  stage: 'uploading' | 'scanning' | 'finalizing' | 'completed' | 'failed' | 'canceled'
  detail: string
  preempted_by: string | null
  total_bytes: number
  bytes_uploaded: number
  bytes_scanned: number
  upload_complete: boolean
  upload_progress: number
  progress: number
  rows_scanned: number
  suspicious_count: number
  normal_count: number
  created_at: string
  updated_at: string
  scanned_at: string | null
  duration_ms: number
  error: string | null
  summary: BatchScanSummary | null
  preview_events: BatchScanEvent[]
  preview_truncated: boolean
}

interface InternalBatchJob {
  id: string
  ownerId: string
  file: string
  outputBaseName: string
  modelId: string
  modelName: string
  portable: PortableModel | null
  baseDir: string
  jobDir: string
  inputPath: string
  resultsPath: string
  resultsStream: WriteStream | null
  status: BatchJobStatus
  stage: BatchScanJobView['stage']
  detail: string
  preemptedBy: string | null
  totalBytes: number
  bytesUploaded: number
  bytesScanned: number
  uploadComplete: boolean
  aborted: boolean
  startedMs: number
  createdAt: string
  updatedAt: string
  scannedAt: string | null
  durationMs: number
  error: string | null
  scanTs: string

  parser: IncrementalBatchCsvParser
  totalRows: number
  suspicious: number
  riskSum: number
  peakRisk: number
  byTypeMap: Map<string, number>
  byIpMap: Map<string, { count: number; country: string | null }>
  byDomainMap: Map<string, number>
  confusion: { tn: number; fp: number; fn: number; tp: number }
  labeledCount: number

  summary: BatchScanSummary | null
  previewEvents: BatchScanEvent[]
  previewTruncated: boolean

  workerRunning: boolean
  wakeWorker: (() => void) | null
  writeChain: Promise<void>
}

export class BatchJobError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

function escapeCsvCell(value: unknown): string {
  let str = value == null ? '' : String(value)
  str = str.replace(/\r?\n/g, ' ')
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`
  }
  if (/[",]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`
  }
  return str
}

function resolveBatchOrigin(ev: BatchScanEvent): { origin: string; logPath: string } {
  return {
    origin: ev.log_source || 'Batch Scan',
    logPath: ev.log_path || '',
  }
}

function formatLocation(ev: BatchScanEvent): string {
  const parts = [ev.city, ev.region, ev.country].filter(Boolean)
  return parts.length ? parts.join(', ') : ''
}

const EXPORT_CSV_HEADERS = [
  'ID',
  'Row',
  'Timestamp (ISO)',
  'Verdict',
  'Risk Score (%)',
  'Attack Type',
  'Expected Label',
  'Query',
  'HTTP Method',
  'Path',
  'Domain',
  'Origin / Source',
  'Log File Path',
  'Source IP',
  'Country',
  'Region',
  'City',
  'Location',
  'User Agent',
  'Detector',
]

function eventToCsvRow(ev: BatchScanEvent, modelName: string): string {
  const { origin, logPath } = resolveBatchOrigin(ev)
  const expected =
    ev.expected_label === 1 ? 'Suspicious (1)' : ev.expected_label === 0 ? 'Normal (0)' : ''
  const cells = [
    ev.id,
    ev.row_number,
    ev.ts,
    ev.verdict,
    (ev.confidence * 100).toFixed(2),
    ev.attack_type ?? '',
    expected,
    ev.query,
    ev.method ?? 'GET',
    ev.path ?? '/batch-scan',
    ev.domain ?? '',
    origin,
    logPath,
    ev.source_ip ?? '',
    ev.country ?? '',
    ev.region ?? '',
    ev.city ?? '',
    formatLocation(ev),
    ev.user_agent ?? '',
    modelName,
  ]
  return cells.map(escapeCsvCell).join(',')
}

function buildIncrementalEvaluation(c: { tn: number; fp: number; fn: number; tp: number }, rows: number): EvaluationMetrics | null {
  if (rows <= 0) return null
  const accuracy = (100 * (c.tp + c.tn)) / rows
  const precision = c.tp + c.fp > 0 ? (100 * c.tp) / (c.tp + c.fp) : 0
  const recall = c.tp + c.fn > 0 ? (100 * c.tp) / (c.tp + c.fn) : 0
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0
  return {
    accuracy: Number(accuracy.toFixed(2)),
    precision: Number(precision.toFixed(2)),
    recall: Number(recall.toFixed(2)),
    f1: Number(f1.toFixed(2)),
    rows,
    confusion: { ...c },
  }
}

export class BatchJobManager {
  private readonly jobs = new Map<string, InternalBatchJob>()
  private readonly userLatestJob = new Map<string, string>()
  private readonly rootDir: string
  private readonly scheduler: PriorityTaskScheduler
  private readonly pythonBridge?: PythonMlBridge

  constructor(options: { rootDir: string; scheduler?: PriorityTaskScheduler; pythonBridge?: PythonMlBridge }) {
    this.rootDir = resolve(options.rootDir)
    this.scheduler = options.scheduler ?? defaultScheduler
    this.pythonBridge = options.pythonBridge
    mkdirSync(this.rootDir, { recursive: true })
  }

  private safeJobDir(jobId: string): string {
    if (!/^[a-zA-Z0-9_-]{8,80}$/.test(jobId)) {
      throw new BatchJobError(400, 'Invalid batch job identifier.')
    }
    const candidate = resolve(this.rootDir, jobId)
    if (!candidate.startsWith(this.rootDir + sep)) {
      throw new BatchJobError(400, 'Invalid batch job path.')
    }
    return candidate
  }

  private cleanupDir(dirPath: string): void {
    try {
      if (dirPath.startsWith(this.rootDir + sep) && existsSync(dirPath)) {
        rmSync(dirPath, { recursive: true, force: true })
      }
    } catch {
      // Best-effort cleanup
    }
  }

  private closeResultsStream(job: InternalBatchJob): Promise<void> {
    return new Promise((resolveDone) => {
      const stream = job.resultsStream
      if (!stream) {
        resolveDone()
        return
      }
      job.resultsStream = null
      if (stream.closed || stream.destroyed) {
        resolveDone()
        return
      }
      stream.end(() => resolveDone())
    })
  }

  private isJobActive(job: InternalBatchJob): boolean {
    return job.status === 'uploading' || job.status === 'scanning'
  }

  private serialize(job: InternalBatchJob, includePreview = true): BatchScanJobView {
    const safeTotal = Math.max(1, job.totalBytes, job.bytesUploaded)
    const uploadPct = job.uploadComplete
      ? 100
      : Math.min(99.9, Number(((100 * job.bytesUploaded) / safeTotal).toFixed(2)))
    let progress = 0
    if (job.status === 'completed') {
      progress = 100
    } else if (job.status === 'failed' || job.status === 'canceled') {
      progress = Number(((100 * Math.min(job.bytesScanned, safeTotal)) / safeTotal).toFixed(2))
    } else {
      const rawScanPct = (100 * Math.min(job.bytesScanned, safeTotal)) / safeTotal
      progress = Math.min(99.5, Number(rawScanPct.toFixed(2)))
    }

    return {
      id: job.id,
      owner_id: job.ownerId,
      file: job.file,
      output_base_name: job.outputBaseName,
      model_id: job.modelId,
      model_name: job.modelName,
      status: job.status,
      stage: job.stage,
      detail: job.detail,
      preempted_by: job.preemptedBy,
      total_bytes: job.totalBytes,
      bytes_uploaded: job.bytesUploaded,
      bytes_scanned: job.bytesScanned,
      upload_complete: job.uploadComplete,
      upload_progress: uploadPct,
      progress,
      rows_scanned: job.totalRows,
      suspicious_count: job.suspicious,
      normal_count: Math.max(0, job.totalRows - job.suspicious),
      created_at: job.createdAt,
      updated_at: job.updatedAt,
      scanned_at: job.scannedAt,
      duration_ms: job.status === 'completed' ? job.durationMs : Math.max(1, Math.round(performance.now() - job.startedMs)),
      error: job.error,
      summary: job.summary,
      preview_events: includePreview ? job.previewEvents : [],
      preview_truncated: job.previewTruncated,
    }
  }

  private getOwnedJob(jobId: string, ownerId: string): InternalBatchJob {
    const job = this.jobs.get(jobId)
    if (!job || job.ownerId !== ownerId) {
      throw new BatchJobError(404, 'Batch scan job was not found.')
    }
    return job
  }

  createJob(params: {
    ownerId: string
    fileName: string
    totalBytes: number
    modelId: string
    modelName: string
    portable: PortableModel | null
    baseDir: string
  }): BatchScanJobView {
    const existingId = this.userLatestJob.get(params.ownerId)
    if (existingId) {
      const existing = this.jobs.get(existingId)
      if (existing && this.isJobActive(existing)) {
        throw new BatchJobError(
          409,
          'A batch scan is already in progress. Cancel it before starting a new file.',
        )
      }
      if (existing) {
        this.disposeJobSync(existing)
      }
    }

    if (!Number.isSafeInteger(params.totalBytes) || params.totalBytes <= 0) {
      throw new BatchJobError(400, 'The selected CSV file is empty.')
    }
    if (params.totalBytes > MAX_BATCH_STREAM_BYTES) {
      throw new BatchJobError(413, 'The selected file exceeds the server streaming capacity.')
    }

    const file = basename(String(params.fileName || 'batch.csv')).trim() || 'batch.csv'
    const id = `bscan_${randomUUID().replace(/-/g, '')}`
    const jobDir = this.safeJobDir(id)
    mkdirSync(jobDir, { recursive: true })
    const inputPath = join(jobDir, 'input.csv')
    const resultsPath = join(jobDir, 'results.ndjson')
    const resultsStream = createWriteStream(resultsPath, { encoding: 'utf8', flags: 'w' })
    const now = nowIso()

    const job: InternalBatchJob = {
      id,
      ownerId: params.ownerId,
      file,
      outputBaseName: formatBatchOutputBaseName(file),
      modelId: params.modelId,
      modelName: params.modelName,
      portable: params.portable,
      baseDir: params.baseDir,
      jobDir,
      inputPath,
      resultsPath,
      resultsStream,
      status: 'uploading',
      stage: 'uploading',
      detail: 'Ready to receive CSV stream…',
      preemptedBy: null,
      totalBytes: params.totalBytes,
      bytesUploaded: 0,
      bytesScanned: 0,
      uploadComplete: false,
      aborted: false,
      startedMs: performance.now(),
      createdAt: now,
      updatedAt: now,
      scannedAt: null,
      durationMs: 0,
      error: null,
      scanTs: now,

      parser: new IncrementalBatchCsvParser(),
      totalRows: 0,
      suspicious: 0,
      riskSum: 0,
      peakRisk: 0,
      byTypeMap: new Map(),
      byIpMap: new Map(),
      byDomainMap: new Map(),
      confusion: { tn: 0, fp: 0, fn: 0, tp: 0 },
      labeledCount: 0,

      summary: null,
      previewEvents: [],
      previewTruncated: false,

      workerRunning: false,
      wakeWorker: null,
      writeChain: Promise.resolve(),
    }

    this.jobs.set(id, job)
    this.userLatestJob.set(params.ownerId, id)
    return this.serialize(job, false)
  }

  async appendChunk(
    jobId: string,
    ownerId: string,
    chunk: Buffer,
    offset: number,
  ): Promise<BatchScanJobView> {
    const job = this.getOwnedJob(jobId, ownerId)
    if (job.aborted || job.status === 'canceled') {
      throw new BatchJobError(409, 'Batch scan was canceled.')
    }
    if (job.status === 'failed') {
      throw new BatchJobError(409, job.error || 'Batch scan failed.')
    }
    if (job.uploadComplete || job.status === 'completed') {
      throw new BatchJobError(409, 'Upload has already completed for this batch scan.')
    }
    if (!Buffer.isBuffer(chunk) || chunk.length === 0) {
      throw new BatchJobError(400, 'Uploaded chunk is empty.')
    }
    if (chunk.length > MAX_BATCH_CHUNK_BYTES) {
      throw new BatchJobError(413, 'Uploaded chunk exceeds maximum chunk size.')
    }
    if (job.bytesUploaded === 0 && chunk.includes(0)) {
      await this.failJob(job, 'The uploaded file appears to be binary. Upload a UTF-8 CSV text file.')
      throw new BatchJobError(400, 'The uploaded file appears to be binary. Upload a UTF-8 CSV text file.')
    }

    // Serialize appends per job so offset checks and file writes remain strictly ordered
    await (job.writeChain = job.writeChain.then(async () => {
      if (job.aborted || job.status === 'failed' || job.status === 'canceled') return
      if (!Number.isSafeInteger(offset) || offset !== job.bytesUploaded) {
        throw new BatchJobError(
          409,
          `Chunk offset mismatch (expected ${job.bytesUploaded}, received ${offset}).`,
        )
      }
      if (job.bytesUploaded + chunk.length > MAX_BATCH_STREAM_BYTES) {
        throw new BatchJobError(413, 'The uploaded file exceeds the server streaming capacity.')
      }
      await appendFile(job.inputPath, chunk)
      job.bytesUploaded += chunk.length
      if (job.bytesUploaded > job.totalBytes) {
        job.totalBytes = job.bytesUploaded
      }
      job.updatedAt = nowIso()
      if (!job.preemptedBy) {
        job.detail = `Streaming upload & scanning in parallel (${job.totalRows.toLocaleString('en-US')} rows scored)…`
      }
    }))

    this.ensureWorker(job)
    return this.serialize(job, false)
  }

  async finishUpload(jobId: string, ownerId: string): Promise<BatchScanJobView> {
    const job = this.getOwnedJob(jobId, ownerId)
    await job.writeChain
    if (job.aborted || job.status === 'canceled') {
      throw new BatchJobError(409, 'Batch scan was canceled.')
    }
    if (job.status === 'failed') {
      throw new BatchJobError(409, job.error || 'Batch scan failed.')
    }
    if (job.bytesUploaded === 0) {
      await this.failJob(job, 'The uploaded CSV file is empty.')
      throw new BatchJobError(400, 'The uploaded CSV file is empty.')
    }
    job.totalBytes = job.bytesUploaded
    job.uploadComplete = true
    if (job.status === 'uploading') {
      job.status = 'scanning'
      job.stage = 'scanning'
    }
    if (!job.preemptedBy) {
      job.detail = `Upload complete — scanning remaining queries (${job.totalRows.toLocaleString('en-US')} rows scored)…`
    }
    job.updatedAt = nowIso()
    this.ensureWorker(job)
    return this.serialize(job, false)
  }

  getActiveJobForUser(ownerId: string): BatchScanJobView | null {
    const id = this.userLatestJob.get(ownerId)
    if (!id) return null
    const job = this.jobs.get(id)
    if (!job || job.ownerId !== ownerId || job.status === 'canceled') return null
    return this.serialize(job, true)
  }

  getJob(jobId: string, ownerId: string, includePreview = true): BatchScanJobView {
    const job = this.getOwnedJob(jobId, ownerId)
    return this.serialize(job, includePreview)
  }

  async cancelJob(jobId: string, ownerId: string): Promise<BatchScanJobView> {
    const job = this.getOwnedJob(jobId, ownerId)
    if (job.status === 'completed') {
      throw new BatchJobError(409, 'Batch scan has already finished.')
    }
    job.aborted = true
    job.status = 'canceled'
    job.stage = 'canceled'
    job.preemptedBy = null
    job.detail = 'Canceled by user.'
    job.updatedAt = nowIso()
    this.notifyWorker(job)
    await this.closeResultsStream(job)
    this.cleanupDir(job.jobDir)
    return this.serialize(job, false)
  }

  async deleteJob(jobId: string, ownerId: string): Promise<boolean> {
    const job = this.jobs.get(jobId)
    if (!job || job.ownerId !== ownerId) return false
    job.aborted = true
    this.notifyWorker(job)
    await this.closeResultsStream(job)
    this.disposeJobSync(job)
    return true
  }

  /**
   * Security handler called on user sign-out:
   * - Any job whose browser upload is NOT yet complete is canceled and cleaned up immediately
   *   (no unauthenticated browser chunks can ever continue after sign-out).
   * - Any job whose upload IS complete (`uploadComplete === true`, `status === 'scanning'`)
   *   continues running uninterrupted on the server!
   */
  abortUploadingJobsForUser(ownerId: string): number {
    let canceled = 0
    for (const job of this.jobs.values()) {
      if (job.ownerId === ownerId && this.isJobActive(job) && !job.uploadComplete) {
        job.aborted = true
        job.status = 'canceled'
        job.stage = 'canceled'
        job.preemptedBy = null
        job.detail = 'Stopped on sign-out while file upload was still in progress.'
        job.updatedAt = nowIso()
        this.notifyWorker(job)
        void this.closeResultsStream(job).finally(() => this.cleanupDir(job.jobDir))
        canceled += 1
      }
    }
    return canceled
  }

  cancelAll(): void {
    for (const job of this.jobs.values()) {
      job.aborted = true
      this.notifyWorker(job)
      void this.closeResultsStream(job).finally(() => this.cleanupDir(job.jobDir))
    }
    this.jobs.clear()
    this.userLatestJob.clear()
    try {
      if (existsSync(this.rootDir)) rmSync(this.rootDir, { recursive: true, force: true })
    } catch {
      // ignore
    }
  }

  getActiveSummaryForUser(ownerId: string): {
    active: boolean
    uploading: boolean
    scanning: boolean
    job: {
      id: string
      file: string
      status: BatchJobStatus
      upload_complete: boolean
      progress: number
      upload_progress: number
    } | null
  } {
    const id = this.userLatestJob.get(ownerId)
    const job = id ? this.jobs.get(id) : undefined
    if (!job || job.ownerId !== ownerId || !this.isJobActive(job)) {
      return { active: false, uploading: false, scanning: false, job: null }
    }
    const view = this.serialize(job, false)
    return {
      active: true,
      uploading: !job.uploadComplete,
      scanning: job.uploadComplete,
      job: {
        id: view.id,
        file: view.file,
        status: view.status,
        upload_complete: view.upload_complete,
        progress: view.progress,
        upload_progress: view.upload_progress,
      },
    }
  }

  /**
   * Streams ALL scanned rows for a completed job directly from `results.ndjson` on disk
   * in constant O(1) memory, supporting multi-million-row exports without RAM spikes.
   */
  async streamExport(
    jobId: string,
    ownerId: string,
    format: 'csv' | 'json',
    res: Response,
  ): Promise<void> {
    const job = this.getOwnedJob(jobId, ownerId)
    if (job.status !== 'completed' || !job.summary) {
      throw new BatchJobError(409, 'Batch scan must complete before exporting results.')
    }
    if (!existsSync(job.resultsPath)) {
      throw new BatchJobError(404, 'Scan results file is no longer available.')
    }

    const ext = format === 'json' ? 'json' : 'csv'
    const downloadName = `${job.outputBaseName}.${ext}`
    const asciiFallback = `${safeAsciiFilename(job.outputBaseName)}.${ext}`
    const encodedUtf8 = encodeURIComponent(downloadName)

    res.setHeader('Content-Type', format === 'json' ? 'application/json; charset=utf-8' : 'text/csv; charset=utf-8')
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodedUtf8}`,
    )
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Cache-Control', 'no-store')

    const writeChunk = (text: string): Promise<void> =>
      new Promise((resolveWrite, rejectWrite) => {
        if (res.writableEnded || res.destroyed) {
          resolveWrite()
          return
        }
        const ok = res.write(text, 'utf8')
        if (ok) {
          resolveWrite()
        } else {
          res.once('drain', resolveWrite)
          res.once('error', rejectWrite)
        }
      })

    const fileStream = createReadStream(job.resultsPath, { encoding: 'utf8', highWaterMark: 64 * 1024 })
    const rl = createInterface({ input: fileStream, crlfDelay: Infinity })

    try {
      if (format === 'csv') {
        await writeChunk(`\uFEFF${EXPORT_CSV_HEADERS.join(',')}\r\n`)
        for await (const line of rl) {
          if (!line) continue
          const ev = JSON.parse(line) as BatchScanEvent
          await writeChunk(`${eventToCsvRow(ev, job.modelName)}\r\n`)
        }
        res.end()
      } else {
        const headerObj = {
          exported_at: nowIso(),
          file: job.file,
          output_name: job.outputBaseName,
          model_id: job.modelId,
          model_name: job.modelName,
          scanned_at: job.scannedAt,
          duration_ms: job.durationMs,
          summary: job.summary,
        }
        const prefix = JSON.stringify(headerObj, null, 2)
        // Strip closing `}` and append `"events": [`
        await writeChunk(`${prefix.slice(0, -1)},\n  "events": [\n`)
        let first = true
        for await (const line of rl) {
          if (!line) continue
          await writeChunk(`${first ? '    ' : ',\n    '}${line}`)
          first = false
        }
        await writeChunk('\n  ]\n}\n')
        res.end()
      }
    } finally {
      rl.close()
      fileStream.destroy()
    }
  }

  private disposeJobSync(job: InternalBatchJob): void {
    this.jobs.delete(job.id)
    if (this.userLatestJob.get(job.ownerId) === job.id) {
      this.userLatestJob.delete(job.ownerId)
    }
    this.cleanupDir(job.jobDir)
  }

  private notifyWorker(job: InternalBatchJob): void {
    const wake = job.wakeWorker
    if (wake) {
      job.wakeWorker = null
      wake()
    }
  }

  private waitForMoreData(job: InternalBatchJob): Promise<void> {
    if (job.aborted || job.uploadComplete || job.bytesScanned < job.bytesUploaded) {
      return Promise.resolve()
    }
    return new Promise((resolveWait) => {
      job.wakeWorker = resolveWait
    })
  }

  private ensureWorker(job: InternalBatchJob): void {
    if (job.workerRunning) {
      this.notifyWorker(job)
      return
    }
    job.workerRunning = true
    void this.runWorker(job)
  }

  private async failJob(job: InternalBatchJob, message: string): Promise<void> {
    job.status = 'failed'
    job.stage = 'failed'
    job.error = message
    job.detail = message
    job.preemptedBy = null
    job.updatedAt = nowIso()
    this.notifyWorker(job)
    await this.closeResultsStream(job)
    this.cleanupDir(job.jobDir)
  }

  private async writeNdjsonLine(job: InternalBatchJob, line: string): Promise<void> {
    const stream = job.resultsStream
    if (!stream || stream.destroyed) return
    if (!stream.write(line)) {
      await new Promise<void>((resolveDrain, rejectDrain) => {
        stream.once('drain', resolveDrain)
        stream.once('error', rejectDrain)
      })
    }
  }

  private async scoreAndRecordRows(
    job: InternalBatchJob,
    rows: BatchParsedRow[],
    lastYieldAt: { value: number },
  ): Promise<void> {
    for (let start = 0; start < rows.length; start += SCORE_BATCH_ROWS) {
      if (job.aborted) return

      await this.scheduler.checkpoint(TaskPriority.BACKGROUND, {
        sliceMs: 8,
        lastYieldAt,
        isAborted: () => job.aborted,
        onPause: (blocker) => {
          job.preemptedBy = blocker
          job.detail = `Paused while prioritizing ${blocker}…`
          job.updatedAt = nowIso()
        },
        onResume: () => {
          job.preemptedBy = null
          job.detail = job.uploadComplete
            ? `Scanning queries (${job.totalRows.toLocaleString('en-US')} rows scored)…`
            : `Streaming upload & scanning in parallel (${job.totalRows.toLocaleString('en-US')} rows scored)…`
          job.updatedAt = nowIso()
        },
      })
      if (job.aborted) return

      const end = Math.min(rows.length, start + SCORE_BATCH_ROWS)
      const sliceQueries: string[] = []
      for (let i = start; i < end; i++) sliceQueries.push(rows[i].query)

      const probs = this.pythonBridge
        ? job.portable
          ? await this.pythonBridge.scoreQueries(job.portable, sliceQueries)
          : (await this.pythonBridge.detectDefaultBatch(sliceQueries, job.baseDir)).map((d) => d.confidence)
        : job.portable
          ? scoreQueries(job.portable, sliceQueries)
          : sliceQueries.map((q) => detectWithDefault(q, job.baseDir).confidence)

      let ndjsonBatch = ''
      for (let k = 0; k < probs.length; k++) {
        const row = rows[start + k]
        const prob = probs[k]
        const det = detectionResult(row.query, prob, job.modelId)
        const riskPct = det.confidence * 100
        job.totalRows += 1
        job.riskSum += riskPct
        if (riskPct > job.peakRisk) job.peakRisk = riskPct

        const geo = row.sourceIp
          ? geolocate(row.sourceIp)
          : { country: null, region: null, city: null, lat: null, lon: null }

        if (det.prediction === 1) {
          job.suspicious += 1
          const attackType = det.attack_type || 'Generic / Obfuscated'
          job.byTypeMap.set(attackType, (job.byTypeMap.get(attackType) ?? 0) + 1)
          if (row.sourceIp && (job.byIpMap.has(row.sourceIp) || job.byIpMap.size < MAX_TRACKED_KEYS)) {
            const prev = job.byIpMap.get(row.sourceIp)
            job.byIpMap.set(row.sourceIp, { count: (prev?.count ?? 0) + 1, country: geo.country })
          }
          if (row.domain && (job.byDomainMap.has(row.domain) || job.byDomainMap.size < MAX_TRACKED_KEYS)) {
            job.byDomainMap.set(row.domain, (job.byDomainMap.get(row.domain) ?? 0) + 1)
          }
        }

        if (row.label !== null) {
          job.labeledCount += 1
          const pred = prob >= 0.5 ? 1 : 0
          if (row.label === 1 && pred === 1) job.confusion.tp += 1
          else if (row.label === 0 && pred === 0) job.confusion.tn += 1
          else if (row.label === 0 && pred === 1) job.confusion.fp += 1
          else job.confusion.fn += 1
        }

        const id = `batch-${row.rowNumber}-${randomUUID().slice(0, 8)}`
        const ev: BatchScanEvent = {
          ...det,
          ...geo,
          id,
          record_key: id,
          row_number: row.rowNumber,
          expected_label: row.label,
          ts: row.timestamp || job.scanTs,
          source_ip: row.sourceIp,
          method: row.method,
          path: row.path,
          user_agent: row.userAgent,
          source: 'batch_scan',
          log_source: `Batch Scan - ${job.file}`,
          log_path: null,
          domain: row.domain,
          log_line: null,
          alerted: 0,
        }

        ndjsonBatch += `${JSON.stringify(ev)}\n`
        if (job.previewEvents.length < MAX_PREVIEW_EVENTS) {
          job.previewEvents.push(ev)
        } else {
          job.previewTruncated = true
        }
      }

      if (ndjsonBatch) {
        await this.writeNdjsonLine(job, ndjsonBatch)
      }
      job.updatedAt = nowIso()
    }
  }

  private async runWorker(job: InternalBatchJob): Promise<void> {
    const lastYieldAt = { value: performance.now() }
    const readBuf = Buffer.allocUnsafe(READ_SLICE_BYTES)

    try {
      await this.scheduler.track(TaskPriority.BACKGROUND, 'Batch Scan', async () => {
        while (!job.aborted) {
          if (job.bytesScanned < job.bytesUploaded) {
            const available = job.bytesUploaded - job.bytesScanned
            const toRead = Math.min(READ_SLICE_BYTES, available)

            const fh = await open(job.inputPath, 'r')
            let bytesRead = 0
            try {
              const res = await fh.read(readBuf, 0, toRead, job.bytesScanned)
              bytesRead = res.bytesRead
            } finally {
              await fh.close()
            }

            if (bytesRead <= 0) {
              await this.waitForMoreData(job)
              continue
            }

            const slice = readBuf.subarray(0, bytesRead)
            const rows = job.parser.pushBuffer(slice)
            if (rows.length > 0) {
              await this.scoreAndRecordRows(job, rows, lastYieldAt)
              if (job.aborted) return
            }

            job.bytesScanned += bytesRead
            job.updatedAt = nowIso()
            if (!job.preemptedBy) {
              job.detail = job.uploadComplete
                ? `Scanning queries (${job.totalRows.toLocaleString('en-US')} rows scored)…`
                : `Streaming upload & scanning in parallel (${job.totalRows.toLocaleString('en-US')} rows scored)…`
            }
            continue
          }

          if (job.uploadComplete) {
            // Flush final buffered record from parser
            job.stage = 'finalizing'
            job.detail = 'Finalizing scan summary & export archive…'
            job.updatedAt = nowIso()

            const tailRows = job.parser.flush()
            if (tailRows.length > 0) {
              await this.scoreAndRecordRows(job, tailRows, lastYieldAt)
              if (job.aborted) return
            }

            if (job.totalRows === 0) {
              await this.failJob(job, 'No non-empty queries were found in the uploaded CSV file.')
              return
            }

            await this.closeResultsStream(job)
            // Free input CSV immediately once all bytes are scanned
            try {
              if (existsSync(job.inputPath)) rmSync(job.inputPath, { force: true })
            } catch {
              // ignore
            }

            const total = job.totalRows
            const normal = total - job.suspicious
            const by_type = [...job.byTypeMap.entries()]
              .sort((a, b) => b[1] - a[1])
              .map(([type, count]) => ({ type, count }))
            const top_ips = [...job.byIpMap.entries()]
              .sort((a, b) => b[1].count - a[1].count)
              .slice(0, 10)
              .map(([ip, info]) => ({ ip, count: info.count, country: info.country }))
            const by_domain = [...job.byDomainMap.entries()]
              .sort((a, b) => b[1] - a[1])
              .slice(0, 10)
              .map(([domain, count]) => ({ domain, count }))

            job.summary = {
              total,
              suspicious: job.suspicious,
              normal,
              attack_rate: total > 0 ? Number(((100 * job.suspicious) / total).toFixed(2)) : 0,
              peak_risk: Number(job.peakRisk.toFixed(2)),
              avg_risk: total > 0 ? Number((job.riskSum / total).toFixed(2)) : 0,
              skipped_rows: job.parser.skippedRows,
              mode: job.parser.getMode(),
              detected_columns: job.parser.getDetectedColumns(),
              by_type,
              top_ips,
              by_domain,
              evaluation: buildIncrementalEvaluation(job.confusion, job.labeledCount),
              warnings: job.parser.getWarnings(),
            }
            job.scannedAt = nowIso()
            job.durationMs = Math.max(1, Math.round(performance.now() - job.startedMs))
            job.status = 'completed'
            job.stage = 'completed'
            job.preemptedBy = null
            job.detail = `Completed scanning ${total.toLocaleString('en-US')} queries.`
            job.updatedAt = nowIso()
            return
          }

          await this.waitForMoreData(job)
        }
      })
    } catch (err) {
      if (!job.aborted) {
        const message = err instanceof Error ? err.message : 'Batch scan failed while processing CSV.'
        await this.failJob(job, message)
      }
    } finally {
      job.workerRunning = false
    }
  }
}
