import { randomUUID } from 'node:crypto'
import { createReadStream, existsSync, statSync, unlinkSync } from 'node:fs'
import { basename } from 'node:path'
import { performance } from 'node:perf_hooks'
import {
  ALGORITHMS,
  CSV_LABELS,
  FEATURES,
  MAX_QUERY,
  fingerprint,
  mulberry32,
  nowIso,
  splitRows,
  vectorizeQuery,
  type DatasetRow,
  type ForestPortableModel,
  type LinearPortableModel,
  type PortableModel,
  type TreeNode,
} from './ml.ts'
import { defaultScheduler, TaskPriority, type PriorityTaskScheduler } from './priorityScheduler.ts'
import type { MemoryStore, ModelRunMeta, PortableRun } from './store.ts'

export type TrainingStage = 'queued' | 'parsing' | 'splitting' | 'vectorizing' | 'training' | 'finalizing'

export const TRAINING_STAGE_ORDER: TrainingStage[] = [
  'parsing',
  'splitting',
  'vectorizing',
  'training',
  'finalizing',
]

export const TRAINING_STAGE_LABELS: Record<TrainingStage, string> = {
  queued: 'Waiting in training queue',
  parsing: 'Reading & validating CSV',
  splitting: 'Splitting train & holdout sets',
  vectorizing: 'Extracting character n-gram features',
  training: 'Training detector model',
  finalizing: 'Finalizing & saving model',
}

export interface TrainingJobView {
  id: string
  mode: 'server' | 'browser'
  name: string
  algorithm: string
  file: string
  percent: number
  strategy: string
  seed: number
  created: string
  updated: string
  status: 'queued' | 'running' | 'completed' | 'failed'
  stage: TrainingStage
  stage_label: string
  progress: number
  detail: string
  total_rows: number
  sampled_rows: number
  rows_parsed: number
  training_rows: number
  holdout_rows: number
  failed_stage?: TrainingStage
  failed_stage_label?: string
  error?: string
  run?: ModelRunMeta
  run_id?: string
  has_result?: boolean
}

interface InternalTrainingJob extends TrainingJobView {
  aborted: boolean
  tempPath: string
  portable?: PortableRun
  createdMs: number
  storeRef?: MemoryStore
}

// Memory-safe cap for in-RAM training vectors while still reading & validating unlimited CSV rows
export const MAX_IN_MEMORY_ROWS = 180_000
const MAX_FIELD_LENGTH = Math.max(MAX_QUERY * 4, 65_536)
const MAX_CSV_COLUMNS = 128
const MAX_JOBS_KEPT = 40
const JOB_RETENTION_MS = 60 * 60 * 1000
const DEFAULT_MAX_CONCURRENT_JOBS = 2
const DEFAULT_MAX_PENDING_JOBS = 10

const yieldLoop = (): Promise<void> => new Promise((resolve) => setImmediate(resolve))

function safeUnlink(filePath: string): void {
  if (!filePath) return
  try {
    if (existsSync(filePath)) unlinkSync(filePath)
  } catch {
    // Best-effort cleanup
  }
}

export interface StreamCsvOptions {
  maxInMemoryRows?: number
  seed?: number
  isAborted?: () => boolean
  yieldSlice?: () => Promise<void>
  onProgress?: (info: { bytesRead: number; totalBytes: number; totalRows: number }) => void
}

export interface StreamCsvResult {
  rows: DatasetRow[]
  totalRows: number
  sampled: boolean
}

/**
 * Streams an RFC-4180 UTF-8 CSV from disk in 64 KiB chunks with zero file-size or row-count cap.
 * Automatically uses deterministic reservoir sampling if total rows exceed maxInMemoryRows
 * so multi-million-row datasets never exhaust Node.js memory.
 */
export async function streamCsvFile(filePath: string, options: StreamCsvOptions = {}): Promise<StreamCsvResult> {
  const maxRows = options.maxInMemoryRows ?? MAX_IN_MEMORY_ROWS
  const rand = mulberry32(options.seed ?? 42)
  const totalBytes = Math.max(1, statSync(filePath).size)

  let headerParsed = false
  let queryIdx = -1
  let labelIdx = -1

  let row: string[] = []
  let field = ''
  let inQuotes = false
  let prevWasQuote = false
  let skipNextLf = false
  let firstChunk = true

  let bytesRead = 0
  let rowNumber = 0
  let totalRows = 0
  let sampled = false
  const rows: DatasetRow[] = []

  const commitRecord = (rec: string[]) => {
    if (rec.length === 1 && rec[0] === '') return
    rowNumber += 1

    if (!headerParsed) {
      headerParsed = true
      const header = rec.map((col) => col.trim().toLowerCase())
      queryIdx = header.findIndex((col) => col === 'query' || col === 'text' || col === 'payload')
      labelIdx = header.findIndex((col) => col === 'label' || col === 'class' || col === 'target')
      if (queryIdx < 0 || labelIdx < 0) {
        throw new Error('CSV needs Query and Label columns.')
      }
      return
    }

    const value = (rec[queryIdx] ?? '').trim()
    const category = (rec[labelIdx] ?? '').trim().toLowerCase()
    if (!value || value.length > MAX_QUERY || !Object.hasOwn(CSV_LABELS, category)) {
      throw new Error(
        `CSV row ${rowNumber}: expected a nonempty query of at most ${MAX_QUERY} characters and a binary label.`,
      )
    }

    const label = CSV_LABELS[category]
    totalRows += 1

    if (rows.length < maxRows) {
      rows.push([value, label])
    } else {
      sampled = true
      // Reservoir sampling keeps memory bounded while giving every row equal inclusion probability
      const replaceAt = Math.floor(rand() * totalRows)
      if (replaceAt < maxRows) {
        rows[replaceAt] = [value, label]
      }
    }
  }

  const stream = createReadStream(filePath, { encoding: 'utf8', highWaterMark: 64 * 1024 })
  let lastReportedBytes = 0
  let rowsSinceYield = 0

  try {
    for await (const rawChunk of stream) {
      if (options.isAborted?.()) {
        stream.destroy()
        throw new Error('Training canceled by user.')
      }
      let chunk = rawChunk as string
      bytesRead += Buffer.byteLength(chunk, 'utf8')
      if (firstChunk) {
        firstChunk = false
        if (chunk.charCodeAt(0) === 0xfeff) chunk = chunk.slice(1)
      }

      const len = chunk.length
      for (let i = 0; i < len; i++) {
        const ch = chunk[i]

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
          // fall through to process ch outside quotes
        }

        if (inQuotes) {
          if (ch === '"') {
            prevWasQuote = true
          } else {
            field += ch
            if (field.length > MAX_FIELD_LENGTH) {
              throw new Error(`CSV field exceeds maximum safe length of ${MAX_FIELD_LENGTH} characters.`)
            }
          }
        } else if (ch === '"') {
          if (field.length > 0) {
            throw new Error('Could not read the UTF-8 CSV file (unexpected quote inside field).')
          }
          inQuotes = true
        } else if (ch === ',') {
          row.push(field)
          if (row.length >= MAX_CSV_COLUMNS) {
            throw new Error(`CSV row exceeds maximum safe column count (${MAX_CSV_COLUMNS}).`)
          }
          field = ''
        } else if (ch === '\r' || ch === '\n') {
          row.push(field)
          field = ''
          commitRecord(row)
          row = []
          rowsSinceYield += 1
          if (ch === '\r') skipNextLf = true
        } else {
          field += ch
          if (field.length > MAX_FIELD_LENGTH) {
            throw new Error(`CSV field exceeds maximum safe length of ${MAX_FIELD_LENGTH} characters.`)
          }
        }
      }

      if (bytesRead - lastReportedBytes >= 256 * 1024 || rowsSinceYield >= 2000) {
        lastReportedBytes = bytesRead
        rowsSinceYield = 0
        options.onProgress?.({ bytesRead: Math.min(bytesRead, totalBytes), totalBytes, totalRows })
        await (options.yieldSlice ? options.yieldSlice() : yieldLoop())
      } else {
        await (options.yieldSlice ? options.yieldSlice() : yieldLoop())
      }
    }
  } finally {
    stream.destroy()
  }

  if (prevWasQuote) {
    prevWasQuote = false
    inQuotes = false
  }
  if (inQuotes) {
    throw new Error('Could not read the UTF-8 CSV file (unclosed quoted field).')
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field)
    commitRecord(row)
  }

  if (!headerParsed || totalRows === 0) {
    throw new Error('CSV has no records.')
  }

  options.onProgress?.({ bytesRead: totalBytes, totalBytes, totalRows })
  return { rows, totalRows, sampled }
}

async function vectorizeRowsAsync(
  rows: DatasetRow[],
  isAborted: () => boolean,
  yieldSlice: () => Promise<void>,
  onProgress: (done: number, total: number) => void,
): Promise<Map<number, number>[]> {
  const total = rows.length
  const vectors = new Array<Map<number, number>>(total)
  const batchSize = 500
  for (let i = 0; i < total; i++) {
    vectors[i] = vectorizeQuery(rows[i][0])
    if ((i + 1) % batchSize === 0 || i + 1 === total) {
      if (isAborted()) throw new Error('Training canceled by user.')
      onProgress(i + 1, total)
      await yieldSlice()
    }
  }
  return vectors
}

async function trainLinearAsync(
  kind: 'logistic' | 'svm',
  vectors: Map<number, number>[],
  labels: (0 | 1)[],
  isAborted: () => boolean,
  yieldSlice: () => Promise<void>,
  onEpoch: (epoch: number, totalEpochs: number) => void,
): Promise<LinearPortableModel> {
  const coef = new Float64Array(FEATURES)
  let bias = 0
  const n = vectors.length
  let posCount = 0
  for (const y of labels) if (y === 1) posCount++
  const negCount = n - posCount
  const wPos = n / (2 * posCount)
  const wNeg = n / (2 * negCount)

  const epochs = Math.min(25, Math.max(6, Math.floor(40000 / Math.max(1, n))))
  const lambda = kind === 'logistic' ? 0.0005 : 0.0008
  const rand = mulberry32(42)
  const order = Array.from({ length: n }, (_, i) => i)

  for (let epoch = 0; epoch < epochs; epoch++) {
    if (isAborted()) throw new Error('Training canceled by user.')
    for (let i = order.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      const tmp = order[i]
      order[i] = order[j]
      order[j] = tmp
    }
    const lr = 0.6 / (1 + 0.15 * epoch)
    for (let stepIdx = 0; stepIdx < order.length; stepIdx++) {
      const idx = order[stepIdx]
      const vec = vectors[idx]
      const y = labels[idx]
      const sampleWeight = y === 1 ? wPos : wNeg
      let margin = bias
      for (const [f, v] of vec.entries()) margin += coef[f] * v

      if (kind === 'logistic') {
        const prob = 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, margin))))
        const err = (y - prob) * sampleWeight
        bias += lr * err * 0.25
        for (const [f, v] of vec.entries()) {
          coef[f] += lr * (err * v - lambda * coef[f])
        }
      } else {
        const signedY = y === 1 ? 1 : -1
        if (signedY * margin < 1) {
          const step = lr * signedY * sampleWeight
          bias += step * 0.25
          for (const [f, v] of vec.entries()) {
            coef[f] += step * v - lr * lambda * coef[f]
          }
        } else {
          for (const [f] of vec.entries()) {
            coef[f] *= 1 - lr * lambda
          }
        }
      }

      if (stepIdx > 0 && stepIdx % 1000 === 0) {
        if (isAborted()) throw new Error('Training canceled by user.')
        await yieldSlice()
      }
    }
    onEpoch(epoch + 1, epochs)
    await yieldSlice()
  }

  return {
    kind,
    version: 1,
    coef: Array.from(coef, (v) => Math.round(v * 1e8) / 1e8),
    bias: Math.round(bias * 1e8) / 1e8,
  }
}

async function trainBayesAsync(
  vectors: Map<number, number>[],
  labels: (0 | 1)[],
  isAborted: () => boolean,
  yieldSlice: () => Promise<void>,
  onProgress: (done: number, total: number) => void,
): Promise<LinearPortableModel> {
  const sumPos = new Float64Array(FEATURES).fill(1)
  const sumNeg = new Float64Array(FEATURES).fill(1)
  let totalPos = FEATURES
  let totalNeg = FEATURES

  for (let i = 0; i < vectors.length; i++) {
    const isPos = labels[i] === 1
    const target = isPos ? sumPos : sumNeg
    for (const [f, v] of vectors[i].entries()) {
      target[f] += v
      if (isPos) totalPos += v
      else totalNeg += v
    }
    if ((i + 1) % 1500 === 0 || i + 1 === vectors.length) {
      if (isAborted()) throw new Error('Training canceled by user.')
      onProgress(i + 1, vectors.length)
      await yieldSlice()
    }
  }

  const coef = new Array<number>(FEATURES)
  for (let f = 0; f < FEATURES; f++) {
    const logPos = Math.log(sumPos[f] / totalPos)
    const logNeg = Math.log(sumNeg[f] / totalNeg)
    coef[f] = Math.round((logPos - logNeg) * 1e8) / 1e8
  }
  return { kind: 'bayes', version: 1, coef, bias: 0 }
}

async function trainForestAsync(
  vectors: Map<number, number>[],
  labels: (0 | 1)[],
  isAborted: () => boolean,
  yieldSlice: () => Promise<void>,
  onTree: (tree: number, totalTrees: number) => void,
): Promise<ForestPortableModel> {
  const rand = mulberry32(42)
  const n = vectors.length
  const numTrees = 24
  const maxDepth = 6
  const maxFeatures = 48
  const bootstrapSize = Math.min(n, 25_000)
  const trees: TreeNode[][] = []

  const buildNode = (indices: number[], depth: number, nodes: TreeNode[]): number => {
    let pos = 0
    for (const i of indices) if (labels[i] === 1) pos++
    const prob = indices.length > 0 ? pos / indices.length : 0.5

    if (depth >= maxDepth || indices.length < 4 || pos === 0 || pos === indices.length) {
      const leafIdx = nodes.length
      nodes.push([Math.round(prob * 1e6) / 1e6])
      return leafIdx
    }

    const activeFeatures = new Set<number>()
    const sampleSize = Math.min(indices.length, 32)
    for (let s = 0; s < sampleSize; s++) {
      const v = vectors[indices[Math.floor(rand() * indices.length)]]
      for (const f of v.keys()) activeFeatures.add(f)
    }
    const candidates = Array.from(activeFeatures)
    for (let i = candidates.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      const tmp = candidates[i]
      candidates[i] = candidates[j]
      candidates[j] = tmp
    }
    const tried = candidates.slice(0, maxFeatures)

    let bestFeature = -1
    let bestThreshold = 0
    let bestGini = Infinity

    for (const f of tried) {
      let leftPos = 0
      let leftTot = 0
      let rightPos = 0
      let rightTot = 0
      const thresh = 0.0001
      for (const idx of indices) {
        const val = vectors[idx].get(f) ?? 0
        if (val <= thresh) {
          leftTot++
          if (labels[idx] === 1) leftPos++
        } else {
          rightTot++
          if (labels[idx] === 1) rightPos++
        }
      }
      if (leftTot < 2 || rightTot < 2) continue
      const pL = leftPos / leftTot
      const pR = rightPos / rightTot
      const gini =
        (leftTot * (1 - pL * pL - (1 - pL) * (1 - pL)) + rightTot * (1 - pR * pR - (1 - pR) * (1 - pR))) /
        indices.length
      if (gini < bestGini) {
        bestGini = gini
        bestFeature = f
        bestThreshold = thresh
      }
    }

    if (bestFeature === -1) {
      const leafIdx = nodes.length
      nodes.push([Math.round(prob * 1e6) / 1e6])
      return leafIdx
    }

    const bestLeft: number[] = []
    const bestRight: number[] = []
    for (const idx of indices) {
      if ((vectors[idx].get(bestFeature) ?? 0) <= bestThreshold) bestLeft.push(idx)
      else bestRight.push(idx)
    }

    const myIdx = nodes.length
    nodes.push([bestFeature, bestThreshold, 0, 0])
    const leftChild = buildNode(bestLeft, depth + 1, nodes)
    const rightChild = buildNode(bestRight, depth + 1, nodes)
    nodes[myIdx] = [bestFeature, bestThreshold, leftChild, rightChild]
    return myIdx
  }

  for (let t = 0; t < numTrees; t++) {
    if (isAborted()) throw new Error('Training canceled by user.')
    const sample: number[] = []
    for (let i = 0; i < bootstrapSize; i++) sample.push(Math.floor(rand() * n))
    const nodes: TreeNode[] = []
    buildNode(sample, 0, nodes)
    trees.push(nodes)
    onTree(t + 1, numTrees)
    await yieldSlice()
  }

  return { kind: 'forest', version: 1, trees }
}

export interface StartTrainingJobParams {
  mode: 'server' | 'browser'
  name: string
  algorithm: string
  file: string
  tempPath: string
  percent: number
  strategy: string
  seed: number
}

export interface TrainingJobManagerOptions {
  maxConcurrent?: number
  maxPending?: number
  scheduler?: PriorityTaskScheduler
}

export class TrainingJobManager {
  private jobs = new Map<string, InternalTrainingJob>()
  private pendingQueue: string[] = []
  private activeCount = 0
  private readonly maxConcurrent: number
  private readonly maxPending: number
  private readonly scheduler: PriorityTaskScheduler

  constructor(options: TrainingJobManagerOptions = {}) {
    this.maxConcurrent = Math.max(1, Math.trunc(options.maxConcurrent ?? DEFAULT_MAX_CONCURRENT_JOBS))
    this.maxPending = Math.max(0, Math.trunc(options.maxPending ?? DEFAULT_MAX_PENDING_JOBS))
    this.scheduler = options.scheduler ?? defaultScheduler
  }

  private toView(job: InternalTrainingJob): TrainingJobView {
    const { aborted: _a, tempPath: _t, portable, createdMs: _c, storeRef: _s, ...view } = job
    return {
      ...view,
      rows_parsed: job.total_rows,
      run_id: job.run?.id ?? job.run_id,
      has_result: Boolean(portable),
    }
  }

  private prune(): void {
    const now = Date.now()
    for (const [id, job] of this.jobs.entries()) {
      if (job.status !== 'running' && job.status !== 'queued' && now - job.createdMs > JOB_RETENTION_MS) {
        this.jobs.delete(id)
      }
    }
    while (this.jobs.size > MAX_JOBS_KEPT) {
      const oldest = Array.from(this.jobs.values()).find((j) => j.status !== 'running' && j.status !== 'queued')
      if (!oldest) break
      this.jobs.delete(oldest.id)
    }
  }

  private pumpQueue(): void {
    while (this.activeCount < this.maxConcurrent && this.pendingQueue.length > 0) {
      const nextId = this.pendingQueue.shift()!
      const job = this.jobs.get(nextId)
      if (!job || job.aborted || !job.storeRef) continue
      const store = job.storeRef
      job.status = 'running'
      this.setStage(job, 'parsing', 4, 'Opening uploaded CSV stream…')
      this.activeCount += 1
      void this.runPipeline(store, job)
    }
  }

  listJobs(mode: 'server' | 'browser'): TrainingJobView[] {
    this.prune()
    return Array.from(this.jobs.values())
      .filter((job) => job.mode === mode)
      .sort((a, b) => b.createdMs - a.createdMs)
      .map((job) => this.toView(job))
  }

  getJob(id: string): TrainingJobView | null {
    const job = this.jobs.get(id)
    return job ? this.toView(job) : null
  }

  takeBrowserResult(id: string): PortableRun | null {
    const job = this.jobs.get(id)
    if (!job || job.mode !== 'browser' || job.status !== 'completed' || !job.portable) {
      return null
    }
    const result = job.portable
    this.jobs.delete(id)
    return result
  }

  deleteJob(id: string): boolean {
    const job = this.jobs.get(id)
    if (!job) return false
    job.aborted = true
    const qIdx = this.pendingQueue.indexOf(id)
    if (qIdx >= 0) {
      this.pendingQueue.splice(qIdx, 1)
    }
    safeUnlink(job.tempPath)
    this.jobs.delete(id)
    this.pumpQueue()
    return true
  }

  cancelAll(): void {
    this.pendingQueue = []
    for (const job of this.jobs.values()) {
      job.aborted = true
      safeUnlink(job.tempPath)
    }
    this.jobs.clear()
  }

  startJob(store: MemoryStore, params: StartTrainingJobParams): TrainingJobView {
    this.prune()
    if (this.activeCount >= this.maxConcurrent && this.pendingQueue.length >= this.maxPending) {
      throw new Error(
        `Training queue is full (${this.maxConcurrent} running, ${this.maxPending} queued). Wait for an active training job to finish or delete one first.`,
      )
    }
    const id = randomUUID().replace(/-/g, '')
    const now = nowIso()
    const willQueue = this.activeCount >= this.maxConcurrent
    const job: InternalTrainingJob = {
      id,
      mode: params.mode,
      name: params.name,
      algorithm: params.algorithm,
      file: basename(params.file || 'dataset.csv'),
      percent: params.percent,
      strategy: params.strategy,
      seed: params.seed,
      created: now,
      updated: now,
      status: willQueue ? 'queued' : 'running',
      stage: willQueue ? 'queued' : 'parsing',
      stage_label: willQueue ? TRAINING_STAGE_LABELS.queued : TRAINING_STAGE_LABELS.parsing,
      progress: willQueue ? 2 : 4,
      detail: willQueue
        ? `Queued (#${this.pendingQueue.length + 1} waiting for an available training slot)…`
        : 'Opening uploaded CSV stream…',
      total_rows: 0,
      sampled_rows: 0,
      rows_parsed: 0,
      training_rows: 0,
      holdout_rows: 0,
      aborted: false,
      tempPath: params.tempPath,
      createdMs: Date.now(),
      storeRef: store,
    }
    this.jobs.set(id, job)
    if (willQueue) {
      this.pendingQueue.push(id)
    } else {
      this.activeCount += 1
      void this.runPipeline(store, job)
    }
    return this.toView(job)
  }

  private setStage(job: InternalTrainingJob, stage: TrainingStage, progress: number, detail: string): void {
    job.stage = stage
    job.stage_label = TRAINING_STAGE_LABELS[stage]
    job.progress = Math.max(0, Math.min(100, Math.round(progress)))
    job.detail = detail
    job.updated = nowIso()
  }

  private async runPipeline(store: MemoryStore, job: InternalTrainingJob): Promise<void> {
    return this.scheduler.track(TaskPriority.LOW, 'Model Training', () => this.runPipelineInner(store, job))
  }

  private async runPipelineInner(store: MemoryStore, job: InternalTrainingJob): Promise<void> {
    const isAborted = () => job.aborted || !this.jobs.has(job.id)
    const lastYieldAt = { value: performance.now() }
    let detailBeforePause: string | null = null
    const yieldSlice = (): Promise<void> =>
      this.scheduler.checkpoint(TaskPriority.LOW, {
        sliceMs: 8,
        lastYieldAt,
        isAborted,
        onPause: (blocker) => {
          if (job.status === 'running' && detailBeforePause === null) {
            detailBeforePause = job.detail
            job.detail = `Paused while prioritizing ${blocker}…`
            job.updated = nowIso()
          }
        },
        onResume: () => {
          if (job.status === 'running' && detailBeforePause !== null) {
            job.detail = detailBeforePause
            detailBeforePause = null
            job.updated = nowIso()
          }
        },
      })

    try {
      if (!Object.hasOwn(ALGORITHMS, job.algorithm)) {
        throw new Error('Choose a supported detector algorithm.')
      }

      // Yield immediately if a higher-priority task (Query Scan, Alert, Backup, Export) is already active
      await yieldSlice()
      if (isAborted()) return

      // Stage 1: Streaming CSV parse
      this.setStage(job, 'parsing', 6, 'Streaming CSV records from disk…')
      const parsed = await streamCsvFile(job.tempPath, {
        seed: job.seed,
        isAborted,
        yieldSlice,
        onProgress: ({ bytesRead, totalBytes, totalRows }) => {
          const frac = totalBytes > 0 ? bytesRead / totalBytes : 0
          job.total_rows = totalRows
          this.setStage(
            job,
            'parsing',
            6 + frac * 22,
            `Parsed ${totalRows.toLocaleString('en-US')} rows (${Math.round(frac * 100)}% of file)`,
          )
        },
      })
      if (isAborted()) return
      job.total_rows = parsed.totalRows
      job.sampled_rows = parsed.rows.length

      // Stage 2: Splitting train & holdout sets
      this.setStage(
        job,
        'splitting',
        30,
        parsed.sampled
          ? `Splitting ${parsed.rows.length.toLocaleString('en-US')} sampled rows (from ${parsed.totalRows.toLocaleString('en-US')} total)…`
          : `Splitting ${parsed.rows.length.toLocaleString('en-US')} rows (${job.percent}% train)…`,
      )
      await yieldSlice()
      const [training, remaining] = splitRows(parsed.rows, job.percent, job.strategy, job.seed)
      const labels = training.map((r) => r[1])
      if (!labels.includes(0) || !labels.includes(1)) {
        throw new Error('The training selection must include both normal (0) and suspicious (1) rows.')
      }

      const hashes = new Set<string>()
      for (let i = 0; i < training.length; i++) {
        hashes.add(fingerprint(training[i][0]))
        if ((i + 1) % 2500 === 0) {
          if (isAborted()) return
          await yieldSlice()
        }
      }
      const holdout: DatasetRow[] = []
      for (let i = 0; i < remaining.length; i++) {
        if (!hashes.has(fingerprint(remaining[i][0]))) {
          holdout.push(remaining[i])
        }
        if ((i + 1) % 2500 === 0) {
          if (isAborted()) return
          await yieldSlice()
        }
      }
      if (isAborted()) return

      // Stage 3: Vectorizing
      this.setStage(job, 'vectorizing', 36, `Extracting n-gram features for ${training.length.toLocaleString('en-US')} rows…`)
      const vectors = await vectorizeRowsAsync(training, isAborted, yieldSlice, (done, total) => {
        const frac = total > 0 ? done / total : 1
        this.setStage(
          job,
          'vectorizing',
          36 + frac * 24,
          `Vectorized ${done.toLocaleString('en-US')} / ${total.toLocaleString('en-US')} queries`,
        )
      })
      if (isAborted()) return

      // Stage 4: Training detector
      this.setStage(job, 'training', 62, `Fitting ${ALGORITHMS[job.algorithm as keyof typeof ALGORITHMS].name}…`)
      let model: PortableModel
      if (job.algorithm === 'forest') {
        model = await trainForestAsync(vectors, labels, isAborted, yieldSlice, (tree, totalTrees) => {
          this.setStage(job, 'training', 62 + (tree / totalTrees) * 30, `Built decision tree ${tree} of ${totalTrees}`)
        })
      } else if (job.algorithm === 'bayes') {
        model = await trainBayesAsync(vectors, labels, isAborted, yieldSlice, (done, total) => {
          this.setStage(
            job,
            'training',
            62 + (done / Math.max(1, total)) * 30,
            `Scored ${done.toLocaleString('en-US')} / ${total.toLocaleString('en-US')} rows`,
          )
        })
      } else {
        model = await trainLinearAsync(
          job.algorithm as 'logistic' | 'svm',
          vectors,
          labels,
          isAborted,
          yieldSlice,
          (epoch, totalEpochs) => {
            this.setStage(job, 'training', 62 + (epoch / totalEpochs) * 30, `Completed training epoch ${epoch} of ${totalEpochs}`)
          },
        )
      }
      if (isAborted()) return

      // Stage 5: Finalizing
      this.setStage(job, 'finalizing', 95, 'Saving trained detector & holdout split…')
      await yieldSlice()

      // Cap persisted holdout rows to keep snapshot/IndexedDB serialization snappy on multi-million-row CSVs
      const persistedHoldout = holdout.slice(0, 50_000)
      const persistedFingerprints = Array.from(hashes).sort()

      const run: ModelRunMeta = {
        id: job.id,
        name: job.name,
        algorithm: job.algorithm,
        created: nowIso(),
        file: job.file,
        percent: job.percent,
        strategy: job.strategy,
        seed: job.seed,
        training_rows: training.length,
        holdout_rows: persistedHoldout.length,
        overlap: remaining.length - holdout.length,
        tests: [],
      }
      job.training_rows = run.training_rows
      job.holdout_rows = run.holdout_rows
      job.run_id = run.id
      const portable: PortableRun = {
        run,
        model,
        holdout: persistedHoldout,
        fingerprints: persistedFingerprints,
      }

      if (job.mode === 'server') {
        store.saveModelRun(run, {
          model: portable.model,
          holdout: portable.holdout,
          fingerprints: portable.fingerprints,
        })
        job.run = run
        job.status = 'completed'
        this.setStage(job, 'finalizing', 100, 'Model saved and ready to activate.')
        // Server runs are immediately persisted in store.modelRuns(); prune finished job after short grace window
        setTimeout(() => {
          const current = this.jobs.get(job.id)
          if (current && current.status === 'completed') {
            this.jobs.delete(job.id)
          }
        }, 15_000).unref?.()
      } else {
        job.run = run
        job.portable = portable
        job.status = 'completed'
        this.setStage(job, 'finalizing', 100, 'Model ready — syncing to browser storage…')
      }
    } catch (err) {
      if (isAborted()) return
      const failedStage = job.stage
      job.status = 'failed'
      job.failed_stage = failedStage
      job.failed_stage_label = TRAINING_STAGE_LABELS[failedStage]
      job.error = err instanceof Error ? err.message : 'Training failed due to an unexpected error.'
      job.detail = `Failed during ${TRAINING_STAGE_LABELS[failedStage]}`
      job.updated = nowIso()
    } finally {
      safeUnlink(job.tempPath)
      job.storeRef = undefined
      this.activeCount = Math.max(0, this.activeCount - 1)
      this.pumpQueue()
    }
  }
}
