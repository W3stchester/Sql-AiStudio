import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  detectWithDefault,
  evaluatePredictions,
  scoreQueries as scoreQueriesJs,
  type DatasetRow,
  type DetectionResult,
  type EvaluationMetrics,
  type PortableModel,
} from './ml.ts'

export interface PythonEngineInfo {
  engine: 'python' | 'js-fallback'
  python_version: string | null
  backend: string
  sklearn_available: boolean
  sklearn_version?: string | null
  attack_type_method?: string
  pid?: number
}

export interface TokenContribution {
  token: string
  weight: number
  direction: 'suspicious' | 'benign'
}

export interface QueryExplanation {
  method: string
  note: string
  attack_type_method: string
  normalized_query: string
  normalization_changed: boolean
  obfuscation_flags: string[]
  matched_rules: string[]
  contributions: TokenContribution[]
}

interface PendingRequest {
  resolve: (value: Record<string, unknown>) => void
  reject: (err: Error) => void
  timer: ReturnType<typeof setTimeout>
}

export interface PythonTrainingProgress {
  phase: 'vectorizing' | 'training'
  done: number
  total: number
  detail: string
}

export interface PythonTrainingOptions {
  baseDir?: string
  pythonBin?: string
  algorithm: string
  rows: DatasetRow[]
  onProgress?: (progress: PythonTrainingProgress) => void
  isAborted?: () => boolean
}

export class PythonMlBridge {
  readonly baseDir: string
  readonly pythonBin: string
  private readonly enginePath: string
  private child: ChildProcessWithoutNullStreams | null = null
  private stdoutBuffer = ''
  private stderrTail = ''
  private nextId = 1
  private pending = new Map<number, PendingRequest>()
  private stopped = false
  private unavailable = false
  private cachedInfo: PythonEngineInfo | null = null

  constructor(baseDir = process.cwd(), pythonBin = process.env.SQL_SNIFFER_PYTHON || 'python3') {
    this.baseDir = resolve(baseDir)
    this.pythonBin = pythonBin
    this.enginePath = resolve(this.baseDir, 'ml', 'engine.py')
  }

  isScriptAvailable(): boolean {
    return !this.unavailable && existsSync(this.enginePath)
  }

  private ensureWorker(): ChildProcessWithoutNullStreams {
    if (this.stopped) {
      throw new Error('Python ML bridge has been stopped.')
    }
    if (!existsSync(this.enginePath)) {
      throw new Error(`Python ML engine script not found at ${this.enginePath}`)
    }
    if (this.child && !this.child.killed && this.child.exitCode === null) {
      return this.child
    }

    const child = spawn(this.pythonBin, [this.enginePath, '--worker'], {
      cwd: this.baseDir,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PYTHONUNBUFFERED: '1' },
    })

    this.stdoutBuffer = ''
    this.stderrTail = ''

    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk: string) => {
      this.stdoutBuffer += chunk
      let nl = this.stdoutBuffer.indexOf('\n')
      while (nl >= 0) {
        const line = this.stdoutBuffer.slice(0, nl).trim()
        this.stdoutBuffer = this.stdoutBuffer.slice(nl + 1)
        if (line) {
          this.handleWorkerLine(line)
        }
        nl = this.stdoutBuffer.indexOf('\n')
      }
    })

    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (chunk: string) => {
      this.stderrTail = (this.stderrTail + chunk).slice(-2000)
    })

    child.on('error', (err) => {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        this.unavailable = true
      }
      this.rejectAllPending(new Error(`Python ML worker failed to start: ${err.message}`))
      if (this.child === child) this.child = null
    })

    child.on('close', (code) => {
      if (this.child === child) this.child = null
      const msg = this.stderrTail.trim() || `Python ML worker exited with code ${code ?? 'unknown'}`
      this.rejectAllPending(new Error(msg))
    })

    this.child = child
    return child
  }

  private handleWorkerLine(line: string): void {
    let parsed: Record<string, unknown>
    try {
      parsed = JSON.parse(line) as Record<string, unknown>
    } catch {
      return
    }
    const id = typeof parsed.id === 'number' ? parsed.id : null
    if (id === null) return
    const entry = this.pending.get(id)
    if (!entry) return
    this.pending.delete(id)
    clearTimeout(entry.timer)
    if (parsed.ok) {
      entry.resolve(parsed)
    } else {
      entry.reject(new Error(typeof parsed.error === 'string' ? parsed.error : 'Python ML worker error.'))
    }
  }

  private rejectAllPending(err: Error): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer)
      this.pending.delete(id)
      entry.reject(err)
    }
  }

  private callWorker(payload: Record<string, unknown>, timeoutMs = 30_000): Promise<Record<string, unknown>> {
    const child = this.ensureWorker()
    const id = this.nextId++
    return new Promise((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        rejectPromise(new Error(`Python ML request timed out after ${timeoutMs}ms.`))
      }, timeoutMs)

      this.pending.set(id, { resolve: resolvePromise, reject: rejectPromise, timer })
      try {
        child.stdin.write(JSON.stringify({ id, ...payload }) + '\n')
      } catch (err) {
        clearTimeout(timer)
        this.pending.delete(id)
        rejectPromise(err instanceof Error ? err : new Error('Failed to write to Python ML worker.'))
      }
    })
  }

  async info(): Promise<PythonEngineInfo> {
    if (this.cachedInfo) return this.cachedInfo
    if (!this.isScriptAvailable()) {
      return {
        engine: 'js-fallback',
        python_version: null,
        backend: 'typescript-fallback',
        sklearn_available: false,
      }
    }
    try {
      const res = await this.callWorker({ op: 'info' }, 10_000)
      const info: PythonEngineInfo = {
        engine: 'python',
        python_version: typeof res.python_version === 'string' ? res.python_version : null,
        backend: typeof res.backend === 'string' ? res.backend : 'python-stdlib',
        sklearn_available: Boolean(res.sklearn_available),
        sklearn_version: typeof res.sklearn_version === 'string' ? res.sklearn_version : null,
        attack_type_method: typeof res.attack_type_method === 'string' ? res.attack_type_method : 'post-detection-rule-tagging',
        pid: typeof res.pid === 'number' ? res.pid : undefined,
      }
      this.cachedInfo = info
      return info
    } catch {
      return {
        engine: 'js-fallback',
        python_version: null,
        backend: 'typescript-fallback',
        sklearn_available: false,
      }
    }
  }

  async detectDefault(query: string, baseDir = this.baseDir): Promise<DetectionResult> {
    if (!this.isScriptAvailable() || this.stopped) {
      return detectWithDefault(query, baseDir)
    }
    try {
      const res = await this.callWorker({ op: 'detect_default', query, base_dir: baseDir })
      return res.result as DetectionResult
    } catch {
      return detectWithDefault(query, baseDir)
    }
  }

  async detectDefaultBatch(queries: string[], baseDir = this.baseDir): Promise<DetectionResult[]> {
    if (queries.length === 0) return []
    if (!this.isScriptAvailable() || this.stopped) {
      return queries.map((q) => detectWithDefault(q, baseDir))
    }
    try {
      const res = await this.callWorker({ op: 'detect_default_batch', queries, base_dir: baseDir }, 60_000)
      return res.results as DetectionResult[]
    } catch {
      return queries.map((q) => detectWithDefault(q, baseDir))
    }
  }

  async explainQuery(query: string, topK = 8): Promise<QueryExplanation> {
    const clean = String(query ?? '')
    if (!this.isScriptAvailable() || this.stopped) {
      return {
        method: 'indicator-fallback',
        note: 'Python ML engine unavailable; showing basic query normalization only.',
        attack_type_method: 'post-detection-rule-tagging',
        normalized_query: clean.trim().toLowerCase(),
        normalization_changed: clean.trim().toLowerCase() !== clean,
        obfuscation_flags: [],
        matched_rules: [],
        contributions: [],
      }
    }
    try {
      const res = await this.callWorker({ op: 'explain', query: clean, top_k: topK }, 15_000)
      return res.explanation as QueryExplanation
    } catch {
      return {
        method: 'indicator-fallback',
        note: 'Explainability worker unavailable; fallback summary returned.',
        attack_type_method: 'post-detection-rule-tagging',
        normalized_query: clean.trim().toLowerCase(),
        normalization_changed: clean.trim().toLowerCase() !== clean,
        obfuscation_flags: [],
        matched_rules: [],
        contributions: [],
      }
    }
  }

  async runResearchBenchmark(): Promise<Record<string, unknown>> {
    const res = await this.callWorker({ op: 'research_benchmark' }, 180_000)
    return res.research as Record<string, unknown>
  }

  async scoreQueries(model: PortableModel, queries: string[]): Promise<number[]> {
    if (queries.length === 0) return []
    if (!this.isScriptAvailable() || this.stopped) {
      return scoreQueriesJs(model, queries)
    }
    try {
      const res = await this.callWorker({ op: 'score', model, queries }, 60_000)
      return res.probabilities as number[]
    } catch {
      return scoreQueriesJs(model, queries)
    }
  }

  async evaluate(rows: DatasetRow[], probabilities: number[]): Promise<EvaluationMetrics> {
    if (!this.isScriptAvailable() || this.stopped) {
      return evaluatePredictions(rows, probabilities)
    }
    try {
      const res = await this.callWorker({ op: 'evaluate', rows, probabilities }, 30_000)
      return res.metrics as EvaluationMetrics
    } catch {
      return evaluatePredictions(rows, probabilities)
    }
  }

  stop(): void {
    this.stopped = true
    this.rejectAllPending(new Error('Python ML bridge stopped.'))
    if (this.child) {
      try {
        this.child.stdin.end()
      } catch {
        // ignore
      }
      try {
        this.child.kill('SIGTERM')
      } catch {
        // ignore
      }
      this.child = null
    }
  }
}

export async function runPythonTrainingSubprocess(
  options: PythonTrainingOptions,
): Promise<{ model: PortableModel; backend: string }> {
  const baseDir = resolve(options.baseDir ?? process.cwd())
  const pythonBin = options.pythonBin ?? process.env.SQL_SNIFFER_PYTHON ?? 'python3'
  const enginePath = resolve(baseDir, 'ml', 'engine.py')

  if (!existsSync(enginePath)) {
    throw new Error(`Python ML engine script not found at ${enginePath}`)
  }

  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(pythonBin, [enginePath, '--train'], {
      cwd: baseDir,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PYTHONUNBUFFERED: '1' },
    })

    let stdoutBuf = ''
    let stderrTail = ''
    let settled = false
    let abortTimer: ReturnType<typeof setInterval> | null = null

    const cleanup = () => {
      if (abortTimer) {
        clearInterval(abortTimer)
        abortTimer = null
      }
    }

    const finishError = (err: Error) => {
      if (settled) return
      settled = true
      cleanup()
      rejectPromise(err)
    }

    const finishOk = (res: { model: PortableModel; backend: string }) => {
      if (settled) return
      settled = true
      cleanup()
      resolvePromise(res)
    }

    if (options.isAborted) {
      abortTimer = setInterval(() => {
        if (options.isAborted?.()) {
          try {
            child.kill('SIGTERM')
          } catch {
            // ignore
          }
          finishError(new Error('Training job cancelled.'))
        }
      }, 100)
    }

    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk: string) => {
      stdoutBuf += chunk
      let nl = stdoutBuf.indexOf('\n')
      while (nl >= 0) {
        const line = stdoutBuf.slice(0, nl).trim()
        stdoutBuf = stdoutBuf.slice(nl + 1)
        if (line) {
          try {
            const msg = JSON.parse(line) as Record<string, unknown>
            if (msg.type === 'progress' && options.onProgress) {
              options.onProgress({
                phase: msg.phase === 'vectorizing' ? 'vectorizing' : 'training',
                done: Number(msg.done) || 0,
                total: Math.max(1, Number(msg.total) || 1),
                detail: typeof msg.detail === 'string' ? msg.detail : 'Training model in Python…',
              })
            } else if (msg.type === 'result') {
              if (msg.ok && msg.model) {
                finishOk({
                  model: msg.model as PortableModel,
                  backend: typeof msg.backend === 'string' ? msg.backend : 'python',
                })
              } else {
                finishError(new Error(typeof msg.error === 'string' ? msg.error : 'Python model training failed.'))
              }
            }
          } catch {
            // ignore malformed progress lines
          }
        }
        nl = stdoutBuf.indexOf('\n')
      }
    })

    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (chunk: string) => {
      stderrTail = (stderrTail + chunk).slice(-2000)
    })

    child.on('error', (err) => {
      finishError(new Error(`Could not launch Python training process: ${err.message}`))
    })

    child.on('close', (code) => {
      if (!settled) {
        const msg = stderrTail.trim() || `Python training process exited with code ${code ?? 'unknown'}.`
        finishError(new Error(msg))
      }
    })

    child.stdin.write(JSON.stringify({ algorithm: options.algorithm, rows: options.rows }))
    child.stdin.end()
  })
}
