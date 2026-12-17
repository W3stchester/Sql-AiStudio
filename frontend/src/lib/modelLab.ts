import { getAuthHeaders } from './auth'

export interface Metrics {
  accuracy: number
  precision: number
  recall: number
  f1: number
  rows?: number
  confusion?: { tn: number; fp: number; fn: number; tp: number }
}

export interface TestResult extends Metrics {
  id: string
  created: string
  source: string
  excluded: number
}

export interface Run {
  id: string
  name: string
  algorithm: string
  created: string
  file: string
  percent: number
  strategy: string
  seed: number
  training_rows: number
  holdout_rows: number
  overlap: number
  tests: TestResult[]
}

export type TrainingStage =
  | 'uploading'
  | 'queued'
  | 'parsing'
  | 'splitting'
  | 'vectorizing'
  | 'training'
  | 'finalizing'
  | 'completed'
  | 'failed'

export interface TrainingJob {
  id: string
  name: string
  algorithm: string
  file: string
  percent: number
  strategy: string
  seed: number
  mode: 'server'
  status: 'queued' | 'running' | 'completed' | 'failed'
  stage: TrainingStage
  stage_label: string
  progress: number
  detail: string
  rows_parsed: number
  training_rows: number
  holdout_rows: number
  created: string
  updated: string
  error?: string
  failed_stage?: TrainingStage
  failed_stage_label?: string
  run_id?: string
}

export interface Catalog {
  mode: 'server'
  active: string
  limits: { mib: number | null; rows: number | null }
  algorithms: { id: string; name: string; description: string }[]
  defaults: { id: string; name: string; algorithm: string; description: string; benchmark: Metrics; benchmark_label: string }[]
  runs: Run[]
  jobs?: TrainingJob[]
}

export const defaultModel = 'default-logistic'

export async function apiRequest<T>(url: string, options?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    ...getAuthHeaders(),
    ...((options?.headers as Record<string, string> | undefined) ?? {}),
  }
  const response = await fetch(url, { credentials: 'include', cache: 'no-store', ...options, headers })
  const data = await response.json().catch(() => null)
  if (!response.ok) throw new Error(data?.error || `Request failed (${response.status}).`)
  return data as T
}

export function uploadTrainingJob(
  formData: FormData,
  onProgress: (pct: number) => void,
  extraHeaders?: Record<string, string>,
): { promise: Promise<{ job: TrainingJob }>; abort: () => void } {
  const xhr = new XMLHttpRequest()
  const promise = new Promise<{ job: TrainingJob }>((resolve, reject) => {
    xhr.open('POST', '/api/model-lab/train')
    xhr.withCredentials = true
    const authHeaders = getAuthHeaders()
    for (const [k, v] of Object.entries(authHeaders)) {
      xhr.setRequestHeader(k, v)
    }
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        xhr.setRequestHeader(k, v)
      }
    }
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && ev.total > 0) {
        onProgress(Math.min(100, Math.round((ev.loaded / ev.total) * 100)))
      }
    }
    xhr.onload = () => {
      let data: { job?: TrainingJob; error?: string } | null = null
      try {
        data = JSON.parse(xhr.responseText || 'null') as { job?: TrainingJob; error?: string } | null
      } catch {
        data = null
      }
      if (xhr.status >= 200 && xhr.status < 300 && data?.job) {
        resolve({ job: data.job })
      } else {
        reject(new Error(data?.error || `Upload failed (${xhr.status}).`))
      }
    }
    xhr.onerror = () => reject(new Error('Network error while uploading training CSV.'))
    xhr.onabort = () => reject(new Error('Upload cancelled by user.'))
    xhr.send(formData)
  })
  return { promise, abort: () => xhr.abort() }
}

export async function loadCatalog(signal?: AbortSignal): Promise<Catalog> {
  return apiRequest<Catalog>('/api/model-lab', { signal })
}
