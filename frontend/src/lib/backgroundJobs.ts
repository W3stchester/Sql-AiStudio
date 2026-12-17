import { useSyncExternalStore } from 'react'
import type { ActiveJobsSummary, BatchScanJob } from '../types'
import {
  cancelBatchScanJob,
  deleteBatchScanJob,
  finishBatchScanUpload,
  getActiveBatchJob,
  getActiveJobsSummary,
  getBatchJobStatus,
  initBatchScanJob,
  uploadBatchScanChunk,
} from './api'
import { uploadTrainingJob, type TrainingJob } from './modelLab'
import { toast } from './toastStore'

/** 2 MiB chunk size balances smooth upload progress, parallel scanning latency, and low HTTP overhead. */
const BATCH_CHUNK_BYTES = 2 * 1024 * 1024
const POLL_INTERVAL_MS = 320

export interface BatchManagerState {
  job: BatchScanJob | null
  uploading: boolean
  hydrating: boolean
  error: string | null
}

export interface TrainingUploadState {
  clientJobs: TrainingJob[]
}

export interface LogoutActivitySnapshot {
  hasAnyActive: boolean
  hasUploadingWork: boolean
  hasServerWork: boolean
  batchUploading: boolean
  batchScanning: boolean
  batchFile: string | null
  batchProgress: number
  trainingUploadingCount: number
  trainingServerCount: number
  trainingNames: string[]
}

let batchState: BatchManagerState = {
  job: null,
  uploading: false,
  hydrating: false,
  error: null,
}

let batchAbortController: AbortController | null = null
let batchPollTimer: number | null = null
let batchHydratedOnce = false
let lastCompletedNotifiedId: string | null = null

let trainingState: TrainingUploadState = {
  clientJobs: [],
}
const trainingAborters = new Map<string, () => void>()

const batchListeners = new Set<() => void>()
const trainingListeners = new Set<() => void>()

function emitBatch() {
  for (const listener of batchListeners) listener()
}

function emitTraining() {
  for (const listener of trainingListeners) listener()
}

function setBatchState(patch: Partial<BatchManagerState>) {
  batchState = { ...batchState, ...patch }
  emitBatch()
}

function setTrainingClientJobs(updater: (prev: TrainingJob[]) => TrainingJob[]) {
  trainingState = { clientJobs: updater(trainingState.clientJobs) }
  emitTraining()
}

function stopBatchPolling() {
  if (batchPollTimer !== null) {
    window.clearInterval(batchPollTimer)
    batchPollTimer = null
  }
}

function isJobRunning(job: BatchScanJob | null): boolean {
  return !!job && (job.status === 'uploading' || job.status === 'scanning')
}

async function pollBatchJobOnce(jobId: string) {
  try {
    const { job } = await getBatchJobStatus(jobId, false)
    // Ignore stale polls if user already discarded or switched jobs
    if (batchState.job && batchState.job.id !== job.id) return

    if (job.status === 'completed') {
      stopBatchPolling()
      // Fetch full preview events once on completion
      const full = await getBatchJobStatus(jobId, true)
      if (batchState.job && batchState.job.id !== full.job.id) return
      setBatchState({ job: full.job, uploading: false, error: null })
      if (lastCompletedNotifiedId !== full.job.id) {
        lastCompletedNotifiedId = full.job.id
        const total = full.job.summary?.total ?? full.job.rows_scanned
        const susp = full.job.summary?.suspicious ?? full.job.suspicious_count
        toast.success(
          'Batch scan complete',
          `${total.toLocaleString('en-US')} queries analyzed - ${susp.toLocaleString('en-US')} suspicious.`,
        )
      }
      return
    }

    if (job.status === 'failed') {
      stopBatchPolling()
      setBatchState({ job, uploading: false, error: job.error || 'Batch scan failed.' })
      return
    }

    if (job.status === 'canceled') {
      stopBatchPolling()
      setBatchState({ job: null, uploading: false, error: null })
      return
    }

    setBatchState({ job })
  } catch {
    // Transient network error while polling; next tick retries unless aborted
  }
}

function ensureBatchPolling(jobId: string) {
  stopBatchPolling()
  batchPollTimer = window.setInterval(() => {
    void pollBatchJobOnce(jobId)
  }, POLL_INTERVAL_MS)
}

export async function hydrateActiveBatchJob(force = false): Promise<BatchScanJob | null> {
  if (batchHydratedOnce && !force) return batchState.job
  if (batchState.uploading) return batchState.job
  batchHydratedOnce = true
  setBatchState({ hydrating: true })
  try {
    const { job } = await getActiveBatchJob()
    if (!job || job.status === 'canceled') {
      stopBatchPolling()
      setBatchState({ job: null, hydrating: false, error: null })
      return null
    }
    setBatchState({
      job,
      hydrating: false,
      error: job.status === 'failed' ? job.error || 'Batch scan failed.' : null,
    })
    if (isJobRunning(job)) {
      ensureBatchPolling(job.id)
    } else {
      stopBatchPolling()
    }
    return job
  } catch {
    setBatchState({ hydrating: false })
    return batchState.job
  }
}

export async function startBatchScanJob(
  file: File,
  options: {
    modelId: string
    modelName?: string
    trainedModel?: Record<string, unknown>
  },
): Promise<void> {
  if (batchState.uploading || isJobRunning(batchState.job)) {
    throw new Error('A batch scan is already in progress. Cancel it before starting a new file.')
  }
  if (!file || file.size <= 0) {
    throw new Error('The selected CSV file is empty.')
  }

  const controller = new AbortController()
  batchAbortController = controller
  lastCompletedNotifiedId = null
  setBatchState({ uploading: true, error: null })

  let createdJobId: string | null = null
  try {
    const initRes = await initBatchScanJob({
      file_name: file.name,
      total_bytes: file.size,
      model_id: options.modelId,
      model_name: options.modelName,
      trained_model: options.trainedModel,
    })
    const initialJob = initRes.job
    createdJobId = initialJob.id
    setBatchState({ job: initialJob, uploading: true, error: null })
    ensureBatchPolling(initialJob.id)

    let offset = 0
    while (offset < file.size) {
      if (controller.signal.aborted) {
        throw new DOMException('Aborted', 'AbortError')
      }
      const end = Math.min(file.size, offset + BATCH_CHUNK_BYTES)
      const slice = file.slice(offset, end)
      const { job: updatedJob } = await uploadBatchScanChunk(
        initialJob.id,
        slice,
        offset,
        controller.signal,
      )
      offset = end
      if (!controller.signal.aborted && batchState.job?.id === updatedJob.id) {
        setBatchState({ job: updatedJob })
      }
    }

    if (controller.signal.aborted) {
      throw new DOMException('Aborted', 'AbortError')
    }

    const { job: finalizedJob } = await finishBatchScanUpload(initialJob.id, controller.signal)
    batchAbortController = null
    setBatchState({ job: finalizedJob, uploading: false })
    // Poll immediately so small files finish almost instantaneously
    void pollBatchJobOnce(finalizedJob.id)
  } catch (err) {
    const aborted =
      controller.signal.aborted ||
      (err instanceof DOMException && err.name === 'AbortError') ||
      (err instanceof Error && err.name === 'AbortError')
    batchAbortController = null
    if (aborted) {
      stopBatchPolling()
      setBatchState({ uploading: false })
      return
    }
    const msg = err instanceof Error ? err.message : 'Batch scan failed.'
    stopBatchPolling()
    setBatchState({ uploading: false, error: msg })
    if (createdJobId) {
      void cancelBatchScanJob(createdJobId).catch(() => undefined)
    }
    toast.error('Batch scan failed', msg)
  }
}

export async function cancelActiveBatchJob(): Promise<void> {
  const activeId = batchState.job?.id ?? null
  if (batchAbortController) {
    batchAbortController.abort()
    batchAbortController = null
  }
  stopBatchPolling()
  if (activeId) {
    try {
      await cancelBatchScanJob(activeId)
    } catch {
      // Best-effort server cancel
    }
  }
  setBatchState({ job: null, uploading: false, error: null })
  toast.info('Batch scan canceled', 'The active scan was stopped and cleared.')
}

export async function discardCompletedBatchJob(): Promise<void> {
  const existingId = batchState.job?.id ?? null
  stopBatchPolling()
  if (existingId) {
    try {
      await deleteBatchScanJob(existingId)
    } catch {
      // Ignore if already removed
    }
  }
  setBatchState({ job: null, uploading: false, error: null })
}

export function startBackgroundTrainingUpload(params: {
  formData: FormData
  name: string
  algorithm: string
  fileName: string
  percent: number
  strategy: string
  seed: number
  extraHeaders?: Record<string, string>
  onServerJobCreated?: (job: TrainingJob) => void
}): string {
  const clientJobId = `upload-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
  const nowIso = new Date().toISOString()
  const initialJob: TrainingJob = {
    id: clientJobId,
    name: params.name,
    algorithm: params.algorithm,
    file: params.fileName || 'dataset.csv',
    percent: params.percent,
    strategy: params.strategy,
    seed: params.seed,
    mode: 'server',
    status: 'running',
    stage: 'uploading',
    stage_label: 'Uploading dataset',
    progress: 2,
    detail: 'Streaming CSV to training worker…',
    rows_parsed: 0,
    training_rows: 0,
    holdout_rows: 0,
    created: nowIso,
    updated: nowIso,
  }

  setTrainingClientJobs((prev) => [initialJob, ...prev])

  const { promise, abort } = uploadTrainingJob(
    params.formData,
    (pct) => {
      setTrainingClientJobs((prev) =>
        prev.map((j) =>
          j.id === clientJobId
            ? {
                ...j,
                progress: Math.max(2, Math.round(pct * 0.12)),
                detail: `Uploading CSV (${pct}%)…`,
                updated: new Date().toISOString(),
              }
            : j,
        ),
      )
    },
    params.extraHeaders,
  )
  trainingAborters.set(clientJobId, abort)

  void promise
    .then(({ job }) => {
      trainingAborters.delete(clientJobId)
      setTrainingClientJobs((prev) => prev.filter((j) => j.id !== clientJobId))
      params.onServerJobCreated?.(job)
      toast.info(
        'Training started in background',
        `"${job.name}" is training asynchronously. You can continue using the app.`,
      )
    })
    .catch((err) => {
      trainingAborters.delete(clientJobId)
      const message = err instanceof Error ? err.message : 'Upload failed before training could start.'
      if (message === 'Upload cancelled by user.') {
        setTrainingClientJobs((prev) => prev.filter((j) => j.id !== clientJobId))
        return
      }
      setTrainingClientJobs((prev) =>
        prev.map((j) =>
          j.id === clientJobId
            ? {
                ...j,
                status: 'failed',
                stage: 'failed',
                stage_label: 'Failed',
                failed_stage: 'uploading',
                failed_stage_label: 'Upload CSV',
                error: message,
                detail: message,
                updated: new Date().toISOString(),
              }
            : j,
        ),
      )
      toast.error('Training failed during upload', message)
    })

  return clientJobId
}

export function cancelBackgroundTrainingUpload(clientJobId: string): void {
  const abort = trainingAborters.get(clientJobId)
  if (abort) {
    abort()
    trainingAborters.delete(clientJobId)
  }
  setTrainingClientJobs((prev) => prev.filter((j) => j.id !== clientJobId))
}

export function getActiveTrainingUploads(): TrainingJob[] {
  return trainingState.clientJobs.filter((j) => j.status === 'running' && j.stage === 'uploading')
}

export async function fetchLogoutActivitySnapshot(): Promise<LogoutActivitySnapshot> {
  const localTrainingUploads = getActiveTrainingUploads()
  const localBatchUploading = batchState.uploading || (isJobRunning(batchState.job) && !batchState.job?.upload_complete)
  const localBatchScanning = isJobRunning(batchState.job) && !!batchState.job?.upload_complete

  let serverSummary: ActiveJobsSummary | null = null
  try {
    serverSummary = await getActiveJobsSummary()
  } catch {
    serverSummary = null
  }

  const batchUploading = localBatchUploading || !!serverSummary?.batch.uploading
  const batchScanning = !batchUploading && (localBatchScanning || !!serverSummary?.batch.scanning)
  const batchFile = serverSummary?.batch.job?.file ?? batchState.job?.file ?? null
  const batchProgress = serverSummary?.batch.job?.progress ?? batchState.job?.progress ?? 0

  const trainingUploadingCount = localTrainingUploads.length
  const trainingServerCount = serverSummary?.training.count ?? 0
  const trainingNames = [
    ...localTrainingUploads.map((j) => j.name),
    ...(serverSummary?.training.jobs.map((j) => j.name) ?? []),
  ]

  const hasUploadingWork = batchUploading || trainingUploadingCount > 0
  const hasServerWork = batchScanning || trainingServerCount > 0
  const hasAnyActive = hasUploadingWork || hasServerWork

  return {
    hasAnyActive,
    hasUploadingWork,
    hasServerWork,
    batchUploading,
    batchScanning,
    batchFile,
    batchProgress,
    trainingUploadingCount,
    trainingServerCount,
    trainingNames,
  }
}

/**
 * Security cleanup executed right before signing out:
 * - Immediately aborts any in-flight browser file uploads (Batch Scan chunks & Model Training CSV uploads)
 *   so no browser upload attempts continue after session termination.
 * - Preserves already-uploaded server-side scanning & training jobs!
 */
export function stopBrowserUploadsForLogout(): void {
  if (batchAbortController) {
    batchAbortController.abort()
    batchAbortController = null
  }
  for (const [, abort] of trainingAborters.entries()) {
    try {
      abort()
    } catch {
      // ignore
    }
  }
  trainingAborters.clear()
  setTrainingClientJobs((prev) => prev.filter((j) => j.stage !== 'uploading'))
  stopBatchPolling()
  setBatchState({ uploading: false })
}

export function resetClientJobCacheAfterLogout(): void {
  stopBatchPolling()
  batchHydratedOnce = false
  lastCompletedNotifiedId = null
  batchState = { job: null, uploading: false, hydrating: false, error: null }
  trainingState = { clientJobs: [] }
  emitBatch()
  emitTraining()
}

export function useBatchJobState(): BatchManagerState {
  return useSyncExternalStore(
    (listener) => {
      batchListeners.add(listener)
      return () => batchListeners.delete(listener)
    },
    () => batchState,
  )
}

export function useTrainingUploadState(): TrainingUploadState {
  return useSyncExternalStore(
    (listener) => {
      trainingListeners.add(listener)
      return () => trainingListeners.delete(listener)
    },
    () => trainingState,
  )
}
