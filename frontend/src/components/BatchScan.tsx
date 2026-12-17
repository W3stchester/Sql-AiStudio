import { useEffect, useMemo, useRef, useState, type ChangeEvent, type DragEvent } from 'react'
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  Download,
  FilePlus2,
  FileSpreadsheet,
  FileText,
  Loader2,
  Lock,
  Pause,
  Play,
  Search,
  ShieldAlert,
  Sparkles,
  Square,
  Upload,
  X,
} from 'lucide-react'
import { downloadBatchScanExport } from '../lib/api'
import {
  cancelActiveBatchJob,
  discardCompletedBatchJob,
  hydrateActiveBatchJob,
  startBatchScanJob,
  useBatchJobState,
} from '../lib/backgroundJobs'
import {
  BATCH_SAMPLE_RICH_CSV,
  BATCH_SAMPLE_RICH_FILENAME,
  BATCH_SAMPLE_SIMPLE_CSV,
  BATCH_SAMPLE_SIMPLE_FILENAME,
  BATCH_SCAN_GUIDE_FILENAME,
  BATCH_SCAN_GUIDE_TEXT,
  triggerTextDownload,
} from '../lib/batchScanGuide'
import { eventReport } from '../lib/eventReport'
import { thousands } from '../lib/format'
import { defaultModel, loadCatalog, type Catalog } from '../lib/modelLab'
import { toast } from '../lib/toastStore'
import type { BatchCsvMode, BatchScanEvent, ScanEvent } from '../types'
import ChoiceMenu, { type Choice } from './ChoiceMenu'
import Dialog from './Dialog'
import { Verdict } from './EventLog'
import SourceFlag from './SourceFlag'

const PAGE_SIZE = 25

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`
  const sec = ms / 1000
  if (sec < 60) return `${sec.toFixed(1)} s`
  const mins = Math.floor(sec / 60)
  const rem = Math.round(sec % 60)
  return `${mins}m ${rem}s`
}

function formatCsvMode(mode: BatchCsvMode): string {
  if (mode === 'rich') return 'Structured CSV'
  if (mode === 'simple-header') return 'Simple CSV (header)'
  return 'Simple CSV (raw)'
}

function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1500)
}

interface ModelEntry {
  id: string
  label: string
  group: string
  origin: 'builtin' | 'server'
}

type PendingReplaceAction =
  | { kind: 'stage-file'; file: File }
  | { kind: 'clear-and-browse' }
  | { kind: 'clear' }
  | null

export default function BatchScan({
  onSelectEvent,
}: {
  onSelectEvent: (event: ScanEvent) => void
}) {
  const { job, uploading, error: jobError } = useBatchJobState()

  const [catalog, setCatalog] = useState<Catalog | null>(null)
  const [modelsLoading, setModelsLoading] = useState(true)
  const [selectedModelId, setSelectedModelId] = useState(defaultModel)

  // File staged locally by user; NEVER uploads until user clicks "Start Batch Scan"
  const [stagedFile, setStagedFile] = useState<File | null>(null)
  const [localError, setLocalError] = useState<string | null>(null)
  const [dragActive, setDragActive] = useState(false)
  const [starting, setStarting] = useState(false)
  const [canceling, setCanceling] = useState(false)
  const [confirmCancelOpen, setConfirmCancelOpen] = useState(false)
  const [pendingReplace, setPendingReplace] = useState<PendingReplaceAction>(null)
  const [replacing, setReplacing] = useState(false)

  const [verdictFilter, setVerdictFilter] = useState<'all' | 'suspicious' | 'normal'>('all')
  const [search, setSearch] = useState('')
  const [pageIndex, setPageIndex] = useState(0)
  const [exportingFormat, setExportingFormat] = useState<'csv' | 'json' | 'pdf' | null>(null)

  const fileInputRef = useRef<HTMLInputElement>(null)

  const isRunning =
    uploading ||
    starting ||
    job?.status === 'uploading' ||
    job?.status === 'scanning'
  const isCompleted = job?.status === 'completed' && !!job.summary

  // Resume any in-progress or completed batch scan when returning to this page
  useEffect(() => {
    void hydrateActiveBatchJob()
  }, [])

  // Reset pagination/filter whenever a new completed job arrives
  useEffect(() => {
    if (job?.status === 'completed') {
      setVerdictFilter('all')
      setSearch('')
      setPageIndex(0)
    }
  }, [job?.id, job?.status])

  useEffect(() => {
    const controller = new AbortController()
    setModelsLoading(true)
    loadCatalog(controller.signal)
      .then((serverCatalog) => {
        if (controller.signal.aborted) return
        setCatalog(serverCatalog)
        if (serverCatalog?.active) {
          setSelectedModelId((prev) => (prev === defaultModel ? serverCatalog.active : prev))
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setCatalog(null)
      })
      .finally(() => {
        if (!controller.signal.aborted) setModelsLoading(false)
      })
    return () => controller.abort()
  }, [])

  const modelEntries = useMemo<ModelEntry[]>(() => {
    const entries: ModelEntry[] = []
    const seen = new Set<string>()
    const defaults = catalog?.defaults ?? [
      { id: defaultModel, name: 'Default Logistic Regression' },
    ]
    for (const item of defaults) {
      if (seen.has(item.id)) continue
      seen.add(item.id)
      entries.push({ id: item.id, label: item.name, group: 'Built-in', origin: 'builtin' })
    }
    for (const run of catalog?.runs ?? []) {
      if (seen.has(run.id)) continue
      seen.add(run.id)
      entries.push({ id: run.id, label: run.name, group: 'Custom model', origin: 'server' })
    }
    return entries
  }, [catalog])

  const modelChoices = useMemo<Choice<string>[]>(
    () => modelEntries.map((item) => ({ value: item.id, label: item.label, group: item.group })),
    [modelEntries],
  )

  const selectedModel = useMemo(
    () => modelEntries.find((item) => item.id === selectedModelId) ?? modelEntries[0] ?? null,
    [modelEntries, selectedModelId],
  )

  const previewEvents = isCompleted ? job.preview_events : []

  const filteredEvents = useMemo<BatchScanEvent[]>(() => {
    if (!isCompleted) return []
    const q = search.trim().toLowerCase()
    return previewEvents.filter((ev) => {
      if (verdictFilter === 'suspicious' && ev.prediction !== 1) return false
      if (verdictFilter === 'normal' && ev.prediction !== 0) return false
      if (!q) return true
      return (
        ev.query.toLowerCase().includes(q) ||
        (ev.attack_type?.toLowerCase().includes(q) ?? false) ||
        (ev.path?.toLowerCase().includes(q) ?? false) ||
        (ev.domain?.toLowerCase().includes(q) ?? false) ||
        (ev.source_ip?.toLowerCase().includes(q) ?? false) ||
        (ev.method?.toLowerCase().includes(q) ?? false)
      )
    })
  }, [isCompleted, previewEvents, verdictFilter, search])

  const totalPages = Math.max(1, Math.ceil(filteredEvents.length / PAGE_SIZE))
  const safePage = Math.min(pageIndex, totalPages - 1)
  const pageRows = useMemo(
    () => filteredEvents.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE),
    [filteredEvents, safePage],
  )

  function acceptFile(candidate: File | null | undefined) {
    if (!candidate) return
    if (isRunning) {
      // Strictly locked until the active scan completes or is canceled
      return
    }
    if (candidate.size === 0) {
      setLocalError('Selected file is empty. Choose a UTF-8 CSV file with at least one query.')
      return
    }
    setLocalError(null)
    if (isCompleted) {
      setPendingReplace({ kind: 'stage-file', file: candidate })
      return
    }
    setStagedFile(candidate)
  }

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    acceptFile(event.target.files?.[0])
    event.target.value = ''
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setDragActive(false)
    if (isRunning) return
    acceptFile(event.dataTransfer.files?.[0])
  }

  function requestFileChooser() {
    if (isRunning) return
    if (isCompleted) {
      setPendingReplace({ kind: 'clear-and-browse' })
      return
    }
    fileInputRef.current?.click()
  }

  function clearStagedFile() {
    setStagedFile(null)
    setLocalError(null)
  }

  async function confirmReplaceCurrentResults() {
    if (!pendingReplace || replacing) return
    setReplacing(true)
    const action = pendingReplace
    try {
      await discardCompletedBatchJob()
      setVerdictFilter('all')
      setSearch('')
      setPageIndex(0)
      setLocalError(null)
      setPendingReplace(null)
      if (action.kind === 'stage-file') {
        setStagedFile(action.file)
      } else {
        setStagedFile(null)

        if (action.kind === 'clear-and-browse') {
          // Open native file picker right after clearing the completed scan
          window.setTimeout(() => fileInputRef.current?.click(), 0)
        }
      }
    } finally {
      setReplacing(false)
    }
  }

  async function runScan() {
    if (!stagedFile || isRunning || modelsLoading) return
    setStarting(true)
    setLocalError(null)
    try {
      const fileToScan = stagedFile
      setStagedFile(null)
      void startBatchScanJob(fileToScan, {
        modelId: selectedModel?.id ?? defaultModel,
        modelName: selectedModel?.label,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Batch scan could not start.'
      setLocalError(msg)
      toast.error('Batch scan failed', msg)
    } finally {
      setStarting(false)
    }
  }

  async function handleConfirmCancel() {
    if (canceling) return
    setCanceling(true)
    try {
      await cancelActiveBatchJob()
      setConfirmCancelOpen(false)
      setLocalError(null)
    } finally {
      setCanceling(false)
    }
  }

  async function exportDirect(format: 'csv' | 'json') {
    if (!isCompleted || !job || exportingFormat) return
    setExportingFormat(format)
    try {
      await downloadBatchScanExport(job.id, job.output_base_name, format)
    } catch (err) {
      toast.error(
        `${format.toUpperCase()} export failed`,
        err instanceof Error ? err.message : 'Could not download export file.',
      )
    } finally {
      setExportingFormat(null)
    }
  }

  async function exportPdf() {
    if (!isCompleted || !job || exportingFormat) return
    setExportingFormat('pdf')
    try {
      const target = filteredEvents.length ? filteredEvents : job.preview_events
      const modelNames = { [job.model_id]: job.model_name }
      const blob = await eventReport(target, undefined, modelNames)
      downloadBlob(blob, `${job.output_base_name}.pdf`)
    } catch (err) {
      toast.error('PDF export failed', err instanceof Error ? err.message : 'Could not build the PDF report.')
    } finally {
      setExportingFormat(null)
    }
  }

  const summary = isCompleted ? job.summary : null
  const suspiciousShare = summary && summary.total > 0 ? (summary.suspicious / summary.total) * 100 : 0
  const normalShare = summary && summary.total > 0 ? (summary.normal / summary.total) * 100 : 0

  const displayError = localError || (job?.status === 'failed' ? jobError || job.error : jobError)
  const scanProgress = Math.max(0, Math.min(100, job?.progress ?? 0))
  const uploadProgress = Math.max(0, Math.min(100, job?.upload_progress ?? 0))

  const progressHeadline = !job
    ? 'Initializing batch scan…'
    : job.preempted_by
      ? `Paused for ${job.preempted_by}`
      : !job.upload_complete
        ? 'Uploading & scanning in parallel…'
        : 'Scanning dataset on server…'

  return (
    <div className="batch-page">
      <div className="batch-workspace-grid">
        {/* Left: Detector & CSV Upload */}
        <section className="panel batch-panel batch-setup-panel">
          <div className="batch-panel-head">
            <div>
              <h2>Scan Configuration</h2>
              <p>Select a detector model and CSV dataset. Upload begins only when you start the scan.</p>
            </div>
            <FileSpreadsheet size={18} className="batch-head-icon" aria-hidden="true" />
          </div>

          <div className="batch-form-body">
            <div className="batch-field">
              <label className="batch-field-label" htmlFor="batch-model-select">
                Detector model
              </label>
              <div id="batch-model-select">
                <ChoiceMenu
                  label="Detector model"
                  value={isRunning && job ? job.model_id : selectedModel?.id ?? defaultModel}
                  options={modelChoices}
                  onChange={setSelectedModelId}
                  loading={modelsLoading}
                  disabled={isRunning}
                />
              </div>
            </div>

            <div className="batch-field">
              <span className="batch-field-label">CSV dataset</span>
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv,text/csv,text/plain"
                className="batch-hidden-input"
                onChange={handleFileChange}
                disabled={isRunning}
                aria-label="Choose CSV dataset file"
              />
              <div
                className={
                  'batch-dropzone' +
                  (dragActive ? ' is-drag-active' : '') +
                  (isRunning ? ' is-locked' : '') +
                  (stagedFile || isRunning || isCompleted ? ' has-file' : '')
                }
                role="button"
                tabIndex={isRunning ? -1 : 0}
                aria-disabled={isRunning}
                aria-label={
                  isRunning
                    ? 'Active scan in progress. Cancel the current scan before choosing another file.'
                    : stagedFile
                      ? `Selected file ${stagedFile.name}. Click to replace.`
                      : isCompleted && job
                        ? `Completed scan for ${job.file}. Click to choose a new CSV file.`
                        : 'Select CSV dataset'
                }
                onClick={requestFileChooser}
                onKeyDown={(ev) => {
                  if ((ev.key === 'Enter' || ev.key === ' ') && !isRunning) {
                    ev.preventDefault()
                    requestFileChooser()
                  }
                }}
                onDragOver={(ev) => {
                  ev.preventDefault()
                  if (!isRunning) setDragActive(true)
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={handleDrop}
              >
                {isRunning && job ? (
                  <div className="batch-file-selected">
                    <div className="batch-file-icon batch-file-icon-locked" aria-hidden="true">
                      <Lock size={17} />
                    </div>
                    <div className="batch-file-meta">
                      <strong title={job.file}>{job.file}</strong>
                      <span>
                        {formatFileSize(job.total_bytes)} - Locked while scanning — cancel active scan to change file
                      </span>
                    </div>
                  </div>
                ) : stagedFile ? (
                  <div className="batch-file-selected">
                    <div className="batch-file-icon" aria-hidden="true">
                      <FileSpreadsheet size={18} />
                    </div>
                    <div className="batch-file-meta">
                      <strong title={stagedFile.name}>{stagedFile.name}</strong>
                      <span>{formatFileSize(stagedFile.size)} - Ready to upload — click Start Batch Scan</span>
                    </div>
                    <button
                      type="button"
                      className="icon-button batch-file-clear"
                      title="Remove selected file"
                      aria-label="Remove selected file"
                      onClick={(ev) => {
                        ev.stopPropagation()
                        clearStagedFile()
                      }}
                    >
                      <X size={15} />
                    </button>
                  </div>
                ) : isCompleted && job ? (
                  <div className="batch-file-selected">
                    <div className="batch-file-icon batch-file-icon-done" aria-hidden="true">
                      <CircleCheck size={18} />
                    </div>
                    <div className="batch-file-meta">
                      <strong title={job.file}>{job.file}</strong>
                      <span>
                        {formatFileSize(job.total_bytes)} - Scan complete — click or drop a new CSV to start over
                      </span>
                    </div>
                  </div>
                ) : (
                  <div className="batch-dropzone-empty">
                    <div className="batch-dropzone-icon" aria-hidden="true">
                      <Upload size={18} />
                    </div>
                    <strong>Drop a CSV file here or click to browse</strong>
                    <span>UTF-8 CSV - structured or single-column query list</span>
                  </div>
                )}
              </div>
            </div>

            {displayError && (
              <p className="batch-inline-error" role="alert">
                <CircleAlert size={15} aria-hidden="true" />
                <span>{displayError}</span>
              </p>
            )}
          </div>

          <div className="batch-panel-foot">
            <span className="batch-foot-note">
              {isRunning
                ? 'Active scan in progress — cancel below to select another file.'
                : 'Files stay local until you click Start Batch Scan.'}
            </span>
            {isRunning ? null : isCompleted ? (
              <button
                type="button"
                className="secondary-button"
                onClick={() => setPendingReplace({ kind: 'clear' })}
              >
                <FilePlus2 size={14} aria-hidden="true" />
                New CSV File
              </button>
            ) : (
              <button
                type="button"
                className="primary-button"
                disabled={!stagedFile || modelsLoading}
                onClick={() => void runScan()}
              >
                <Play size={14} aria-hidden="true" />
                Start Batch Scan
              </button>
            )}
          </div>
        </section>

        {/* Right: Clean CSV Format Guide & Samples */}
        <section className="panel batch-panel batch-guide-panel">
          <div className="batch-panel-head">
            <div>
              <h2>CSV Format Guide</h2>
              <p>Analyze either a structured multi-column log or a plain list of queries.</p>
            </div>
            <FileText size={18} className="batch-head-icon" aria-hidden="true" />
          </div>

          <div className="batch-guide-body">
            <div className="batch-guide-section">
              <h3>1. Structured CSV (recommended)</h3>
              <code className="batch-code-line">
                query,endpoint,ip,method,domain,user_agent,timestamp,label
              </code>
              <p>
                <strong>query</strong> is scored by the ML model. Optional columns enrich reports and IP
                geolocation; adding <strong>label</strong> (<code>0</code>/<code>1</code>) computes automatic
                Accuracy, Precision, Recall, and F1.
              </p>
            </div>

            <div className="batch-guide-divider" aria-hidden="true" />

            <div className="batch-guide-section">
              <h3>2. Simple CSV (one query per row)</h3>
              <code className="batch-code-line">
                SELECT * FROM products WHERE id = 42{'\n'}&apos; OR 1=1 --
              </code>
              <p>
                No extra columns required — header row is optional. Wrap queries containing commas in double quotes.
              </p>
            </div>
          </div>

          <div className="batch-panel-foot batch-guide-foot">
            <button
              type="button"
              className="secondary-button batch-guide-btn"
              onClick={() =>
                triggerTextDownload(BATCH_SCAN_GUIDE_TEXT, BATCH_SCAN_GUIDE_FILENAME, 'text/plain;charset=utf-8')
              }
            >
              <FileText size={14} aria-hidden="true" />
              Download Guide
            </button>
            <button
              type="button"
              className="secondary-button batch-guide-btn"
              onClick={() =>
                triggerTextDownload(BATCH_SAMPLE_RICH_CSV, BATCH_SAMPLE_RICH_FILENAME, 'text/csv;charset=utf-8')
              }
            >
              <Download size={14} aria-hidden="true" />
              Rich Sample
            </button>
            <button
              type="button"
              className="secondary-button batch-guide-btn"
              onClick={() =>
                triggerTextDownload(BATCH_SAMPLE_SIMPLE_CSV, BATCH_SAMPLE_SIMPLE_FILENAME, 'text/csv;charset=utf-8')
              }
            >
              <Download size={14} aria-hidden="true" />
              Simple Sample
            </button>
          </div>
        </section>
      </div>

      {/* Live Smooth Streaming Progress Panel */}
      {isRunning && (
        <section className="panel batch-progress-panel" aria-live="polite" aria-label="Active batch scan progress">
          <div className="batch-progress-head">
            <div className="batch-progress-title">
              <span className="batch-progress-icon" data-paused={Boolean(job?.preempted_by)} aria-hidden="true">
                {job?.preempted_by ? (
                  <Pause size={16} />
                ) : (
                  <Loader2 size={16} className="spin-icon" />
                )}
              </span>
              <div className="batch-progress-heading-text">
                <h2>{progressHeadline}</h2>
                <p>
                  <span>{job?.file ?? 'Preparing file…'}</span>
                  {job?.model_name && (
                    <>
                      <span aria-hidden="true">-</span>
                      <span>{job.model_name}</span>
                    </>
                  )}
                </p>
              </div>
            </div>
            <div className="batch-progress-pct mono">{scanProgress.toFixed(1)}%</div>
          </div>

          <div
            className="batch-progress-track"
            role="progressbar"
            aria-label="Batch scan progress"
            aria-valuenow={Math.round(scanProgress)}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <div
              className="batch-progress-fill"
              data-paused={Boolean(job?.preempted_by)}
              style={{ transform: `scaleX(${Math.max(0.015, Math.min(1, scanProgress / 100))})` }}
            />
          </div>

          <div className="batch-progress-metrics">
            <span>
              Upload:{' '}
              <strong className="mono">
                {job?.upload_complete ? '100% (Complete)' : `${uploadProgress.toFixed(0)}%`}
              </strong>
            </span>
            <span>
              Rows scanned: <strong className="mono">{thousands(job?.rows_scanned ?? 0)}</strong>
            </span>
            <span>
              Suspicious: <strong className="mono batch-risk-high">{thousands(job?.suspicious_count ?? 0)}</strong>
            </span>
            <span>
              Normal: <strong className="mono batch-risk-low">{thousands(job?.normal_count ?? 0)}</strong>
            </span>
          </div>

          <div className="batch-progress-foot">
            <span className="batch-foot-note">
              {job?.upload_complete
                ? 'Upload finished — you can navigate freely or sign out; scanning continues on the server.'
                : 'You can browse other tabs while uploading. Keep this session signed in until upload reaches 100%.'}
            </span>
            <button
              type="button"
              className="danger-button"
              onClick={() => setConfirmCancelOpen(true)}
            >
              <Square size={13} aria-hidden="true" />
              Cancel Scan
            </button>
          </div>
        </section>
      )}

      {/* Results Area */}
      {isCompleted && summary && job && (
        <div className="batch-results-stack">
          {/* 4-column KPI Strip */}
          <div className="batch-kpi-grid">
            <section className="panel batch-kpi-card">
              <div className="batch-kpi-head">
                <span>Total scanned</span>
                <Activity size={15} aria-hidden="true" />
              </div>
              <strong className="batch-kpi-num">{thousands(summary.total)}</strong>
              <p className="batch-kpi-sub">
                {formatCsvMode(summary.mode)} - {formatDuration(job.duration_ms)}
              </p>
            </section>

            <section className="panel batch-kpi-card batch-kpi-danger">
              <div className="batch-kpi-head">
                <span>Suspicious</span>
                <ShieldAlert size={15} aria-hidden="true" />
              </div>
              <strong className="batch-kpi-num">{thousands(summary.suspicious)}</strong>
              <p className="batch-kpi-sub">{suspiciousShare.toFixed(1)}% of scanned rows</p>
            </section>

            <section className="panel batch-kpi-card batch-kpi-safe">
              <div className="batch-kpi-head">
                <span>Normal</span>
                <CircleCheck size={15} aria-hidden="true" />
              </div>
              <strong className="batch-kpi-num">{thousands(summary.normal)}</strong>
              <p className="batch-kpi-sub">{normalShare.toFixed(1)}% classified benign</p>
            </section>

            <section className="panel batch-kpi-card">
              <div className="batch-kpi-head">
                <span>Peak risk</span>
                <Sparkles size={15} aria-hidden="true" />
              </div>
              <strong className="batch-kpi-num">{summary.peak_risk.toFixed(1)}%</strong>
              <p className="batch-kpi-sub">
                Average risk: {summary.avg_risk.toFixed(1)}%
              </p>
            </section>
          </div>

          {/* Ground-Truth Evaluation Strip (when CSV includes label column) */}
          {summary.evaluation && (
            <section className="panel batch-eval-panel" aria-label="Labeled dataset evaluation">
              <div className="batch-eval-lead">
                <h3>Ground-Truth Evaluation</h3>
                <span>{thousands(summary.evaluation.rows)} labeled rows matched against predictions</span>
              </div>
              <div className="batch-eval-metrics">
                <div>
                  <span>Accuracy</span>
                  <strong>{summary.evaluation.accuracy.toFixed(1)}%</strong>
                </div>
                <div>
                  <span>Precision</span>
                  <strong>{summary.evaluation.precision.toFixed(1)}%</strong>
                </div>
                <div>
                  <span>Recall</span>
                  <strong>{summary.evaluation.recall.toFixed(1)}%</strong>
                </div>
                <div>
                  <span>F1 Score</span>
                  <strong>{summary.evaluation.f1.toFixed(1)}%</strong>
                </div>
                <div className="batch-eval-confusion">
                  <span>Confusion (TP / TN / FP / FN)</span>
                  <strong>
                    {summary.evaluation.confusion.tp} / {summary.evaluation.confusion.tn} /{' '}
                    {summary.evaluation.confusion.fp} / {summary.evaluation.confusion.fn}
                  </strong>
                </div>
              </div>
            </section>
          )}

          {/* Full-width Results Table Panel */}
          <section className="panel batch-table-panel">
            <div className="batch-table-header">
              <div className="batch-table-title">
                <h2>Scan Results</h2>
                <p className="batch-table-meta">
                  <span>{job.model_name}</span>
                  <span aria-hidden="true">-</span>
                  <span>{job.file}</span>
                  <span aria-hidden="true">-</span>
                  <span className="mono">{job.output_base_name}</span>
                  {summary.detected_columns.length > 0 && (
                    <>
                      <span aria-hidden="true">-</span>
                      <span>Columns: {summary.detected_columns.join(', ')}</span>
                    </>
                  )}
                </p>
              </div>
              <div className="batch-export-actions">
                <button
                  type="button"
                  className="secondary-button batch-export-btn"
                  disabled={exportingFormat !== null}
                  title={`Download ${job.output_base_name}.csv`}
                  onClick={() => void exportDirect('csv')}
                >
                  {exportingFormat === 'csv' ? (
                    <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                  ) : (
                    <Download size={14} aria-hidden="true" />
                  )}
                  CSV
                </button>
                <button
                  type="button"
                  className="secondary-button batch-export-btn"
                  disabled={exportingFormat !== null}
                  title={`Download ${job.output_base_name}.json`}
                  onClick={() => void exportDirect('json')}
                >
                  {exportingFormat === 'json' ? (
                    <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                  ) : (
                    <Download size={14} aria-hidden="true" />
                  )}
                  JSON
                </button>
                <button
                  type="button"
                  className="secondary-button batch-export-btn"
                  disabled={exportingFormat !== null}
                  title={`Download ${job.output_base_name}.pdf`}
                  onClick={() => void exportPdf()}
                >
                  {exportingFormat === 'pdf' ? (
                    <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                  ) : (
                    <Download size={14} aria-hidden="true" />
                  )}
                  {exportingFormat === 'pdf' ? 'Building…' : 'PDF'}
                </button>
              </div>
            </div>

            {job.preview_truncated && (
              <div className="batch-preview-notice" role="status">
                Showing the first {thousands(job.preview_events.length)} rows in the table preview. Direct CSV and
                JSON downloads include all {thousands(summary.total)} scanned rows.
              </div>
            )}

            <div className="batch-toolbar">
              <div className="batch-segmented" role="group" aria-label="Filter results by verdict">
                <button
                  type="button"
                  className={verdictFilter === 'all' ? 'is-active' : ''}
                  aria-pressed={verdictFilter === 'all'}
                  onClick={() => {
                    setVerdictFilter('all')
                    setPageIndex(0)
                  }}
                >
                  All <span>{thousands(summary.total)}</span>
                </button>
                <button
                  type="button"
                  className={verdictFilter === 'suspicious' ? 'is-active is-danger' : ''}
                  aria-pressed={verdictFilter === 'suspicious'}
                  onClick={() => {
                    setVerdictFilter('suspicious')
                    setPageIndex(0)
                  }}
                >
                  Suspicious <span>{thousands(summary.suspicious)}</span>
                </button>
                <button
                  type="button"
                  className={verdictFilter === 'normal' ? 'is-active is-safe' : ''}
                  aria-pressed={verdictFilter === 'normal'}
                  onClick={() => {
                    setVerdictFilter('normal')
                    setPageIndex(0)
                  }}
                >
                  Normal <span>{thousands(summary.normal)}</span>
                </button>
              </div>

              <div className="batch-search-box">
                <Search size={14} className="batch-search-icon" aria-hidden="true" />
                <input
                  type="search"
                  value={search}
                  onChange={(ev) => {
                    setSearch(ev.target.value)
                    setPageIndex(0)
                  }}
                  placeholder="Search query, attack type, endpoint, domain, IP…"
                  aria-label="Search batch scan results"
                />
                {search && (
                  <button
                    type="button"
                    className="icon-button search-clear"
                    aria-label="Clear search"
                    onClick={() => {
                      setSearch('')
                      setPageIndex(0)
                    }}
                  >
                    <X size={13} />
                  </button>
                )}
              </div>
            </div>

            <div className="batch-table-wrap">
              <table className="batch-table">
                <thead>
                  <tr>
                    <th scope="col" className="col-row">#</th>
                    <th scope="col" className="col-verdict">Verdict</th>
                    <th scope="col" className="col-query">Query &amp; Classification</th>
                    <th scope="col" className="col-risk">Risk</th>
                    <th scope="col" className="col-endpoint">Endpoint / Domain</th>
                    <th scope="col" className="col-ip">Source IP</th>
                  </tr>
                </thead>
                <tbody>
                  {pageRows.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="batch-empty-cell">
                        No scanned rows match your current filter.
                      </td>
                    </tr>
                  ) : (
                    pageRows.map((ev) => {
                      const riskPct = (ev.confidence * 100).toFixed(1)
                      const mismatch =
                        ev.expected_label !== undefined &&
                        ev.expected_label !== null &&
                        ev.expected_label !== ev.prediction
                      return (
                        <tr
                          key={ev.record_key || ev.id}
                          tabIndex={0}
                          className={ev.prediction === 1 ? 'batch-row-suspicious' : ''}
                          onClick={() => onSelectEvent(ev)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault()
                              onSelectEvent(ev)
                            }
                          }}
                        >
                          <td data-label="Row" className="col-row mono">
                            {ev.row_number}
                          </td>
                          <td data-label="Verdict" className="col-verdict">
                            <Verdict event={ev} />
                          </td>
                          <td data-label="Query" className="col-query">
                            <code className="batch-query-text" title={ev.query}>
                              {ev.query}
                            </code>
                            {(ev.attack_type || mismatch) && (
                              <div className="batch-query-sub">
                                {ev.attack_type && <span>{ev.attack_type}</span>}
                                {mismatch && (
                                  <span className="batch-mismatch-note">
                                    Expected {ev.expected_label === 1 ? 'Suspicious' : 'Normal'}
                                  </span>
                                )}
                              </div>
                            )}
                          </td>
                          <td data-label="Risk" className="col-risk mono">
                            <span className={ev.prediction === 1 ? 'batch-risk-high' : 'batch-risk-low'}>
                              {riskPct}%
                            </span>
                          </td>
                          <td data-label="Endpoint" className="col-endpoint">
                            <div className="batch-endpoint-stack">
                              <span className="batch-endpoint-main mono">
                                {ev.method ? `${ev.method} ` : ''}
                                {ev.path || '/'}
                              </span>
                              {ev.domain && <span className="batch-endpoint-domain">{ev.domain}</span>}
                            </div>
                          </td>
                          <td data-label="Source IP" className="col-ip">
                            <span className="batch-ip-cell">
                              <SourceFlag country={ev.country} />
                              <code className="source-ip">{ev.source_ip || '—'}</code>
                            </span>
                          </td>
                        </tr>
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>

            {filteredEvents.length > PAGE_SIZE && (
              <div className="batch-pagination">
                <span className="batch-page-info">
                  Showing {thousands(safePage * PAGE_SIZE + 1)}–
                  {thousands(Math.min((safePage + 1) * PAGE_SIZE, filteredEvents.length))} of{' '}
                  {thousands(filteredEvents.length)} rows
                </span>
                <div className="batch-page-controls">
                  <button
                    type="button"
                    className="secondary-button batch-page-btn"
                    disabled={safePage === 0}
                    onClick={() => setPageIndex((p) => Math.max(0, p - 1))}
                  >
                    <ChevronLeft size={14} aria-hidden="true" />
                    Previous
                  </button>
                  <span className="batch-page-counter mono">
                    {safePage + 1} / {totalPages}
                  </span>
                  <button
                    type="button"
                    className="secondary-button batch-page-btn"
                    disabled={safePage >= totalPages - 1}
                    onClick={() => setPageIndex((p) => Math.min(totalPages - 1, p + 1))}
                  >
                    Next
                    <ChevronRight size={14} aria-hidden="true" />
                  </button>
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Confirm Cancel Active Batch Scan */}
      {confirmCancelOpen && (
        <Dialog title="Cancel active batch scan?" close={() => !canceling && setConfirmCancelOpen(false)}>
          <div className="dialog-body">
            <p>
              Are you sure you want to stop scanning <strong>{job?.file || 'the active CSV file'}</strong>? All
              partial progress will be discarded so you can select a new file.
            </p>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={canceling}
                onClick={() => setConfirmCancelOpen(false)}
              >
                Keep scanning
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={canceling}
                onClick={() => void handleConfirmCancel()}
              >
                {canceling ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <Square size={13} aria-hidden="true" />}
                {canceling ? 'Canceling…' : 'Cancel scan'}
              </button>
            </div>
          </div>
        </Dialog>
      )}

      {/* Confirm Replacing Completed Batch Scan Results */}
      {pendingReplace && (
        <Dialog title="Replace current scan results?" close={() => !replacing && setPendingReplace(null)}>
          <div className="dialog-body">
            <p>
              Selecting a new CSV file will permanently clear the completed scan results for{' '}
              <strong>{job?.file || 'the current file'}</strong>. Make sure you have downloaded any CSV, JSON, or PDF
              exports you need first.
            </p>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={replacing}
                onClick={() => setPendingReplace(null)}
              >
                Keep current results
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={replacing}
                onClick={() => void confirmReplaceCurrentResults()}
              >
                {replacing ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <FilePlus2 size={14} aria-hidden="true" />}
                {replacing ? 'Clearing…' : 'Discard & continue'}
              </button>
            </div>
          </div>
        </Dialog>
      )}
    </div>
  )
}
