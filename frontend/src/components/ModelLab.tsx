import { useEffect, useRef, useState, type FormEvent } from 'react'
import { AlertCircle, Check, Cpu, FlaskConical, Gauge, Loader2, ShieldCheck, Trash2, Upload } from 'lucide-react'
import { absoluteTime } from '../lib/format'
import { getModel } from '../lib/api'
import { usePolling } from '../lib/usePolling'
import {
  apiRequest,
  loadCatalog,
  type Catalog,
  type Metrics,
  type Run,
  type TrainingJob,
  type TrainingStage,
} from '../lib/modelLab'
import {
  cancelBackgroundTrainingUpload,
  startBackgroundTrainingUpload,
  useTrainingUploadState,
} from '../lib/backgroundJobs'
import { toast } from '../lib/toastStore'
import { clampScorePercent, getScoreTone } from '../lib/modelMetrics'
import { adminHeaders } from '../lib/storage'
import ChoiceMenu from './ChoiceMenu'
import Dialog from './Dialog'
import MlResearchPanel from './MlResearchPanel'
import { ModelLabSkeleton, SkeletonLine } from './Skeleton'

const STAGE_ORDER: { id: TrainingStage; label: string }[] = [
  { id: 'uploading', label: 'Upload' },
  { id: 'parsing', label: 'Read CSV' },
  { id: 'splitting', label: 'Split' },
  { id: 'vectorizing', label: 'Features' },
  { id: 'training', label: 'Train' },
  { id: 'finalizing', label: 'Finalize' },
]

function stageIndex(stage: TrainingStage): number {
  if (stage === 'queued') return 0
  if (stage === 'completed') return STAGE_ORDER.length
  const idx = STAGE_ORDER.findIndex((s) => s.id === stage)
  return idx === -1 ? 0 : idx
}

function Scores({ metrics }: { metrics: Metrics }) {
  return (
    <div className="lab-scores-block">
      <dl className="lab-scores">
        {(['accuracy', 'precision', 'recall', 'f1'] as const).map((key) => {
          const val = metrics[key]
          const pct = clampScorePercent(val)
          const tone = getScoreTone(val)
          return (
            <div key={key} className="lab-score-tile">
              <dt>{key === 'f1' ? 'F1' : key}</dt>
              <dd className="lab-score-dd">
                <span className="lab-score-num">{val.toFixed(2)}%</span>
                <span className="lab-score-track" aria-hidden="true">
                  <span
                    className="lab-score-fill"
                    data-tone={tone}
                    style={{ width: `${pct}%` }}
                  />
                </span>
              </dd>
            </div>
          )
        })}
      </dl>
      {(metrics.confusion || metrics.rows !== undefined) && (
        <div className="cm-strip" aria-label="Confusion matrix and evaluated sample count">
          {metrics.confusion && (
            <>
              <span className="cm-tag cm-tp" title="True Positives — attacks correctly flagged">
                <span className="cm-key">TP</span>
                <strong className="cm-val">{metrics.confusion.tp.toLocaleString()}</strong>
              </span>
              <span className="cm-tag cm-tn" title="True Negatives — normal requests correctly allowed">
                <span className="cm-key">TN</span>
                <strong className="cm-val">{metrics.confusion.tn.toLocaleString()}</strong>
              </span>
              <span className="cm-tag cm-fp" title="False Positives — normal requests flagged as attacks">
                <span className="cm-key">FP</span>
                <strong className="cm-val">{metrics.confusion.fp.toLocaleString()}</strong>
              </span>
              <span className="cm-tag cm-fn" title="False Negatives — attacks missed by the detector">
                <span className="cm-key">FN</span>
                <strong className="cm-val">{metrics.confusion.fn.toLocaleString()}</strong>
              </span>
            </>
          )}
          {metrics.rows !== undefined && (
            <span className="cm-tag cm-rows" title="Total evaluated test rows">
              <span className="cm-key">Rows</span>
              <strong className="cm-val">{metrics.rows.toLocaleString()}</strong>
            </span>
          )}
        </div>
      )}
    </div>
  )
}

let cachedCatalog: Catalog | null = null

export default function ModelLab({
  preloading = false,
  readOnly = false,
  onModelChanged,
}: {
  preloading?: boolean
  readOnly?: boolean
  onModelChanged?: () => void
}) {
  const [catalog, setCatalog] = useState<Catalog | null>(() => cachedCatalog)
  const [serverJobs, setServerJobs] = useState<TrainingJob[]>(() => cachedCatalog?.jobs ?? [])
  const { clientJobs } = useTrainingUploadState()
  const [selected, setSelected] = useState('')
  const [busy, setBusy] = useState('')
  const [activatingId, setActivatingId] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [pendingDeleteJob, setPendingDeleteJob] = useState<TrainingJob | null>(null)
  const [pendingDeleteRun, setPendingDeleteRun] = useState<Run | null>(null)
  const [loadError, setLoadError] = useState('')
  const [testSource, setTestSource] = useState<'holdout' | 'file'>('file')
  const [percent, setPercent] = useState(80)
  const [strategy, setStrategy] = useState('random')
  const [algorithm, setAlgorithm] = useState('logistic')
  const [trainFileName, setTrainFileName] = useState('')
  const [testFileName, setTestFileName] = useState('')

  const syncedCompletedJobs = useRef<Set<string>>(new Set())

  function updateCatalog(next: Catalog) {
    cachedCatalog = next
    setCatalog(next)
    if (Array.isArray(next.jobs)) {
      setServerJobs(next.jobs)
    }
  }

  const current = catalog?.runs.find((run) => run.id === selected)
  const builtIn = catalog?.defaults.find((model) => model.id === catalog.active)
  const activeRun = catalog?.runs.find((run) => run.id === catalog.active)
  const latest = activeRun && [...activeRun.tests].sort((left, right) => right.created.localeCompare(left.created))[0]
  const activeAlgorithm = activeRun ? catalog?.algorithms.find((item) => item.id === activeRun.algorithm)?.name : undefined
  const baseline = usePolling(getModel, 60000, builtIn?.id === 'default-logistic')

  useEffect(() => {
    const controller = new AbortController()
    setLoadError('')
    loadCatalog(controller.signal)
      .then(updateCatalog)
      .catch((exception) => {
        if (!controller.signal.aborted) {
          const msg = exception instanceof Error ? exception.message : 'Model catalog could not be loaded.'
          setLoadError(msg)
          toast.error('Failed to load Model Lab', msg)
        }
      })
    return () => controller.abort()
  }, [])

  // Poll server jobs while any background training job is queued or running
  const hasActiveServerJob = !readOnly && serverJobs.some((j) => j.status === 'running' || j.status === 'queued')
  useEffect(() => {
    if (readOnly || !hasActiveServerJob) return
    const controller = new AbortController()
    let active = true

    const poll = async () => {
      try {
        const res = await apiRequest<{ jobs: TrainingJob[] }>('/api/model-lab/jobs', {
          signal: controller.signal,
        })
        if (!active || controller.signal.aborted) return
        setServerJobs(res.jobs)

        let shouldReloadCatalog = false
        for (const job of res.jobs) {
          if (job.status === 'completed' && !syncedCompletedJobs.current.has(job.id)) {
            syncedCompletedJobs.current.add(job.id)
            await apiRequest(`/api/model-lab/jobs/${encodeURIComponent(job.id)}`, {
              method: 'DELETE',
              headers: adminHeaders(),
            }).catch(() => undefined)
            toast.success('Training complete', `Saved custom detector "${job.name}".`)
            shouldReloadCatalog = true
          }
        }
        if (shouldReloadCatalog) {
          updateCatalog(await loadCatalog())
          onModelChanged?.()
        }
      } catch {
        // transient poll error ignored; retries on next tick
      }
    }

    const timer = window.setInterval(() => void poll(), 450)
    void poll()
    return () => {
      active = false
      controller.abort()
      window.clearInterval(timer)
    }
  }, [hasActiveServerJob, readOnly])

  function chooseRun(run: Run) {
    setSelected(run.id)
    setTestSource(run.holdout_rows ? 'holdout' : 'file')
  }

  async function perform(action: string, errorTitle: string, callback: () => Promise<void>) {
    setBusy(action)
    try {
      await callback()
    } catch (exception) {
      toast.error(errorTitle, exception instanceof Error ? exception.message : 'The operation failed.')
    } finally {
      setBusy('')
    }
  }

  function train(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    const name = String(data.get('name') ?? '').trim() || 'Custom model'
    const file = data.get('dataset') as File | null
    if (!file || !file.size) {
      toast.error('Dataset required', 'Choose a CSV file before starting training.')
      return
    }
    const chosenStrategy = percent === 100 ? 'first' : strategy
    const seed = Number(data.get('seed') ?? 42) || 42
    data.set('algorithm', algorithm)
    data.set('strategy', chosenStrategy)

    form.reset()
    setTrainFileName('')
    setPercent(80)
    setStrategy('random')

    startBackgroundTrainingUpload({
      formData: data,
      name,
      algorithm,
      fileName: file.name || 'dataset.csv',
      percent,
      strategy: chosenStrategy,
      seed,
      extraHeaders: adminHeaders(),
      onServerJobCreated: (job) => {
        setServerJobs((prev) => [job, ...prev.filter((j) => j.id !== job.id)])
      },
    })
  }

  async function removeTrainingJob(job: TrainingJob) {
    if (deletingId) return
    setDeletingId(job.id)
    try {
      if (job.id.startsWith('upload-')) {
        cancelBackgroundTrainingUpload(job.id)
      } else {
        await apiRequest(`/api/model-lab/jobs/${encodeURIComponent(job.id)}`, {
          method: 'DELETE',
          headers: adminHeaders(),
        })
        setServerJobs((prev) => prev.filter((j) => j.id !== job.id))
      }
      setPendingDeleteJob(null)
      toast.success('Training removed', `Removed "${job.name}" from the training list.`)
    } catch (err) {
      toast.error('Could not remove training', err instanceof Error ? err.message : 'Delete failed.')
    } finally {
      setDeletingId(null)
    }
  }

  async function removeSavedRun(run: Run) {
    if (deletingId) return
    setDeletingId(run.id)
    try {
      await apiRequest(`/api/model-lab/runs/${encodeURIComponent(run.id)}`, {
        method: 'DELETE',
        headers: adminHeaders(),
      })
      if (selected === run.id) setSelected('')
      updateCatalog(await loadCatalog())
      onModelChanged?.()
      setPendingDeleteRun(null)
      toast.success('Custom model deleted', `Deleted "${run.name}".`)
    } catch (err) {
      toast.error('Could not delete model', err instanceof Error ? err.message : 'Delete failed.')
    } finally {
      setDeletingId(null)
    }
  }

  function evaluate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!current) return
    const data = new FormData(event.currentTarget)
    data.set('source', testSource)
    void perform('Testing…', 'Model test failed', async () => {
      data.set('id', current.id)
      await apiRequest('/api/model-lab/test', { method: 'POST', headers: adminHeaders(), body: data })
      updateCatalog(await loadCatalog())
      setTestFileName('')
      toast.success('Test results saved', `Evaluation recorded for "${current.name}".`)
    })
  }

  function activate(id: string) {
    setActivatingId(id)
    void perform('Switching…', 'Could not switch detector', async () => {
      try {
        await apiRequest('/api/model-lab/active', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...adminHeaders() },
          body: JSON.stringify({ id }),
        })
        const updated = await loadCatalog()
        updateCatalog(updated)
        onModelChanged?.()
        const target = updated.defaults.find((m) => m.id === id)?.name || updated.runs.find((r) => r.id === id)?.name || 'Selected detector'
        toast.success('Active detector updated', `Now scanning queries with ${target}.`)
      } finally {
        setActivatingId(null)
      }
    })
  }

  // Visible jobs: active/failed jobs not yet converted into saved runs
  const savedRunIds = new Set((catalog?.runs ?? []).map((r) => r.id))
  const visibleJobs = [...clientJobs, ...serverJobs].filter(
    (job) => job.status !== 'completed' || (job.run_id && !savedRunIds.has(job.run_id)),
  )

  return (
    <>
      <section className="panel extra-panel" id="model">
        <div className="section-head">
          <div>
            <h2>Model performance</h2>
            <p>{builtIn?.name || activeRun?.name || 'Active detector evaluation'}</p>
          </div>
          <Cpu size={18} />
        </div>
        {preloading || (!catalog && !loadError) ? (
          <div className="model-grid" style={{ marginTop: 14 }} role="status" aria-label="Loading model performance">
            {[0, 1].map((card) => (
              <div className="lab-card sk-card" key={card}>
                <SkeletonLine width="42%" height={14} />
                <div className="lab-scores">
                  {[0, 1, 2, 3].map((s) => (
                    <div className="sk-stat-cell" key={s}>
                      <SkeletonLine width="64%" height={10} />
                      <SkeletonLine width="88%" height={16} />
                    </div>
                  ))}
                </div>
                <SkeletonLine width="56%" height={11} />
              </div>
            ))}
          </div>
        ) : builtIn ? (
          <div className={builtIn.id === 'default-logistic' && baseline.data ? 'model-grid' : undefined} style={{ marginTop: 14 }}>
            <div className="lab-card">
              <div className="detector-card-head">
                <div className="detector-card-title">
                  <span className="channel-icon-box" data-enabled="true"><ShieldCheck size={16} aria-hidden="true" /></span>
                  <div>
                    <h3>{builtIn.benchmark_label}</h3>
                    <div className="detector-card-sub">
                      <span>{builtIn.name}</span>
                    </div>
                  </div>
                </div>
                <span className="status-chip status-chip-active">
                  <Check size={12} aria-hidden="true" /> Active
                </span>
              </div>
              {builtIn.benchmark ? <Scores metrics={builtIn.benchmark} /> : <p className="lab-note">No benchmark is available.</p>}
            </div>
            {builtIn.id === 'default-logistic' && baseline.data && (
              <div className="lab-card">
                <div className="detector-card-head">
                  <div className="detector-card-title">
                    <span className="channel-icon-box"><Gauge size={16} aria-hidden="true" /></span>
                    <div>
                      <h3>Unseen text evaluation</h3>
                      <div className="detector-card-sub">
                        <span>Out-of-distribution generalization</span>
                      </div>
                    </div>
                  </div>
                </div>
                <Scores
                  metrics={{
                    ...baseline.data.experiment_2_unseen,
                    rows: baseline.data.experiment_2_unseen.samples,
                    confusion: baseline.data.experiment_2_unseen.confusion_matrix,
                  }}
                />
              </div>
            )}
          </div>
        ) : activeRun ? (
          <div style={{ marginTop: 14 }}>
            <div className="meta-chip-row" style={{ marginBottom: 10 }}>
              {activeAlgorithm && (
                <span className="meta-chip">
                  <span className="meta-chip-label">Algorithm</span>
                  {activeAlgorithm}
                </span>
              )}
              {latest && (
                <span className="meta-chip">
                  <span className="meta-chip-label">Latest test</span>
                  {latest.source}
                </span>
              )}
            </div>
            {latest ? <Scores metrics={latest} /> : <p className="lab-note">Run a test for this training to see its performance here.</p>}
          </div>
        ) : (
          <p className="lab-note" style={{ marginTop: 12 }}>
            {loadError ? 'Model metrics unavailable.' : 'Loading active detector…'}
          </p>
        )}
      </section>

      <section className="panel lab-panel" aria-labelledby="model-lab-heading">
        <div className="section-head">
          <div>
            <h2 id="model-lab-heading">Model Lab</h2>
            <p>Compare detectors, train on large CSV datasets in the background, and benchmark saved runs.</p>
          </div>
          <FlaskConical size={18} />
        </div>

        {preloading || !catalog ? (
          loadError && !preloading ? (
            <p className="lab-note">Model Lab is unavailable.</p>
          ) : (
            <ModelLabSkeleton />
          )
        ) : (
          <>
            <div className="lab-grid">
              {catalog.defaults.map((model) => {
                const isActive = catalog.active === model.id
                return (
                  <article className="lab-card detector-card" key={model.id} data-active={isActive} title={model.description}>
                    <div className="detector-card-head">
                      <div className="detector-card-title">
                        <span className="channel-icon-box" data-enabled={isActive}>
                          <Cpu size={16} aria-hidden="true" />
                        </span>
                        <div>
                          <h3>{model.name}</h3>
                          <div className="detector-card-sub">
                            <span>Built-in</span>
                            <span aria-hidden="true">-</span>
                            <span>{model.benchmark_label}</span>
                          </div>
                        </div>
                      </div>
                      {isActive && (
                        <span className="status-chip status-chip-active">
                          <Check size={12} aria-hidden="true" /> Active
                        </span>
                      )}
                    </div>
                    {model.benchmark && <Scores metrics={model.benchmark} />}
                    {!readOnly && (
                      <div className="lab-card-foot">
                        <button
                          type="button"
                          className={isActive ? 'secondary-button' : 'mode-control'}
                          disabled={!!busy || isActive}
                          onClick={() => activate(model.id)}
                        >
                          {activatingId === model.id && <Loader2 size={13} className="spin-icon" aria-hidden="true" />}
                          {activatingId === model.id ? 'Switching…' : isActive ? 'Currently active' : 'Use as active detector'}
                        </button>
                      </div>
                    )}
                  </article>
                )
              })}
            </div>

            {!readOnly && <div className="lab-grid">
              <form className="channel-card" onSubmit={train}>
                <div className="channel-card-head">
                  <div className="channel-title-group">
                    <span className="channel-icon-box"><FlaskConical size={16} aria-hidden="true" /></span>
                    <div>
                      <h3>Train a model</h3>
                      <p className="channel-meta">UTF-8 CSV - Streaming background training (no row cap)</p>
                    </div>
                  </div>
                </div>
                <div className="channel-card-body">
                  <p className="lab-note">
                    Upload any size CSV with <code>Query</code> and <code>Label</code> columns (0 = normal, 1 = suspicious). Large datasets train non-blocking in the background.
                  </p>
                  <div className="field-row">
                    <label className="form-field">
                      <span>Training name</span>
                      <input name="name" required maxLength={80} placeholder="e.g. Prod WAF v2" />
                    </label>
                    <div className="form-field">
                      <span>Algorithm</span>
                      <ChoiceMenu
                        label="Algorithm"
                        value={algorithm}
                        onChange={setAlgorithm}
                        options={catalog.algorithms.map((item) => ({ value: item.id, label: item.name }))}
                      />
                    </div>
                  </div>
                  <div className="form-field">
                    <span>Training CSV</span>
                    <label className="file-dropzone">
                      <Upload size={15} aria-hidden="true" />
                      <span className={trainFileName ? 'file-dropzone-name' : undefined}>
                        {trainFileName || 'Choose a CSV file to upload…'}
                      </span>
                      <input
                        name="dataset"
                        type="file"
                        accept=".csv,text/csv"
                        required
                        onChange={(e) => setTrainFileName(e.target.files?.[0]?.name || '')}
                      />
                    </label>
                  </div>
                  <div className={strategy === 'random' && percent < 100 ? 'field-row-3' : 'field-row'}>
                    <label className="form-field">
                      <span>Training rows (%)</span>
                      <input
                        name="percent"
                        type="number"
                        min={1}
                        max={100}
                        value={percent}
                        onChange={(event) => setPercent(event.target.valueAsNumber || 0)}
                        required
                      />
                    </label>
                    <div className="form-field">
                      <span>Take rows from</span>
                      <ChoiceMenu
                        label="Take rows from"
                        value={strategy}
                        onChange={setStrategy}
                        disabled={percent === 100}
                        options={[
                          { value: 'random', label: 'Random' },
                          { value: 'first', label: 'Start' },
                          { value: 'last', label: 'End' },
                        ]}
                      />
                    </div>
                    {strategy === 'random' && percent < 100 && (
                      <label className="form-field">
                        <span>Random seed</span>
                        <input name="seed" type="number" defaultValue={42} required />
                      </label>
                    )}
                  </div>
                </div>
                <div className="channel-card-foot">
                  <button type="submit" className="primary-button">
                    Train and save
                  </button>
                </div>
              </form>

              <form className="channel-card" onSubmit={evaluate}>
                <div className="channel-card-head">
                  <div className="channel-title-group">
                    <span className="channel-icon-box"><Cpu size={16} aria-hidden="true" /></span>
                    <div>
                      <h3>Test a saved training</h3>
                      <p className="channel-meta">Evaluate holdout split or external CSV</p>
                    </div>
                  </div>
                </div>
                <div className="channel-card-body">
                  <div className="form-field">
                    <span>Saved training</span>
                    <ChoiceMenu
                      label="Training"
                      value={selected}
                      placeholder={catalog.runs.length ? 'Choose a training' : 'No custom trainings yet'}
                      disabled={!catalog.runs.length}
                      options={catalog.runs.map((run) => ({ value: run.id, label: run.name }))}
                      onChange={(id) => {
                        const run = catalog.runs.find((item) => item.id === id)
                        if (run) chooseRun(run)
                      }}
                    />
                  </div>
                  {current ? (
                    <>
                      <p className="lab-note">
                        {current.training_rows.toLocaleString()} training rows - {current.holdout_rows.toLocaleString()} holdout rows
                        {current.overlap ? ` - ${current.overlap} duplicates excluded` : ''}
                      </p>
                      <div className="form-field">
                        <span>Test data source</span>
                        <ChoiceMenu
                          label="Test data"
                          value={testSource}
                          onChange={setTestSource}
                          options={[
                            { value: 'holdout', label: 'Remaining rows from training CSV', disabled: !current.holdout_rows },
                            { value: 'file', label: 'Upload a different CSV' },
                          ]}
                        />
                      </div>
                      {testSource === 'file' && (
                        <div className="form-field">
                          <span>Test CSV</span>
                          <label className="file-dropzone">
                            <Upload size={15} aria-hidden="true" />
                            <span className={testFileName ? 'file-dropzone-name' : undefined}>
                              {testFileName || 'Choose a test CSV file…'}
                            </span>
                            <input
                              type="file"
                              name="dataset"
                              accept=".csv,text/csv"
                              required
                              onChange={(e) => setTestFileName(e.target.files?.[0]?.name || '')}
                            />
                          </label>
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="setup-steps">
                      <span className="setup-steps-title">How evaluation works</span>
                      <ol>
                        <li>Train a custom detector on the left using any labeled SQL query CSV.</li>
                        <li>Select your saved run above to score its holdout split or upload an unseen test CSV.</li>
                        <li>Compare precision, recall, F1, and confusion matrix before activating it live.</li>
                      </ol>
                    </div>
                  )}
                </div>
                <div className="channel-card-foot">
                  <button type="submit" className="primary-button" disabled={!!busy || !current}>
                    {busy === 'Testing…' && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    {busy === 'Testing…' ? busy : 'Run and save test'}
                  </button>
                </div>
              </form>
            </div>}

            <h3 className="lab-history-title">Training &amp; test history</h3>
            <p className="lab-note">
              Persisted in the embedded SQLite database alongside scan events and model evaluations.
            </p>

            {visibleJobs.length > 0 || catalog.runs.length > 0 ? (
              <div className="lab-grid">
                {visibleJobs.map((job) => {
                  const algName = catalog.algorithms.find((alg) => alg.id === job.algorithm)?.name
                  const isFailed = job.status === 'failed'
                  const activeStageIdx = stageIndex(isFailed ? (job.failed_stage ?? job.stage) : job.stage)
                  return (
                    <article
                      className="lab-card detector-card train-job-card"
                      key={job.id}
                      data-status={job.status}
                    >
                      <div className="detector-card-head">
                        <div className="detector-card-title">
                          <span className="channel-icon-box" data-enabled={job.status === 'running' || job.status === 'queued'}>
                            {job.status === 'running' || job.status === 'queued' ? (
                              <Loader2 size={16} className="spin-icon" aria-hidden="true" />
                            ) : (
                              <AlertCircle size={16} aria-hidden="true" />
                            )}
                          </span>
                          <div>
                            <h3>{job.name}</h3>
                            <div className="detector-card-sub">
                              {algName && <span>{algName}</span>}
                              {algName && <span aria-hidden="true">-</span>}
                              <span>{job.file}</span>
                            </div>
                          </div>
                        </div>
                        <span className={'status-chip ' + (isFailed ? 'status-chip-failed' : 'status-chip-running')}>
                          {isFailed ? 'Failed' : job.status === 'queued' ? 'Queued' : `${Math.round(job.progress)}%`}
                        </span>
                      </div>

                      <div className="train-progress-wrap" aria-live="polite">
                        <div className="train-progress-head">
                          <strong>{isFailed ? `Failed at: ${job.failed_stage_label || job.stage_label}` : job.stage_label}</strong>
                          <span className="mono">{Math.round(job.progress)}%</span>
                        </div>
                        <div
                          className="train-progress-bar"
                          role="progressbar"
                          aria-valuenow={Math.round(job.progress)}
                          aria-valuemin={0}
                          aria-valuemax={100}
                          aria-label={`Training progress for ${job.name}`}
                        >
                          <div
                            className="train-progress-fill"
                            data-failed={isFailed}
                            style={{ transform: `scaleX(${Math.max(0.02, Math.min(1, job.progress / 100))})` }}
                          />
                        </div>
                        {!isFailed && job.detail && <p className="train-progress-detail">{job.detail}</p>}
                      </div>

                      <ol className="train-stages" aria-label="Training stages">
                        {STAGE_ORDER.map((step, idx) => {
                          const state = isFailed
                            ? idx < activeStageIdx
                              ? 'done'
                              : idx === activeStageIdx
                                ? 'failed'
                                : 'pending'
                            : idx < activeStageIdx
                              ? 'done'
                              : idx === activeStageIdx
                                ? 'active'
                                : 'pending'
                          return (
                            <li key={step.id} className="train-stage-item" data-state={state}>
                              <span className="train-stage-dot" aria-hidden="true" />
                              <span>{step.label}</span>
                            </li>
                          )
                        })}
                      </ol>

                      {isFailed && (
                        <div className="train-error-box" role="alert">
                          <AlertCircle size={14} aria-hidden="true" />
                          <div>
                            <strong>Training failed during {job.failed_stage_label || 'processing'}</strong>
                            <p>{job.error || job.detail || 'An unexpected error stopped training.'}</p>
                          </div>
                        </div>
                      )}

                      <div className="lab-card-foot lab-card-foot-split">
                        <span className="lab-note">
                          {job.rows_parsed > 0 ? `${job.rows_parsed.toLocaleString()} rows parsed` : 'Preparing dataset…'}
                        </span>
                        <button
                          type="button"
                          className="danger-button"
                          disabled={deletingId === job.id}
                          onClick={() => setPendingDeleteJob(job)}
                        >
                          {deletingId === job.id ? <Loader2 size={13} className="spin-icon" aria-hidden="true" /> : <Trash2 size={13} aria-hidden="true" />}
                          Delete
                        </button>
                      </div>
                    </article>
                  )
                })}

                {catalog.runs.map((run) => {
                  const isActive = catalog.active === run.id
                  const algName = catalog.algorithms.find((alg) => alg.id === run.algorithm)?.name
                  return (
                    <article className="lab-card detector-card" key={run.id} data-active={isActive}>
                      <div className="detector-card-head">
                        <div className="detector-card-title">
                          <span className="channel-icon-box" data-enabled={isActive}>
                            <FlaskConical size={16} aria-hidden="true" />
                          </span>
                          <div>
                            <h3>{run.name}</h3>
                            <div className="detector-card-sub">
                              {algName && <span>{algName}</span>}
                              {algName && <span aria-hidden="true">-</span>}
                              <span>{run.file}</span>
                            </div>
                          </div>
                        </div>
                        {isActive && (
                          <span className="status-chip status-chip-active">
                            <Check size={12} aria-hidden="true" /> Active
                          </span>
                        )}
                      </div>
                      <div className="meta-chip-row">
                        <span className="meta-chip">
                          <span className="meta-chip-label">Train</span>
                          {run.training_rows.toLocaleString()} ({run.percent}%)
                        </span>
                        <span className="meta-chip">
                          <span className="meta-chip-label">Split</span>
                          {run.strategy}{run.strategy === 'random' ? ` - ${run.seed}` : ''}
                        </span>
                        <span className="meta-chip">
                          <span className="meta-chip-label">Trained</span>
                          {absoluteTime(run.created)}
                        </span>
                      </div>
                      {!run.tests.length && <p className="lab-note">No tests saved yet.</p>}
                      {run.tests.map((test) => (
                        <div className="lab-test" key={test.id}>
                          <div className="lab-test-head">
                            <h4>{test.source}</h4>
                            <span className="meta-chip">
                              {absoluteTime(test.created)}
                              {test.excluded ? ` - ${test.excluded} overlap excluded` : ''}
                            </span>
                          </div>
                          <Scores metrics={test} />
                        </div>
                      ))}
                      {!readOnly && (
                        <div className="lab-card-foot lab-card-foot-split">
                          <button
                            type="button"
                            className={isActive ? 'secondary-button' : 'mode-control'}
                            disabled={!!busy || isActive || deletingId === run.id}
                            onClick={() => activate(run.id)}
                          >
                            {activatingId === run.id && <Loader2 size={13} className="spin-icon" aria-hidden="true" />}
                            {activatingId === run.id ? 'Switching…' : isActive ? 'Currently active' : 'Use as active detector'}
                          </button>
                          <button
                            type="button"
                            className="danger-button"
                            disabled={!!busy || deletingId === run.id}
                            onClick={() => setPendingDeleteRun(run)}
                          >
                            {deletingId === run.id ? <Loader2 size={13} className="spin-icon" aria-hidden="true" /> : <Trash2 size={13} aria-hidden="true" />}
                            Delete
                          </button>
                        </div>
                      )}
                    </article>
                  )
                })}
              </div>
            ) : (
              <p className="lab-note" style={{ marginTop: 8 }}>No trainings saved yet.</p>
            )}
          </>
        )}
      </section>

      <MlResearchPanel readOnly={readOnly} />

      {pendingDeleteJob && (
        <Dialog
          title={`Delete training "${pendingDeleteJob.name}"?`}
          close={() => !deletingId && setPendingDeleteJob(null)}
        >
          <div className="dialog-body">
            <p>
              {pendingDeleteJob.status === 'running' || pendingDeleteJob.status === 'queued'
                ? `Cancel and remove the active training job "${pendingDeleteJob.name}"? Any in-progress work will be discarded.`
                : `Remove the training job "${pendingDeleteJob.name}" from the history list?`}
            </p>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={!!deletingId}
                onClick={() => setPendingDeleteJob(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={!!deletingId}
                onClick={() => void removeTrainingJob(pendingDeleteJob)}
              >
                {deletingId === pendingDeleteJob.id ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : (
                  <Trash2 size={14} aria-hidden="true" />
                )}
                {deletingId === pendingDeleteJob.id ? 'Removing…' : 'Delete training'}
              </button>
            </div>
          </div>
        </Dialog>
      )}

      {pendingDeleteRun && (
        <Dialog
          title={`Delete custom model "${pendingDeleteRun.name}"?`}
          close={() => !deletingId && setPendingDeleteRun(null)}
        >
          <div className="dialog-body">
            <p>
              This permanently deletes the saved model <strong>{pendingDeleteRun.name}</strong> and all of its
              evaluation results. This action cannot be undone.
            </p>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={!!deletingId}
                onClick={() => setPendingDeleteRun(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={!!deletingId}
                onClick={() => void removeSavedRun(pendingDeleteRun)}
              >
                {deletingId === pendingDeleteRun.id ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : (
                  <Trash2 size={14} aria-hidden="true" />
                )}
                {deletingId === pendingDeleteRun.id ? 'Deleting…' : 'Delete model'}
              </button>
            </div>
          </div>
        </Dialog>
      )}
    </>
  )
}
