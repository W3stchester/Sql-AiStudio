import { useEffect, useState } from 'react'
import { Activity, BarChart3, CheckCircle2, FlaskConical, Info, Loader2, Play, RefreshCw, ShieldCheck, Sliders } from 'lucide-react'
import { getResearchBenchmark, postRunE2eLab, runResearchBenchmark } from '../lib/api'
import { toast } from '../lib/toastStore'
import type { LabRunReport, ResearchBenchmark, ResearchModelMetrics } from '../types'

type ResearchTab = 'overview' | 'threshold' | 'obfuscation' | 'lab'

const MODEL_COLORS: Record<string, string> = {
  'regex-baseline': '#94a3b8',
  logistic: '#60a5fa',
  svm: '#34d399',
  bayes: '#f59e0b',
  forest: '#c084fc',
}

function buildPolyline(points: Array<{ x: number; y: number }>, width: number, height: number, pad: number): string {
  const innerW = width - pad * 2
  const innerH = height - pad * 2
  return points
    .map((p) => {
      const px = pad + Math.max(0, Math.min(1, p.x)) * innerW
      const py = pad + (1 - Math.max(0, Math.min(1, p.y))) * innerH
      return `${px.toFixed(1)},${py.toFixed(1)}`
    })
    .join(' ')
}

function CurvePlot({
  title,
  xLabel,
  yLabel,
  models,
  kind,
}: {
  title: string
  xLabel: string
  yLabel: string
  models: ResearchModelMetrics[]
  kind: 'roc' | 'pr'
}) {
  const W = 420
  const H = 250
  const PAD = 44
  const ticks = [0, 0.25, 0.5, 0.75, 1]

  return (
    <div className="research-chart-card">
      <div className="research-chart-head">
        <h4>{title}</h4>
      </div>
      <svg className="research-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={title}>
        {ticks.map((tick) => {
          const x = PAD + tick * (W - PAD * 2)
          const y = PAD + (1 - tick) * (H - PAD * 2)
          return (
            <g key={tick}>
              <line x1={PAD} y1={y} x2={W - PAD} y2={y} stroke="rgba(148,163,184,0.12)" strokeWidth="1" />
              <line x1={x} y1={PAD} x2={x} y2={H - PAD} stroke="rgba(148,163,184,0.08)" strokeWidth="1" />
              <text x={PAD - 8} y={y + 4} textAnchor="end" className="research-axis-tick">
                {tick.toFixed(2)}
              </text>
              <text x={x} y={H - PAD + 16} textAnchor="middle" className="research-axis-tick">
                {tick.toFixed(2)}
              </text>
            </g>
          )
        })}

        {kind === 'roc' && (
          <line
            x1={PAD}
            y1={H - PAD}
            x2={W - PAD}
            y2={PAD}
            stroke="rgba(148,163,184,0.28)"
            strokeDasharray="4 4"
            strokeWidth="1.2"
          />
        )}

        {models.map((model) => {
          const pts =
            kind === 'roc'
              ? model.roc_curve.map((p) => ({ x: p.fpr, y: p.tpr }))
              : model.pr_curve.map((p) => ({ x: p.recall, y: p.precision }))
          if (pts.length < 2) return null
          return (
            <polyline
              key={model.id}
              fill="none"
              stroke={MODEL_COLORS[model.id] || '#60a5fa'}
              strokeWidth={model.kind === 'rule-based' ? '1.8' : '2.2'}
              strokeDasharray={model.kind === 'rule-based' ? '5 4' : undefined}
              points={buildPolyline(pts, W, H, PAD)}
            />
          )
        })}

        <text x={(W + PAD - 12) / 2} y={H - 4} textAnchor="middle" className="research-axis-label">
          {xLabel}
        </text>
        <text
          x={12}
          y={H / 2 - 4}
          textAnchor="middle"
          className="research-axis-label"
          transform={`rotate(-90 12 ${H / 2 - 4})`}
        >
          {yLabel}
        </text>
      </svg>

      <div className="research-legend">
        {models.map((model) => (
          <span key={model.id} className="research-legend-item">
            <span
              className="research-legend-swatch"
              style={{
                background: MODEL_COLORS[model.id] || '#60a5fa',
                opacity: model.kind === 'rule-based' ? 0.75 : 1,
              }}
            />
            <span>{model.name}</span>
            <strong className="mono">
              {kind === 'roc' ? model.roc_auc.toFixed(4) : model.pr_auc.toFixed(4)}
            </strong>
          </span>
        ))}
      </div>
    </div>
  )
}

export default function MlResearchPanel({ readOnly = false }: { readOnly?: boolean }) {
  const [data, setData] = useState<ResearchBenchmark | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [tab, setTab] = useState<ResearchTab>('overview')
  const [runningBench, setRunningBench] = useState(false)
  const [selectedModelId, setSelectedModelId] = useState('logistic')
  const [selectedThreshold, setSelectedThreshold] = useState(0.5)
  const [labReport, setLabReport] = useState<LabRunReport | null>(null)
  const [labRunning, setLabRunning] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    getResearchBenchmark(controller.signal)
      .then((res) => {
        setData(res)
        const defModel = res.models.find((m) => m.id === 'logistic') ?? res.models[0]
        if (defModel) {
          setSelectedModelId(defModel.id)
          setSelectedThreshold(defModel.recommended_threshold.threshold)
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Research evaluation unavailable.')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [])

  async function handleRegenerate() {
    setRunningBench(true)
    try {
      const next = await runResearchBenchmark()
      setData(next)
      toast.success('Benchmark updated', `Evaluated ${next.models.length} models with scikit-learn ${next.sklearn_version ?? ''}.`)
    } catch (err) {
      toast.error('Benchmark failed', err instanceof Error ? err.message : 'Could not run evaluation.')
    } finally {
      setRunningBench(false)
    }
  }

  async function handleRunLab() {
    setLabRunning(true)
    try {
      const report = await postRunE2eLab()
      setLabReport(report)
      toast.success('End-to-end lab complete', `${report.passed_cases}/${report.total_cases} scenarios passed.`)
    } catch (err) {
      toast.error('Lab run failed', err instanceof Error ? err.message : 'Could not execute sandboxed lab.')
    } finally {
      setLabRunning(false)
    }
  }

  const activeModel = data?.models.find((m) => m.id === selectedModelId) ?? data?.models[0] ?? null
  const activeThresholdRow =
    activeModel?.thresholds.find((t) => Math.abs(t.threshold - selectedThreshold) < 0.001) ??
    activeModel?.thresholds.find((t) => Math.abs(t.threshold - 0.5) < 0.001) ??
    activeModel?.recommended_threshold ??
    null

  const runtimeLabel = data?.runtime?.sklearn_available
    ? `scikit-learn ${data.runtime.sklearn_version || data.sklearn_version || ''}`.trim()
    : data?.sklearn_version
      ? `scikit-learn ${data.sklearn_version} (cached)`
      : 'Python stdlib fallback'

  return (
    <section className="panel extra-panel research-section" aria-label="Evaluation and research benchmarks">
      <div className="section-head">
        <div>
          <h2>Evaluation &amp; research benchmarks</h2>
          <p>
            Regex/WAF baseline comparison, ROC/PR curves, 5-fold cross-validation, threshold tuning, obfuscation ablation, and safe E2E lab verification.
          </p>
        </div>
        <div className="research-head-actions">
          <span className="runtime-tag" data-sklearn={Boolean(data?.runtime?.sklearn_available)}>
            <ShieldCheck size={13} aria-hidden="true" />
            {runtimeLabel}
          </span>
          {!readOnly && (
            <button
              type="button"
              className="secondary-button"
              disabled={runningBench || loading}
              onClick={() => void handleRegenerate()}
            >
              {runningBench ? <Loader2 size={13} className="spin-icon" aria-hidden="true" /> : <RefreshCw size={13} aria-hidden="true" />}
              {runningBench ? 'Running…' : 'Re-run benchmark'}
            </button>
          )}
        </div>
      </div>

      <div className="pref-subtabs research-subtabs" role="tablist" aria-label="Research sections">
        {[
          { id: 'overview' as const, label: 'Baseline & Curves', Icon: BarChart3 },
          { id: 'threshold' as const, label: 'Threshold Tuning', Icon: Sliders },
          { id: 'obfuscation' as const, label: 'Obfuscation Ablation', Icon: Activity },
          { id: 'lab' as const, label: 'End-to-End Lab', Icon: FlaskConical },
        ].map(({ id, label, Icon }) => (
          <button
            key={id}
            type="button"
            role="tab"
            className="pref-subtab"
            aria-selected={tab === id}
            data-active={tab === id}
            onClick={() => setTab(id)}
          >
            <Icon size={14} aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {loading ? (
        <p className="lab-note">Loading scientific evaluation benchmarks…</p>
      ) : error || !data ? (
        <p className="lab-note">{error || 'No benchmark data available yet.'}</p>
      ) : (
        <>
          {tab === 'overview' && (
            <div className="research-stack">
              <div className="research-meta-line">
                <span>Dataset: <strong>{data.dataset.file}</strong></span>
                <span>Unique rows: <strong className="mono">{data.dataset.unique_rows.toLocaleString()}</strong> ({data.dataset.duplicates_removed} duplicates removed)</span>
                <span>Split: <strong>{data.dataset.split}</strong></span>
              </div>

              <div className="research-table-wrap">
                <table className="research-table">
                  <thead>
                    <tr>
                      <th>Detector</th>
                      <th>Accuracy</th>
                      <th>Precision</th>
                      <th>Recall</th>
                      <th>F1</th>
                      <th>FPR</th>
                      <th>ROC-AUC</th>
                      <th>PR-AUC</th>
                      <th>5-Fold CV (F1)</th>
                      <th>Latency</th>
                      <th>Size</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.models.map((m) => (
                      <tr key={m.id} data-baseline={m.kind === 'rule-based'}>
                        <td>
                          <span className="research-model-name">
                            <span
                              className="research-legend-swatch"
                              style={{ background: MODEL_COLORS[m.id] || '#60a5fa' }}
                            />
                            {m.name}
                          </span>
                        </td>
                        <td className="mono">{m.accuracy.toFixed(2)}%</td>
                        <td className="mono">{m.precision.toFixed(2)}%</td>
                        <td className="mono">{m.recall.toFixed(2)}%</td>
                        <td className="mono"><strong>{m.f1.toFixed(2)}%</strong></td>
                        <td className="mono">{m.fpr.toFixed(2)}%</td>
                        <td className="mono">{m.roc_auc.toFixed(4)}</td>
                        <td className="mono">{m.pr_auc.toFixed(4)}</td>
                        <td className="mono">
                          {m.cv_5fold ? `${m.cv_5fold.mean_f1.toFixed(2)}% ±${m.cv_5fold.std_f1.toFixed(2)}` : '—'}
                        </td>
                        <td className="mono">{m.latency_ms.toFixed(3)} ms</td>
                        <td className="mono">{m.model_size_kb.toFixed(1)} KB</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="research-charts-grid">
                <CurvePlot
                  title="ROC Curve (TPR vs FPR)"
                  xLabel="False Positive Rate"
                  yLabel="True Positive Rate"
                  models={data.models}
                  kind="roc"
                />
                <CurvePlot
                  title="Precision-Recall Curve"
                  xLabel="Recall"
                  yLabel="Precision"
                  models={data.models}
                  kind="pr"
                />
              </div>

              <div className="research-disclosure">
                <Info size={15} aria-hidden="true" />
                <div>
                  <strong>Attack-type classification note ({data.attack_type_disclosure.method}):</strong>{' '}
                  {data.attack_type_disclosure.summary}
                  <div className="research-dist-line">
                    {data.attack_type_disclosure.distribution.slice(0, 6).map((item) => (
                      <span key={item.type} className="mono">
                        {item.type}: {item.count.toLocaleString()}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}

          {tab === 'threshold' && activeModel && activeThresholdRow && (
            <div className="research-stack">
              <div className="threshold-controls">
                <div className="threshold-model-list" role="tablist" aria-label="Select model for threshold tuning">
                  {data.models.map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      className={`threshold-model-btn ${m.id === activeModel.id ? 'is-active' : ''}`}
                      onClick={() => {
                        setSelectedModelId(m.id)
                        setSelectedThreshold(m.recommended_threshold.threshold)
                      }}
                    >
                      {m.name}
                    </button>
                  ))}
                </div>

                <div className="threshold-slider-card">
                  <div className="threshold-slider-head">
                    <div>
                      <strong>Decision threshold: <span className="mono">{selectedThreshold.toFixed(2)}</span></strong>
                      <p className="lab-note">
                        Recommended low-FPR threshold (FPR ≤ 1%):{' '}
                        <button
                          type="button"
                          className="link-inline"
                          onClick={() => setSelectedThreshold(activeModel.recommended_threshold.threshold)}
                        >
                          {activeModel.recommended_threshold.threshold.toFixed(2)}
                        </button>{' '}
                        (Recall {activeModel.recommended_threshold.recall.toFixed(2)}%, FPR {activeModel.recommended_threshold.fpr.toFixed(2)}%)
                      </p>
                    </div>
                  </div>
                  <input
                    type="range"
                    className="threshold-range"
                    min={0.3}
                    max={0.95}
                    step={0.05}
                    value={selectedThreshold}
                    aria-label="Decision threshold"
                    onChange={(e) => setSelectedThreshold(Number(e.target.value))}
                  />
                  <div className="threshold-kpi-grid">
                    <div className="threshold-kpi"><span>Precision</span><strong className="mono">{activeThresholdRow.precision.toFixed(2)}%</strong></div>
                    <div className="threshold-kpi"><span>Recall</span><strong className="mono">{activeThresholdRow.recall.toFixed(2)}%</strong></div>
                    <div className="threshold-kpi"><span>F1 Score</span><strong className="mono">{activeThresholdRow.f1.toFixed(2)}%</strong></div>
                    <div className="threshold-kpi"><span>False Positive Rate</span><strong className="mono">{activeThresholdRow.fpr.toFixed(2)}%</strong></div>
                    <div className="threshold-kpi"><span>FP / FN</span><strong className="mono">{activeThresholdRow.confusion.fp} / {activeThresholdRow.confusion.fn}</strong></div>
                  </div>
                </div>
              </div>

              <div className="research-table-wrap">
                <table className="research-table">
                  <thead>
                    <tr>
                      <th>Threshold</th>
                      <th>Accuracy</th>
                      <th>Precision</th>
                      <th>Recall</th>
                      <th>F1</th>
                      <th>FPR</th>
                      <th>TP</th>
                      <th>FP</th>
                      <th>TN</th>
                      <th>FN</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeModel.thresholds.map((row) => (
                      <tr
                        key={row.threshold}
                        data-selected={Math.abs(row.threshold - selectedThreshold) < 0.001}
                        onClick={() => setSelectedThreshold(row.threshold)}
                        style={{ cursor: 'pointer' }}
                      >
                        <td className="mono"><strong>{row.threshold.toFixed(2)}</strong></td>
                        <td className="mono">{row.accuracy.toFixed(2)}%</td>
                        <td className="mono">{row.precision.toFixed(2)}%</td>
                        <td className="mono">{row.recall.toFixed(2)}%</td>
                        <td className="mono">{row.f1.toFixed(2)}%</td>
                        <td className="mono">{row.fpr.toFixed(2)}%</td>
                        <td className="mono">{row.confusion.tp}</td>
                        <td className="mono">{row.confusion.fp}</td>
                        <td className="mono">{row.confusion.tn}</td>
                        <td className="mono">{row.confusion.fn}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === 'obfuscation' && (
            <div className="research-stack">
              <div className="obf-summary-grid">
                {[
                  { label: 'Regex Baseline (Raw)', m: data.obfuscation.suite_regex_raw },
                  { label: 'Regex Baseline (Normalized)', m: data.obfuscation.suite_regex_normalized },
                  { label: 'Logistic ML (Raw)', m: data.obfuscation.suite_ml_raw },
                  { label: 'Logistic ML (Normalized)', m: data.obfuscation.suite_ml_normalized, highlight: true },
                ].map(({ label, m, highlight }) => (
                  <div key={label} className="obf-card" data-highlight={Boolean(highlight)}>
                    <span className="obf-card-label">{label}</span>
                    <strong className="mono obf-card-f1">{m.f1.toFixed(2)}% F1</strong>
                    <div className="obf-card-sub mono">
                      <span>Recall {m.recall.toFixed(1)}%</span>
                      <span>FPR {m.fpr.toFixed(1)}%</span>
                    </div>
                  </div>
                ))}
              </div>

              <div className="research-table-wrap">
                <table className="research-table">
                  <thead>
                    <tr>
                      <th>Obfuscation Category</th>
                      <th>Samples</th>
                      <th>Regex Raw</th>
                      <th>Regex Normalized</th>
                      <th>ML Raw</th>
                      <th>ML Normalized</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.obfuscation.by_category.map((cat) => (
                      <tr key={cat.category}>
                        <td><strong>{cat.category}</strong></td>
                        <td className="mono">{cat.samples}</td>
                        <td className="mono">{cat.regex_raw.toFixed(1)}%</td>
                        <td className="mono">{cat.regex_normalized.toFixed(1)}%</td>
                        <td className="mono">{cat.ml_raw.toFixed(1)}%</td>
                        <td className="mono"><strong>{cat.ml_normalized.toFixed(1)}%</strong></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="research-table-wrap">
                <table className="research-table">
                  <thead>
                    <tr>
                      <th>Sample Payload</th>
                      <th>Normalized</th>
                      <th>Regex</th>
                      <th>ML Raw</th>
                      <th>ML Norm</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.obfuscation.samples.map((s) => (
                      <tr key={s.query}>
                        <td className="mono research-sample-cell">{s.query}</td>
                        <td className="mono research-sample-cell">{s.normalized}</td>
                        <td className="mono">{(s.regex_raw * 100).toFixed(0)}%</td>
                        <td className="mono">{(s.ml_raw * 100).toFixed(0)}%</td>
                        <td className="mono"><strong>{(s.ml_normalized * 100).toFixed(0)}%</strong></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === 'lab' && (
            <div className="research-stack">
              <div className="research-disclosure">
                <ShieldCheck size={15} aria-hidden="true" />
                <div>
                  <strong>Isolated End-to-End Test Lab (safe sandbox):</strong> Sends realistic benign, classic SQLi,
                  obfuscated SQLi, and repeat-attacker traffic through SQL-Sniffer&apos;s live detector, token explainer,
                  and temporary IP block logic against an isolated <code>:memory:</code> SQLite target using strictly
                  parameterized queries.
                </div>
              </div>

              {!readOnly && (
                <div>
                  <button
                    type="button"
                    className="primary-button"
                    disabled={labRunning}
                    onClick={() => void handleRunLab()}
                  >
                    {labRunning ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <Play size={14} aria-hidden="true" />}
                    {labRunning ? 'Running E2E lab…' : 'Run Isolated E2E Lab'}
                  </button>
                </div>
              )}

              {labReport && (
                <>
                  <div className="obf-summary-grid">
                    <div className="obf-card" data-highlight={labReport.passed_cases === labReport.total_cases}>
                      <span className="obf-card-label">Scenarios passed</span>
                      <strong className="mono obf-card-f1">{labReport.passed_cases}/{labReport.total_cases}</strong>
                      <div className="obf-card-sub">
                        <CheckCircle2 size={12} aria-hidden="true" />
                        <span>Sandbox: {labReport.sandbox_engine}</span>
                      </div>
                    </div>
                    <div className="obf-card">
                      <span className="obf-card-label">Attacks caught</span>
                      <strong className="mono obf-card-f1">{labReport.attacks_caught}/{labReport.attack_cases}</strong>
                      <div className="obf-card-sub"><span>False positives: {labReport.false_positives}</span></div>
                    </div>
                    <div className="obf-card">
                      <span className="obf-card-label">Repeat IP blocks</span>
                      <strong className="mono obf-card-f1">{labReport.blocked_repeat_hits}</strong>
                      <div className="obf-card-sub"><span>Blocked before query execution</span></div>
                    </div>
                    <div className="obf-card">
                      <span className="obf-card-label">SQL prevention</span>
                      <strong className="obf-card-f1">Parameterized</strong>
                      <div className="obf-card-sub"><span>0 unauthorized rows leaked</span></div>
                    </div>
                  </div>

                  <div className="research-table-wrap">
                    <table className="research-table">
                      <thead>
                        <tr>
                          <th>Scenario</th>
                          <th>Payload</th>
                          <th>Verdict</th>
                          <th>Risk</th>
                          <th>Action</th>
                          <th>DB Rows</th>
                          <th>Latency</th>
                        </tr>
                      </thead>
                      <tbody>
                        {labReport.cases.map((c) => (
                          <tr key={c.id}>
                            <td>
                              <strong>{c.label}</strong>
                              <div className="lab-note">{c.source_ip} · {c.method} {c.path}</div>
                            </td>
                            <td className="mono research-sample-cell">{c.input}</td>
                            <td>{c.verdict}</td>
                            <td className="mono">{(c.confidence * 100).toFixed(1)}%</td>
                            <td className="mono">{c.action_taken.replace(/_/g, ' ')}</td>
                            <td className="mono">{c.parameterized_rows_returned}</td>
                            <td className="mono">{c.latency_ms.toFixed(1)} ms</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </div>
          )}
        </>
      )}
    </section>
  )
}
