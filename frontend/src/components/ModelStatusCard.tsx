import { Activity, Cpu, Database, Lock, ShieldCheck, ShieldOff } from 'lucide-react'
import { thousands } from '../lib/format'
import type { HealthResponse } from '../types'

const ALGORITHM_LABELS: Record<string, string> = {
  logistic: 'Logistic Regression',
  'naive-bayes': 'Naive Bayes',
  'linear-svm': 'Linear SVM',
  'random-forest': 'Random Forest',
}

export default function ModelStatusCard({
  health,
  loading,
}: {
  health: HealthResponse | null
  loading: boolean
}) {
  const state: 'ready' | 'loading' | 'offline' = health?.model_loaded
    ? 'ready'
    : loading && !health
      ? 'loading'
      : 'offline'

  const statusLabel =
    state === 'ready'
      ? 'Loaded & Ready'
      : state === 'loading'
        ? 'Initializing detector…'
        : 'Detector unavailable'

  const statusSub =
    state === 'ready'
      ? 'Real-time SQL injection scoring pipeline is armed and accepting queries.'
      : state === 'loading'
        ? 'Checking backend model runtime and SQLite persistence state…'
        : 'The detection engine is currently unreachable or not loaded.'

  const activeName = health?.active_model_name || 'Default Logistic Regression'
  const activeAlgorithm = health?.active_model_algorithm
    ? ALGORITHM_LABELS[health.active_model_algorithm] ?? health.active_model_algorithm
    : 'Logistic Regression'
  const modelKind = health?.active_model_kind === 'custom' ? 'Custom trained' : 'Built-in baseline'
  const customCount = health?.custom_models_count ?? 0
  const eventsCount = health?.events_count ?? 0
  const dbEngine =
    !health?.db_engine || health.db_engine.toLowerCase() === 'sqlite' ? 'SQLite (WAL)' : health.db_engine

  return (
    <section
      className="panel model-status-hero"
      data-state={state}
      aria-label="Active detector status"
    >
      <div className="model-status-left">
        <div className="model-status-orb" data-state={state} aria-hidden="true">
          <svg viewBox="0 0 64 64" className="model-status-ring">
            <circle cx="32" cy="32" r="27" className="model-status-ring-track" />
            <circle
              cx="32"
              cy="32"
              r="27"
              className="model-status-ring-arc"
              strokeDasharray="169.6"
              strokeDashoffset={state === 'ready' ? '0' : state === 'loading' ? '96' : '142'}
            />
          </svg>
          <span className="model-status-orb-icon">
            {state === 'ready' ? (
              <ShieldCheck size={22} strokeWidth={2.1} />
            ) : state === 'loading' ? (
              <Activity size={22} strokeWidth={2.1} />
            ) : (
              <ShieldOff size={22} strokeWidth={2.1} />
            )}
          </span>
        </div>

        <div className="model-status-copy">
          <div className="model-status-topline">
            <span className="model-status-badge" data-state={state}>
              <i aria-hidden="true" />
              {statusLabel}
            </span>
            <span className="model-status-kind">{modelKind}</span>
          </div>
          <h2 className="model-status-name">{activeName}</h2>
          <p className="model-status-desc">{statusSub}</p>
        </div>
      </div>

      <dl className="model-status-telemetry">
        <div className="model-status-stat">
          <dt>
            <Cpu size={13} aria-hidden="true" />
            Algorithm
          </dt>
          <dd>{activeAlgorithm}</dd>
        </div>
        <div className="model-status-stat">
          <dt>
            <Database size={13} aria-hidden="true" />
            Persistence
          </dt>
          <dd>{dbEngine}</dd>
        </div>
        <div className="model-status-stat">
          <dt>
            <Lock size={13} aria-hidden="true" />
            Secrets at rest
          </dt>
          <dd>AES-256-GCM</dd>
        </div>
        <div className="model-status-stat">
          <dt>
            <Activity size={13} aria-hidden="true" />
            Stored data
          </dt>
          <dd className="mono">
            {thousands(eventsCount)} events - {thousands(customCount)} custom
          </dd>
        </div>
      </dl>
    </section>
  )
}
