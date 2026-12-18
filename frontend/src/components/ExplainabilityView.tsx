import { AlertTriangle } from 'lucide-react'
import type { QueryExplanation } from '../types'

interface ExplainabilityViewProps {
  explanation: QueryExplanation | null | undefined
  loading?: boolean
  compact?: boolean
}

export default function ExplainabilityView({ explanation, loading = false, compact = false }: ExplainabilityViewProps) {
  if (loading) {
    return (
      <div className="xai-box" aria-live="polite">
        <span className="xai-caption">Computing token contributions…</span>
      </div>
    )
  }
  if (!explanation) return null

  const items = compact ? explanation.contributions.slice(0, 6) : explanation.contributions
  const maxAbs = items.reduce((max, item) => Math.max(max, Math.abs(item.weight)), 0.01)

  return (
    <div className="xai-box" aria-label="Prediction explainability">
      <div className="xai-head">
        <strong>Token attribution</strong>
        <span className="xai-method">
          {explanation.method === 'linear-tfidf-ngram' ? 'Linear TF-IDF n-grams' : 'Structural rule fallback'}
        </span>
      </div>

      {explanation.normalization_changed && (
        <div className="xai-norm">
          <span className="xai-norm-label">Normalized</span>
          <code className="mono">{explanation.normalized_query}</code>
        </div>
      )}

      {explanation.obfuscation_flags.length > 0 && (
        <p className="xai-flags">
          <AlertTriangle size={13} aria-hidden="true" />
          <span>
            Obfuscation detected: {explanation.obfuscation_flags.map((flag) => flag.replace(/_/g, ' ')).join(', ')}
          </span>
        </p>
      )}

      {items.length > 0 ? (
        <ul className="xai-list">
          {items.map((item) => {
            const pct = Math.max(8, Math.round((Math.abs(item.weight) / maxAbs) * 100))
            return (
              <li key={`${item.direction}-${item.token}`} className="xai-row">
                <code className="xai-token">{item.token}</code>
                <span className="xai-track" aria-hidden="true">
                  <span
                    className={`xai-fill ${item.direction === 'suspicious' ? 'xai-fill-risk' : 'xai-fill-safe'}`}
                    style={{ width: `${pct}%` }}
                  />
                </span>
                <span className={`xai-weight ${item.direction === 'suspicious' ? 'xai-text-risk' : 'xai-text-safe'}`}>
                  {item.weight > 0 ? '+' : ''}
                  {item.weight.toFixed(2)}
                </span>
              </li>
            )
          })}
        </ul>
      ) : (
        <p className="xai-empty">No high-weight lexical n-grams matched this input.</p>
      )}

      <p className="xai-footnote">
        Attack category uses post-detection regex rule tagging (not multi-class ML).
      </p>
    </div>
  )
}
