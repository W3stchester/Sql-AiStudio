import { Check } from 'lucide-react'
import { useMemo, useState, type CSSProperties, type KeyboardEvent } from 'react'
import {
  attackFamilies,
  emptyFilters,
  getRiskBoundsForVerdict,
  localDateTimeToIso,
  type EventFilters,
  type VerdictFilter,
} from '../lib/eventFilters'
import type { TelemetrySourceOption } from '../types'
import ChoiceMenu from './ChoiceMenu'

const tabs = ['Record type', 'Source', 'Date & time', 'Alerts'] as const

function clampRiskForVerdict(value: number, verdict: VerdictFilter): number {
  const bounds = getRiskBoundsForVerdict(verdict)
  if (!Number.isFinite(value)) return bounds.min
  return Math.max(bounds.min, Math.min(bounds.max, Math.round(value)))
}

export default function EventFilterDialog({ initialFilters, types, sources, apply }: {
  initialFilters: EventFilters
  types: string[]
  sources: TelemetrySourceOption[]
  apply: (filters: EventFilters) => void
}) {
  const [draft, setDraft] = useState<EventFilters>(() => ({
    ...initialFilters,
    attackType: initialFilters.verdict === 'Suspicious' ? initialFilters.attackType : '',
    minRisk: clampRiskForVerdict(initialFilters.minRisk ?? 0, initialFilters.verdict),
  }))
  const [riskInputText, setRiskInputText] = useState<string>(() =>
    String(clampRiskForVerdict(initialFilters.minRisk ?? 0, initialFilters.verdict)),
  )
  const [active, setActive] = useState(0)
  const from = draft.from ? localDateTimeToIso(draft.from) : undefined
  const until = draft.until ? localDateTimeToIso(draft.until, true) : undefined
  const invalidRange = (Boolean(draft.from) && !from) || (Boolean(draft.until) && !until) || Boolean(from && until && from >= until)
  const families = [...new Set([...attackFamilies, ...types, ...draft.attackType ? [draft.attackType] : []])].sort()

  const riskBounds = getRiskBoundsForVerdict(draft.verdict)
  const clampedRisk = clampRiskForVerdict(draft.minRisk, draft.verdict)
  const riskPct = riskBounds.max > riskBounds.min
    ? ((clampedRisk - riskBounds.min) / (riskBounds.max - riskBounds.min)) * 100
    : 0

  const sourceOptions = useMemo(() => {
    const map = new Map<string, TelemetrySourceOption>()
    for (const s of sources) map.set(s.id, s)
    for (const id of draft.sources) {
      if (!map.has(id)) {
        map.set(id, {
          id,
          label: id === 'query_scan' ? 'Query Scan' : id.replace(/^log:/, '').replace(/^log_name:/, ''),
          kind: id === 'query_scan' ? 'query_scan' : 'log',
          count: 0,
        })
      }
    }
    return Array.from(map.values())
  }, [sources, draft.sources])

  function handleVerdictChange(verdict: VerdictFilter) {
    const prevBounds = getRiskBoundsForVerdict(draft.verdict)
    const nextBounds = getRiskBoundsForVerdict(verdict)
    const nextRisk =
      draft.minRisk === prevBounds.min || draft.minRisk < nextBounds.min || draft.minRisk > nextBounds.max
        ? nextBounds.min
        : draft.minRisk
    setDraft((prev) => ({
      ...prev,
      verdict,
      attackType: verdict === 'Suspicious' ? prev.attackType : '',
      minRisk: nextRisk,
    }))
    setRiskInputText(String(nextRisk))
  }

  function updateRisk(value: number) {
    const clamped = clampRiskForVerdict(value, draft.verdict)
    setDraft((prev) => ({ ...prev, minRisk: clamped }))
    setRiskInputText(String(clamped))
  }

  function toggleSource(id: string) {
    setDraft((prev) => {
      const exists = prev.sources.includes(id)
      const next = exists ? prev.sources.filter((s) => s !== id) : [...prev.sources, id]
      return { ...prev, sources: next }
    })
  }

  function moveTab(event: KeyboardEvent<HTMLButtonElement>) {
    let next = active
    if (event.key === 'ArrowRight') next = (active + 1) % tabs.length
    else if (event.key === 'ArrowLeft') next = (active + tabs.length - 1) % tabs.length
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = tabs.length - 1
    else return
    event.preventDefault()
    setActive(next)
    document.getElementById('event-filter-tab-' + next)?.focus()
  }

  return <form className="dialog-body filter-dialog" onSubmit={(event) => {
    event.preventDefault()
    if (!invalidRange) {
      apply({
        ...draft,
        attackType: draft.verdict === 'Suspicious' ? draft.attackType : '',
        minRisk: clampRiskForVerdict(draft.minRisk, draft.verdict),
      })
    }
  }}>
    <div className="filter-tabs" role="tablist" aria-label="Event filters">
      {tabs.map((label, index) => <button type="button" role="tab" key={label} id={'event-filter-tab-' + index}
        aria-selected={active === index} aria-controls={'event-filter-panel-' + index} tabIndex={active === index ? 0 : -1}
        onKeyDown={moveTab} onClick={() => setActive(index)}>{label}</button>)}
    </div>

    <div className="filter-panels-stage">
      <section className="filter-section" role="tabpanel" id="event-filter-panel-0" aria-labelledby="event-filter-tab-0" hidden={active !== 0}>
        <div className="field"><span>Record type</span><ChoiceMenu label="Record type" value={draft.verdict} options={[
          { value: 'all', label: 'All records' }, { value: 'Normal', label: 'Normal' }, { value: 'Suspicious', label: 'Suspicious' },
        ]} onChange={handleVerdictChange} /></div>

        <div className="field" data-disabled={draft.verdict !== 'Suspicious'}>
          <span>Attack type</span>
          <ChoiceMenu
            label="Attack type"
            value={draft.verdict === 'Suspicious' ? draft.attackType : ''}
            disabled={draft.verdict !== 'Suspicious'}
            options={[{ value: '', label: 'All attack types' }, ...families.map((type) => ({ value: type, label: type }))]}
            onChange={(attackType) => setDraft((prev) => ({ ...prev, attackType }))}
          />
        </div>

        <div className="alert-threshold-box filter-threshold-box">
          <div className="alert-threshold-copy">
            <strong>Minimum risk score</strong>
            <small>
              {draft.verdict === 'Suspicious'
                ? 'Filter Suspicious detections from 50% to 100%.'
                : draft.verdict === 'Normal'
                  ? 'Filter Normal detections from 0% to 50%.'
                  : 'Filter all detections from 0% to 100%.'}
            </small>
          </div>
          <div className="alert-threshold-controls">
            <input
              type="range"
              className="alert-threshold-slider"
              aria-label="Filter minimum risk score percentage"
              min={riskBounds.min}
              max={riskBounds.max}
              step={1}
              value={clampedRisk}
              style={{ '--risk-pct': `${riskPct}%` } as CSSProperties}
              onChange={(e) => updateRisk(e.target.valueAsNumber || riskBounds.min)}
            />
            <label className="alert-threshold-input-wrap" aria-label="Filter minimum risk score percentage input">
              <input
                type="number"
                min={riskBounds.min}
                max={riskBounds.max}
                step={1}
                value={riskInputText}
                onChange={(e) => {
                  const raw = e.target.value
                  setRiskInputText(raw)
                  if (raw === '') return
                  const num = Number(raw)
                  if (Number.isFinite(num)) {
                    const rounded = Math.round(num)
                    if (rounded >= riskBounds.min && rounded <= riskBounds.max) {
                      setDraft((prev) => ({ ...prev, minRisk: rounded }))
                    }
                  }
                }}
                onBlur={() => {
                  const parsed = Number(riskInputText)
                  updateRisk(riskInputText.trim() === '' || !Number.isFinite(parsed) ? riskBounds.min : parsed)
                }}
              />
              <span>%</span>
            </label>
          </div>
        </div>
      </section>

      <section className="filter-section" role="tabpanel" id="event-filter-panel-1" aria-labelledby="event-filter-tab-1" hidden={active !== 1}>
        <div className="filter-source-head">
          <span>Event origin</span>
          <small>
            {draft.sources.length === 0
              ? 'All sources shown (select one or more to narrow)'
              : `${draft.sources.length} source${draft.sources.length === 1 ? '' : 's'} selected`}
          </small>
        </div>
        <div className="filter-source-list" role="group" aria-label="Filter by event source">
          <button
            type="button"
            className="filter-source-item"
            aria-pressed={draft.sources.length === 0}
            data-selected={draft.sources.length === 0}
            onClick={() => setDraft((prev) => ({ ...prev, sources: [] }))}
          >
            <span className="export-check" aria-hidden="true">
              {draft.sources.length === 0 && <Check size={11} strokeWidth={2.8} />}
            </span>
            <span className="filter-source-copy">
              <strong>All sources</strong>
              <small>Query Scan &amp; every monitored log source</small>
            </span>
          </button>

          {sourceOptions.map((option) => {
            const checked = draft.sources.includes(option.id)
            return (
              <button
                type="button"
                key={option.id}
                className="filter-source-item"
                aria-pressed={checked}
                data-selected={checked}
                onClick={() => toggleSource(option.id)}
              >
                <span className="export-check" aria-hidden="true">
                  {checked && <Check size={11} strokeWidth={2.8} />}
                </span>
                <span className="filter-source-copy">
                  <strong>{option.label}</strong>
                  {option.sublabel && <small className="mono">{option.sublabel}</small>}
                </span>
                <span className="filter-source-count tabular-nums">{option.count.toLocaleString()}</span>
              </button>
            )
          })}
        </div>
      </section>

      <section className="filter-section" role="tabpanel" id="event-filter-panel-2" aria-labelledby="event-filter-tab-2" hidden={active !== 2}>
        <div className="pref-date-pair">
          <label className="form-field">
            <span>From date &amp; time</span>
            <input
              type="datetime-local"
              value={draft.from}
              onChange={(event) => setDraft((prev) => ({ ...prev, from: event.target.value }))}
            />
          </label>
          <label className="form-field">
            <span>Through date &amp; time</span>
            <input
              type="datetime-local"
              value={draft.until}
              onChange={(event) => setDraft((prev) => ({ ...prev, until: event.target.value }))}
            />
          </label>
        </div>
        {invalidRange && <p className="form-error" role="alert">Choose a valid time range. The end cannot precede the start.</p>}
      </section>

      <section className="filter-section" role="tabpanel" id="event-filter-panel-3" aria-labelledby="event-filter-tab-3" hidden={active !== 3}>
        <div className="field"><span>Alert status</span><ChoiceMenu label="Alert status" value={draft.alerted} options={[
          { value: 'all', label: 'Any status' }, { value: '1', label: 'Alert sent' }, { value: '0', label: 'No alert sent' },
        ]} onChange={(alerted) => setDraft((prev) => ({ ...prev, alerted }))} /></div>
      </section>
    </div>

    <div className="dialog-actions filter-actions">
      <button className="mode-control" type="button" onClick={() => { setDraft(emptyFilters); setRiskInputText('0') }}>Clear filters</button>
      <button className="primary-button" type="submit" disabled={!!invalidRange}>Apply filters</button>
    </div>
  </form>
}
