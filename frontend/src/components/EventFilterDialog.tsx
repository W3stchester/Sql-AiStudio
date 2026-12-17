import { Check } from 'lucide-react'
import { useMemo, useState, type KeyboardEvent } from 'react'
import { attackFamilies, emptyFilters, localDateTimeToIso, type EventFilters } from '../lib/eventFilters'
import type { TelemetrySourceOption } from '../types'
import ChoiceMenu from './ChoiceMenu'

const tabs = ['Record type', 'Source', 'Date & time', 'Alerts'] as const

export default function EventFilterDialog({ initialFilters, types, sources, apply }: {
  initialFilters: EventFilters
  types: string[]
  sources: TelemetrySourceOption[]
  apply: (filters: EventFilters) => void
}) {
  const [draft, setDraft] = useState(initialFilters)
  const [active, setActive] = useState(0)
  const from = draft.from ? localDateTimeToIso(draft.from) : undefined
  const until = draft.until ? localDateTimeToIso(draft.until, true) : undefined
  const invalidRange = (Boolean(draft.from) && !from) || (Boolean(draft.until) && !until) || Boolean(from && until && from >= until)
  const families = [...new Set([...attackFamilies, ...types, ...draft.attackType ? [draft.attackType] : []])].sort()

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
    if (!invalidRange) apply(draft.verdict === 'Normal' ? { ...draft, attackType: '' } : draft)
  }}>
    <div className="filter-tabs" role="tablist" aria-label="Event filters">
      {tabs.map((label, index) => <button type="button" role="tab" key={label} id={'event-filter-tab-' + index}
        aria-selected={active === index} aria-controls={'event-filter-panel-' + index} tabIndex={active === index ? 0 : -1}
        onKeyDown={moveTab} onClick={() => setActive(index)}>{label}</button>)}
    </div>
    <section className="filter-section" role="tabpanel" id="event-filter-panel-0" aria-labelledby="event-filter-tab-0" hidden={active !== 0}>
      <div className="field"><span>Record type</span><ChoiceMenu label="Record type" value={draft.verdict} options={[
        { value: 'all', label: 'All records' }, { value: 'Normal', label: 'Normal' }, { value: 'Suspicious', label: 'Suspicious' },
      ]} onChange={(verdict) => setDraft({ ...draft, verdict, attackType: verdict === 'Normal' ? '' : draft.attackType })} /></div>
      <div className="field"><span>Attack type</span><ChoiceMenu label="Attack type" value={draft.attackType} disabled={draft.verdict === 'Normal'}
        options={[{ value: '', label: 'All attack types' }, ...families.map((type) => ({ value: type, label: type }))]}
        onChange={(attackType) => setDraft({ ...draft, attackType })} /></div>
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
          onClick={() => setDraft({ ...draft, sources: [] })}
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
            onChange={(event) => setDraft({ ...draft, from: event.target.value })}
          />
        </label>
        <label className="form-field">
          <span>Through date &amp; time</span>
          <input
            type="datetime-local"
            value={draft.until}
            onChange={(event) => setDraft({ ...draft, until: event.target.value })}
          />
        </label>
      </div>
    </section>
    <section className="filter-section" role="tabpanel" id="event-filter-panel-3" aria-labelledby="event-filter-tab-3" hidden={active !== 3}>
      <div className="field"><span>Alert status</span><ChoiceMenu label="Alert status" value={draft.alerted} options={[
        { value: 'all', label: 'Any status' }, { value: '1', label: 'Alert sent' }, { value: '0', label: 'No alert sent' },
      ]} onChange={(alerted) => setDraft({ ...draft, alerted })} /></div>
    </section>
    {invalidRange && <p className="form-error" role="alert">Choose a valid time range. The end cannot precede the start.</p>}
    <div className="dialog-actions filter-actions">
      <button className="mode-control" type="button" onClick={() => setDraft(emptyFilters)}>Clear filters</button>
      <button className="primary-button" type="submit" disabled={!!invalidRange}>Apply filters</button>
    </div>
  </form>
}
