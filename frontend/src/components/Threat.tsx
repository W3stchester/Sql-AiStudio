import { ChevronDown, ShieldAlert } from 'lucide-react'
import { useEffect, useRef, useState, type CSSProperties } from 'react'
import type { ByType, ScanEvent, StatsResponse } from '../types'
import { absoluteTime, tehranClock, thousands } from '../lib/format'
import { animateValue } from '../lib/motion'
import { isHalfHourSeries } from '../lib/trendUtils'
import MitigationPanel from './MitigationPanel'
import { PostureGaugeSkeleton, TableSkeleton } from './Skeleton'

type Snapshot = Omit<StatsResponse, 'model'>

interface ThreatProps {
  snapshot: Snapshot | null
  events: ScanEvent[]
  loading: boolean
  animKey?: string
  readOnly?: boolean
  onSelectEvent?: (event: ScanEvent) => void
}

interface Posture {
  score: number
  zone: string
  color: string
}

const ARC_RADIUS = 92
const ARC_LENGTH = Math.PI * ARC_RADIUS
const ARC_CX = 120
const ARC_CY = 124

function postureOf(snapshot: Snapshot): Posture {
  const totals = snapshot.totals
  const rate = Math.min(100, Math.max(0, totals.attack_rate))
  const alertPenalty = Math.min(24, totals.alerts * 1.2)
  const series = snapshot.timeseries
  const recentWindow = isHalfHourSeries(series) ? 12 : 6
  const recent = series.slice(-recentWindow).reduce((sum, bucket) => sum + bucket.attacks, 0)
  const older = series.slice(0, -recentWindow)
  const baseline = older.length ? (older.reduce((sum, bucket) => sum + bucket.attacks, 0) / older.length) * recentWindow : recent
  const surge = baseline > 0 ? Math.min(18, Math.max(0, ((recent - baseline) / Math.max(1, baseline)) * 18)) : 0
  const score = Math.round(Math.min(99, Math.max(6, 100 - rate * 0.75 - alertPenalty - surge)))
  const zone = score >= 70 ? 'Secure' : score >= 45 ? 'Elevated' : 'Critical'
  const color = score >= 70 ? '#10b981' : score >= 45 ? '#f59e0b' : '#f43f5e'
  return { score, zone, color }
}

function tipCoords(score: number): { x: number; y: number } {
  const clamped = Math.max(0, Math.min(100, score))
  const angle = Math.PI * (1 - clamped / 100)
  return {
    x: ARC_CX + ARC_RADIUS * Math.cos(angle),
    y: ARC_CY - ARC_RADIUS * Math.sin(angle),
  }
}

function PostureGauge({ posture, animKey }: { posture: Posture; animKey?: string }) {
  const arcRef = useRef<SVGPathElement>(null)
  const dotRef = useRef<SVGCircleElement>(null)
  const scoreRef = useRef<SVGTextElement>(null)
  const prevScoreRef = useRef<number | null>(null)
  const prevKeyRef = useRef<string | undefined>(animKey)

  useEffect(() => {
    const keyChanged = prevKeyRef.current !== animKey
    prevKeyRef.current = animKey
    const from = keyChanged || prevScoreRef.current === null ? 0 : prevScoreRef.current
    prevScoreRef.current = posture.score

    const applyFrame = (current: number) => {
      const clamped = Math.max(0, Math.min(100, current))
      const offset = ARC_LENGTH * (1 - clamped / 100)
      if (arcRef.current) {
        arcRef.current.style.strokeDashoffset = String(offset)
      }
      if (dotRef.current) {
        const pt = tipCoords(clamped)
        dotRef.current.setAttribute('cx', pt.x.toFixed(2))
        dotRef.current.setAttribute('cy', pt.y.toFixed(2))
        dotRef.current.style.opacity = clamped > 1 ? '1' : '0'
      }
      if (scoreRef.current) {
        scoreRef.current.textContent = String(Math.round(clamped))
      }
    }

    const duration = from === 0 ? 560 : 340
    return animateValue(from, posture.score, duration, applyFrame)
  }, [posture.score, animKey])

  const finalTip = tipCoords(posture.score)
  const finalOffset = ARC_LENGTH * (1 - posture.score / 100)

  return (
    <>
      <div className="gauge-figure">
        <svg
          className="gauge-svg"
          viewBox="0 0 240 148"
          role="img"
          aria-label={'Security posture score ' + posture.score + ' out of 100 — ' + posture.zone}
        >
          <path
            d="M 28 124 A 92 92 0 0 1 212 124"
            fill="none"
            stroke="rgba(148, 163, 184, 0.16)"
            strokeWidth="13"
            strokeLinecap="round"
          />
          <path
            ref={arcRef}
            className="gauge-arc"
            d="M 28 124 A 92 92 0 0 1 212 124"
            fill="none"
            stroke={posture.color}
            strokeWidth="13"
            strokeLinecap="round"
            strokeDasharray={ARC_LENGTH}
            strokeDashoffset={finalOffset}
          />
          <circle
            ref={dotRef}
            cx={finalTip.x}
            cy={finalTip.y}
            r="4"
            fill="#f8fafc"
            stroke={posture.color}
            strokeWidth="2.5"
          />
          <text ref={scoreRef} className="gauge-score" x="120" y="106" textAnchor="middle">
            {posture.score}
          </text>
          <text className="gauge-zone" x="120" y="141" textAnchor="middle" fill={posture.color}>
            {posture.zone}
          </text>
        </svg>
      </div>
      <p className="gauge-note">Derived from the flagged share, alert volume, and recent 6-hour attack surge.</p>
    </>
  )
}

function ThreatTimeline({
  events,
  loading,
  onSelectEvent,
}: {
  events: ScanEvent[]
  loading: boolean
  onSelectEvent?: (event: ScanEvent) => void
}) {
  const threats = [...events]
    .filter((event) => event.prediction === 1)
    .sort((a, b) => b.ts.localeCompare(a.ts))
    .slice(0, 8)

  if (loading && !threats.length) return <TableSkeleton rows={4} />
  if (!threats.length) return <p className="timeline-empty">No suspicious events recorded yet.</p>

  return (
    <ol className="timeline">
      {threats.map((event, index) => {
        const severity = event.confidence >= 0.9 ? 'dot-high' : event.confidence >= 0.7 ? 'dot-medium' : 'dot-low'
        return (
          <li key={event.id} className="timeline-item" style={{ '--row-i': index } as CSSProperties}>
            <button
              type="button"
              className="timeline-row-btn"
              onClick={() => onSelectEvent?.(event)}
              aria-label={`Inspect ${event.attack_type || 'Suspicious request'} (${(event.confidence * 100).toFixed(1)}%)`}
            >
              <span className={'timeline-dot ' + severity} aria-hidden="true" />
              <span style={{ minWidth: 0 }}>
                <strong title={event.query}>{event.attack_type || 'Suspicious request'}</strong>
                <small>
                  <time dateTime={event.ts} title={absoluteTime(event.ts) + ' - Tehran'}>{tehranClock(event.ts)} Tehran</time>
                  {' - '}
                  {event.source_ip ? <span className="source-ip">{event.source_ip}</span> : 'Unknown source'}
                  {' - '}
                  {event.method || '—'} {event.path || '—'}
                </small>
              </span>
              <span className="timeline-risk">{(event.confidence * 100).toFixed(1)}%</span>
            </button>
          </li>
        )
      })}
    </ol>
  )
}

const PLAYBOOK: Record<string, string[]> = {
  'Tautology / Auth Bypass': [
    'Parameterize every comparison in login and search SQL — never concatenate user input.',
    'Block the matched source IP for 15 minutes and rotate sessions that touched the login form.',
    'Review authentication logs for successful logins from the same source during the window.',
  ],
  'Union-based': [
    'Allow-list sortable and filterable columns; remove verbose SQL errors from responses.',
    'Add a firewall rule denying UNION SELECT patterns and quarantine the payload for review.',
    'Audit the targeted table for unauthorized reads and check access logs for exfiltration.',
  ],
  'Time-based Blind': [
    'Set statement timeouts so SLEEP and WAITFOR probes cannot hold connections.',
    'Rate-limit the source and flag repeated timing probes for manual review.',
    'Confirm responses do not leak boolean or timing differences for sensitive data.',
  ],
  'Error-based': [
    'Return generic error pages and disable detailed database error output.',
    'Reject EXTRACTVALUE, UPDATEXML and CAST-style payloads at the application firewall.',
    'Check database error logs for schema details that may already have leaked.',
  ],
  'Stacked Queries': [
    'Ensure the database driver disallows multi-statement execution.',
    'Revoke DROP, ALTER and other destructive privileges from the application user.',
    'Restore affected tables from backup if integrity checks fail.',
  ],
  'Command Execution': [
    'Never pass user input to shell commands or xp_cmdshell; sandbox the database user.',
    'Disable xp_cmdshell and sp_executesql exposure where they are not required.',
    'Escalate to incident response — host-level execution may be possible.',
  ],
  'Comment Injection': [
    'Strip and escape --, # and /* */ sequences in inputs that feed SQL.',
    'Correlate the payload with other requests from the same source address.',
    'Keep prepared statements as the default code path for every query.',
  ],
  'Schema Enumeration': [
    'Restrict the application database user from information_schema and system catalogs.',
    'Throttle requests that enumerate tables, columns or version functions.',
    'Rotate credentials if enumeration succeeded against any endpoint.',
  ],
  'Generic / Obfuscated': [
    'Inspect the raw payload in the event details dialog before deciding.',
    'Tighten input validation on the affected endpoint and re-scan the query.',
    'Escalate to manual review if the risk score stays high across retries.',
  ],
}

function isPageReload() {
  const navigation = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined
  return navigation?.type === 'reload'
}

function rememberPlaybook(opened: string[]) {
  history.replaceState({ ...history.state, snifferPlaybook: opened }, '')
}

function Playbook({ snapshot, restore }: { snapshot: Snapshot | null; restore: boolean }) {
  const reload = restore && isPageReload()
  const [opened, setOpened] = useState<string[]>(() => {
    const saved = history.state?.snifferPlaybook
    return reload && Array.isArray(saved) ? saved : []
  })
  useEffect(() => {
    if (!reload) rememberPlaybook([])
    const resetOnReturn = (event: PageTransitionEvent) => {
      if (!event.persisted) return
      rememberPlaybook([])
      setOpened([])
    }
    window.addEventListener('pageshow', resetOnReturn)
    return () => window.removeEventListener('pageshow', resetOnReturn)
  }, [reload])

  const counted = (snapshot?.by_type ?? []).filter((item) => PLAYBOOK[item.type])
  const items: ByType[] = counted.slice(0, 5)
  if (!items.some((item) => item.type === 'Generic / Obfuscated')) items.push({ type: 'Generic / Obfuscated', count: 0 })
  return (
    <div className="playbook">
      {items.map((item) => (
        <details key={item.type} open={opened.includes(item.type)}>
          <summary
            onClick={(event) => {
              event.preventDefault()
              const next = opened.includes(item.type) ? opened.filter((type) => type !== item.type) : [...opened, item.type]
              rememberPlaybook(next)
              setOpened(next)
            }}
          >
            <span className="playbook-title">{item.type}</span>
            {item.count > 0 && <span className="playbook-count">{thousands(item.count)} events</span>}
            <ChevronDown size={16} aria-hidden="true" />
          </summary>
          <ul className="playbook-steps">
            {PLAYBOOK[item.type].map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ul>
        </details>
      ))}
    </div>
  )
}

export default function ThreatResponse({
  snapshot,
  events,
  loading,
  animKey,
  readOnly = false,
  restorePlaybook,
  onSelectEvent,
}: ThreatProps & { restorePlaybook: boolean }) {
  const posture = snapshot ? postureOf(snapshot) : null
  return (
    <section className="panel extra-panel threat-section" id="response" aria-label="Threat response">
      <div className="section-head">
        <div>
          <h2>Posture &amp; countermeasures</h2>
          <p>Live posture score, interactive threat timeline, temporary IP blocks, and WAF rule export.</p>
        </div>
        <ShieldAlert size={18} />
      </div>
      <div className="threat-grid">
        <div className="threat-cell">
          <h3>Security posture</h3>
          {posture ? (
            <PostureGauge posture={posture} animKey={animKey} />
          ) : loading ? (
            <PostureGaugeSkeleton />
          ) : (
            <p className="gauge-empty">Posture unavailable while statistics load.</p>
          )}
        </div>
        <div className="threat-cell">
          <h3>Threat timeline</h3>
          <ThreatTimeline events={events} loading={loading} onSelectEvent={onSelectEvent} />
        </div>
        <div className="threat-cell threat-cell-wide">
          <h3>Response playbook</h3>
          <Playbook snapshot={snapshot} restore={restorePlaybook} />
        </div>
        <div className="threat-cell threat-cell-wide">
          <h3>Mitigation &amp; WAF rules</h3>
          <MitigationPanel readOnly={readOnly} />
        </div>
      </div>
    </section>
  )
}
