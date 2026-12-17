import { useEffect, useState, type FormEvent } from 'react'
import {
  Archive,
  CalendarClock,
  Check,
  CheckCircle2,
  Clock,
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  HardDrive,
  Loader2,
  Mail,
  Pause,
  Play,
  Send,
  Trash2,
  XCircle,
} from 'lucide-react'
import { apiRequest } from '../lib/modelLab'
import { absoluteTime, formatBytes, sameListOrNull, thousands } from '../lib/format'
import { adminHeaders, isAdminAuthError } from '../lib/storage'
import { toast } from '../lib/toastStore'
import type { TelegramRecipient } from '../types'
import AdminAccess from './AdminAccess'
import ChoiceMenu from './ChoiceMenu'
import Dialog from './Dialog'
import RecipientMultiSelect from './RecipientMultiSelect'
import { BackupSkeleton } from './Skeleton'

type BackupFormat = 'json' | 'csv' | 'pdf'
type BackupFrequency = 'hourly' | 'every_6h' | 'every_12h' | 'daily' | 'weekly'
type BackupWindow = 'all' | 'since_last' | 'last_24h' | 'last_7d' | 'last_30d'
type BackupVerdictScope = 'all' | 'Suspicious' | 'Normal'


interface BackupScheduleConfig {
  enabled: boolean
  frequency: BackupFrequency
  time_tehran: string
  weekday: number
  formats: BackupFormat[]
  destinations: {
    server: boolean
    telegram: boolean
    email: boolean
  }
  recipients?: {
    email: string[] | null
    telegram: string[] | null
  }
  scope: {
    verdict: BackupVerdictScope
    window: BackupWindow
    skip_empty: boolean
  }
  retention_count: number
  last_run_at: string | null
  next_run_at: string | null
}

interface BackupFileMeta {
  filename: string
  format: BackupFormat
  size_bytes: number
  saved_on_server: boolean
}

interface BackupDeliveryOutcome {
  target: 'server' | 'telegram' | 'email'
  status: 'saved' | 'sent' | 'failed' | 'skipped'
  detail?: string
}

interface BackupRunRecord {
  id: string
  trigger: 'scheduled' | 'manual'
  created_at: string
  record_count: number
  suspicious_count: number
  normal_count: number
  alerted_count: number
  formats: BackupFormat[]
  files: BackupFileMeta[]
  deliveries: BackupDeliveryOutcome[]
  status: 'completed' | 'partial' | 'failed' | 'skipped'
}

interface BackupStatusResponse {
  config: BackupScheduleConfig
  history: BackupRunRecord[]
  channels: {
    email_enabled: boolean
    telegram_enabled: boolean
    email_recipients?: string[]
    telegram_recipients?: TelegramRecipient[]
  }
  storage_dir_label: string
  server_snapshot_count: number
  total_server_bytes: number
}

const FORMAT_OPTIONS: { id: BackupFormat; label: string; desc: string; icon: typeof FileJson }[] = [
  { id: 'json', label: 'JSON', desc: 'Complete archive', icon: FileJson },
  { id: 'csv', label: 'CSV', desc: 'Full spreadsheet', icon: FileSpreadsheet },
  { id: 'pdf', label: 'PDF', desc: 'Summary report', icon: FileText },
]

const FREQUENCY_OPTIONS: { value: BackupFrequency; label: string }[] = [
  { value: 'hourly', label: 'Every hour' },
  { value: 'every_6h', label: 'Every 6 hours' },
  { value: 'every_12h', label: 'Every 12 hours' },
  { value: 'daily', label: 'Daily' },
  { value: 'weekly', label: 'Weekly' },
]

const WEEKDAY_OPTIONS = [
  { value: 6, label: 'Saturday' },
  { value: 0, label: 'Sunday' },
  { value: 1, label: 'Monday' },
  { value: 2, label: 'Tuesday' },
  { value: 3, label: 'Wednesday' },
  { value: 4, label: 'Thursday' },
  { value: 5, label: 'Friday' },
]

const VERDICT_OPTIONS: { value: BackupVerdictScope; label: string }[] = [
  { value: 'all', label: 'All records' },
  { value: 'Suspicious', label: 'Suspicious only' },
  { value: 'Normal', label: 'Normal only' },
]

const WINDOW_OPTIONS: { value: BackupWindow; label: string }[] = [
  { value: 'last_24h', label: 'Last 24 hours' },
  { value: 'since_last', label: 'Since last backup' },
  { value: 'last_7d', label: 'Last 7 days' },
  { value: 'last_30d', label: 'Last 30 days' },
  { value: 'all', label: 'All recorded events' },
]


function relativeFuture(iso: string | null): string {
  if (!iso) return 'Not scheduled'
  const diffMs = Date.parse(iso) - Date.now()
  if (!Number.isFinite(diffMs)) return 'Not scheduled'
  if (diffMs <= 60_000) return 'In less than a minute'
  const mins = Math.round(diffMs / 60_000)
  if (mins < 60) return `In ${mins}m`
  const hrs = Math.floor(mins / 60)
  const remMins = mins % 60
  if (hrs < 24) return remMins ? `In ${hrs}h ${remMins}m` : `In ${hrs}h`
  const days = Math.floor(hrs / 24)
  const remHrs = hrs % 24
  return remHrs ? `In ${days}d ${remHrs}h` : `In ${days}d`
}


let cachedStatus: BackupStatusResponse | null = null

export default function ScheduledBackups() {
  const [status, setStatus] = useState<BackupStatusResponse | null>(() => cachedStatus)
  const [draft, setDraft] = useState<BackupScheduleConfig | null>(() => cachedStatus?.config ?? null)
  const [needsAdmin, setNeedsAdmin] = useState(false)
  const [loadFailed, setLoadFailed] = useState('')
  const [savingSection, setSavingSection] = useState<'schedule' | 'formats' | null>(null)
  const [togglingSchedule, setTogglingSchedule] = useState(false)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [pendingDeleteRun, setPendingDeleteRun] = useState<BackupRunRecord | null>(null)
  const [downloadingFile, setDownloadingFile] = useState<string | null>(null)

  function normalizeConfig(cfg: BackupScheduleConfig): BackupScheduleConfig {
    return {
      ...cfg,
      recipients: {
        email: Array.isArray(cfg.recipients?.email) ? cfg.recipients.email : null,
        telegram: Array.isArray(cfg.recipients?.telegram) ? cfg.recipients.telegram : null,
      },
    }
  }

  function syncStatus(next: BackupStatusResponse) {
    const normalized: BackupStatusResponse = {
      ...next,
      config: normalizeConfig(next.config),
    }
    cachedStatus = normalized
    setStatus(normalized)
    setDraft(normalized.config)
  }

  async function load(signal?: AbortSignal) {
    setLoadFailed('')
    setNeedsAdmin(false)
    try {
      const response = await apiRequest<BackupStatusResponse>('/api/backups', { headers: adminHeaders(), signal })
      syncStatus(response)
    } catch (err) {
      if (signal?.aborted) return
      const msg = err instanceof Error ? err.message : 'Backup settings could not be loaded.'
      setLoadFailed(msg)
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error('Could not load backup schedule', msg)
    }
  }

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [])

  function toggleFormat(format: BackupFormat) {
    setDraft((prev) => {
      if (!prev) return prev
      const exists = prev.formats.includes(format)
      const nextFormats = exists ? prev.formats.filter((f) => f !== format) : [...prev.formats, format]
      return { ...prev, formats: nextFormats }
    })
  }

  function sanitizedDestinations(cfg: BackupScheduleConfig, ch: BackupStatusResponse['channels']) {
    return {
      server: cfg.destinations.server,
      telegram: ch.telegram_enabled ? cfg.destinations.telegram : false,
      email: ch.email_enabled ? cfg.destinations.email : false,
    }
  }

  async function saveScheduleSection(event: FormEvent) {
    event.preventDefault()
    if (!draft || !status || savingSection) return
    setSavingSection('schedule')
    try {
      const payload: BackupScheduleConfig = {
        ...status.config,
        enabled: status.config.enabled,
        frequency: draft.frequency,
        weekday: draft.weekday,
        time_tehran: draft.time_tehran,
        scope: { ...draft.scope },
        retention_count: draft.retention_count,
        destinations: sanitizedDestinations(status.config, status.channels),
      }
      const updated = await apiRequest<BackupStatusResponse>('/api/backups/config', {
        method: 'PUT',
        headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      // Preserve any unsaved draft edits in Formats & Destinations while syncing saved schedule
      const normalized = normalizeConfig(updated.config)
      cachedStatus = { ...updated, config: normalized }
      setStatus(cachedStatus)
      setDraft((prev) =>
        prev
          ? {
              ...prev,
              enabled: normalized.enabled,
              frequency: normalized.frequency,
              weekday: normalized.weekday,
              time_tehran: normalized.time_tehran,
              scope: normalized.scope,
              retention_count: normalized.retention_count,
              last_run_at: normalized.last_run_at,
              next_run_at: normalized.next_run_at,
            }
          : normalized,
      )
      toast.success(
        'Backup schedule set',
        normalized.enabled && normalized.next_run_at
          ? `Schedule updated. Next automatic run: ${absoluteTime(normalized.next_run_at)} Tehran.`
          : 'Schedule saved. Click Run above to start automatic scheduled backups.',
      )
    } catch (err) {
      toast.error('Could not set schedule', err instanceof Error ? err.message : 'Invalid schedule settings.')
    } finally {
      setSavingSection(null)
    }
  }

  async function saveFormatsSection(event: FormEvent) {
    event.preventDefault()
    if (!draft || !status || savingSection) return
    setSavingSection('formats')
    try {
      const payload: BackupScheduleConfig = {
        ...status.config,
        formats: [...draft.formats],
        destinations: sanitizedDestinations(draft, status.channels),
        recipients: {
          email: draft.recipients?.email ?? null,
          telegram: draft.recipients?.telegram ?? null,
        },
      }
      const updated = await apiRequest<BackupStatusResponse>('/api/backups/config', {
        method: 'PUT',
        headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const normalized = normalizeConfig(updated.config)
      cachedStatus = { ...updated, config: normalized }
      setStatus(cachedStatus)
      setDraft((prev) =>
        prev
          ? {
              ...prev,
              formats: normalized.formats,
              destinations: normalized.destinations,
              recipients: normalized.recipients,
            }
          : normalized,
      )
      toast.success('Backup formats & destinations saved', 'Your delivery targets and file formats have been updated.')
    } catch (err) {
      toast.error('Could not save destinations', err instanceof Error ? err.message : 'Invalid format or destination selection.')
    } finally {
      setSavingSection(null)
    }
  }

  async function toggleSchedule() {
    if (!draft || !status || togglingSchedule) return
    const nextEnabled = !status.config.enabled
    setTogglingSchedule(true)
    try {
      const base = nextEnabled ? draft : status.config
      const payload: BackupScheduleConfig = {
        ...base,
        enabled: nextEnabled,
        destinations: sanitizedDestinations(base, status.channels),
        recipients: {
          email: base.recipients?.email ?? null,
          telegram: base.recipients?.telegram ?? null,
        },
      }
      const updated = await apiRequest<BackupStatusResponse>('/api/backups/config', {
        method: 'PUT',
        headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const normalized = normalizeConfig(updated.config)
      cachedStatus = { ...updated, config: normalized }
      setStatus(cachedStatus)
      if (nextEnabled) {
        setDraft(normalized)
        toast.success(
          'Automatic backups started',
          normalized.next_run_at
            ? `Scheduled backups will run automatically. Next run: ${absoluteTime(normalized.next_run_at)} Tehran.`
            : 'Scheduled backups are now active.',
        )
      } else {
        setDraft((prev) =>
          prev
            ? { ...prev, enabled: normalized.enabled, next_run_at: normalized.next_run_at }
            : normalized,
        )
        toast.info('Automatic backups paused', 'Scheduled runs are paused until you click Run again.')
      }
    } catch (err) {
      toast.error(
        nextEnabled ? 'Could not start automatic backups' : 'Could not pause automatic backups',
        err instanceof Error ? err.message : 'Invalid backup schedule configuration.',
      )
    } finally {
      setTogglingSchedule(false)
    }
  }

  async function downloadServerFile(runId: string, filename: string) {
    const fileKey = `${runId}:${filename}`
    if (downloadingFile === fileKey) return
    setDownloadingFile(fileKey)
    try {
      const res = await fetch(`/api/backups/files/${encodeURIComponent(runId)}/${encodeURIComponent(filename)}`, {
        credentials: 'include',
        headers: adminHeaders(),
      })
      if (!res.ok) throw new Error('Could not download backup file.')
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = filename
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1500)
    } catch (err) {
      toast.error('Download failed', err instanceof Error ? err.message : 'File could not be downloaded.')
    } finally {
      setDownloadingFile((cur) => (cur === fileKey ? null : cur))
    }
  }

  async function removeRun(runId: string) {
    if (deletingId) return
    setDeletingId(runId)
    try {
      const updated = await apiRequest<BackupStatusResponse>(`/api/backups/history/${encodeURIComponent(runId)}`, {
        method: 'DELETE',
        headers: adminHeaders(),
      })
      syncStatus(updated)
      setPendingDeleteRun(null)
      toast.success('Snapshot removed', 'Deleted the backup record and any server files.')
    } catch (err) {
      toast.error('Delete failed', err instanceof Error ? err.message : 'Could not delete backup record.')
    } finally {
      setDeletingId(null)
    }
  }

  if (!status || !draft) {
    if (needsAdmin) {
      return (
        <section className="panel extra-panel">
          <AdminAccess onConnect={() => void load()} />
        </section>
      )
    }
    if (loadFailed) {
      return (
        <section className="panel extra-panel">
          <p className="lab-note">{loadFailed}</p>
        </section>
      )
    }
    return <BackupSkeleton />
  }

  const showClockFields = draft.frequency === 'daily' || draft.frequency === 'weekly'
  const lastRun = status.history[0] ?? null
  const telegramActive = status.channels.telegram_enabled
  const emailActive = status.channels.email_enabled
  const emailRecipientsList = status.channels.email_recipients ?? []
  const telegramRecipientsList = status.channels.telegram_recipients ?? []
  const effectiveTelegramDest = telegramActive && draft.destinations.telegram
  const effectiveEmailDest = emailActive && draft.destinations.email
  const noFormatSelected = draft.formats.length === 0
  const noDestinationSelected = !draft.destinations.server && !effectiveTelegramDest && !effectiveEmailDest
  const emptyTelegramTarget =
    effectiveTelegramDest &&
    telegramRecipientsList.length > 1 &&
    Array.isArray(draft.recipients?.telegram) &&
    draft.recipients.telegram.length === 0
  const emptyEmailTarget =
    effectiveEmailDest &&
    emailRecipientsList.length > 1 &&
    Array.isArray(draft.recipients?.email) &&
    draft.recipients.email.length === 0
  const invalidConfig = noFormatSelected || noDestinationSelected || emptyTelegramTarget || emptyEmailTarget

  const savedCfg = status.config
  const scheduleDirty =
    draft.frequency !== savedCfg.frequency ||
    draft.weekday !== savedCfg.weekday ||
    draft.time_tehran !== savedCfg.time_tehran ||
    draft.scope.verdict !== savedCfg.scope.verdict ||
    draft.scope.window !== savedCfg.scope.window ||
    draft.scope.skip_empty !== savedCfg.scope.skip_empty ||
    draft.retention_count !== savedCfg.retention_count

  const savedDest = sanitizedDestinations(savedCfg, status.channels)
  const draftDest = sanitizedDestinations(draft, status.channels)
  const formatsDirty =
    [...draft.formats].sort().join(',') !== [...savedCfg.formats].sort().join(',') ||
    draftDest.server !== savedDest.server ||
    draftDest.telegram !== savedDest.telegram ||
    draftDest.email !== savedDest.email ||
    !sameListOrNull(draft.recipients?.email, savedCfg.recipients?.email) ||
    !sameListOrNull(draft.recipients?.telegram, savedCfg.recipients?.telegram)

  return (
    <div className="page-stack">
      {needsAdmin ? <AdminAccess onConnect={() => void load()} /> : null}

      <div className="backup-kpi-grid">
        <article className="panel backup-kpi-card">
          <div className="backup-kpi-head">
            <span>Schedule status</span>
            <CalendarClock size={15} aria-hidden="true" />
          </div>
          <strong className={status.config.enabled ? 'kpi-mint' : 'kpi-muted'}>
            {status.config.enabled ? 'Active' : 'Paused'}
          </strong>
          <div className="backup-kpi-bottom">
            <small>
              {FREQUENCY_OPTIONS.find((f) => f.value === status.config.frequency)?.label}
              {status.config.frequency === 'daily' || status.config.frequency === 'weekly'
                ? ` - ${status.config.time_tehran} Tehran`
                : ''}
            </small>
            <button
              type="button"
              className="secondary-button backup-run-inline"
              data-active={status.config.enabled}
              disabled={togglingSchedule || !!savingSection || (!status.config.enabled && invalidConfig)}
              onClick={() => void toggleSchedule()}
            >
              {togglingSchedule ? (
                <Loader2 size={13} className="spin-icon" aria-hidden="true" />
              ) : status.config.enabled ? (
                <Pause size={13} aria-hidden="true" />
              ) : (
                <Play size={13} aria-hidden="true" />
              )}
              {togglingSchedule
                ? status.config.enabled
                  ? 'Pausing…'
                  : 'Starting…'
                : status.config.enabled
                  ? 'Pause'
                  : 'Run'}
            </button>
          </div>
        </article>

        <article className="panel backup-kpi-card">
          <div className="backup-kpi-head">
            <span>Next scheduled run</span>
            <Clock size={15} aria-hidden="true" />
          </div>
          <strong className="mono">
            {status.config.enabled && status.config.next_run_at ? relativeFuture(status.config.next_run_at) : '—'}
          </strong>
          <small>
            {status.config.enabled && status.config.next_run_at
              ? `${absoluteTime(status.config.next_run_at)} - Tehran`
              : 'Click Run to start automatic scheduled backups'}
          </small>
        </article>

        <article className="panel backup-kpi-card">
          <div className="backup-kpi-head">
            <span>Server snapshots</span>
            <HardDrive size={15} aria-hidden="true" />
          </div>
          <strong className="mono">{thousands(status.server_snapshot_count)}</strong>
          <small>
            {formatBytes(status.total_server_bytes)} in <code>{status.storage_dir_label}</code> - Keep {status.config.retention_count}
          </small>
        </article>

        <article className="panel backup-kpi-card">
          <div className="backup-kpi-head">
            <span>Last backup</span>
            <Archive size={15} aria-hidden="true" />
          </div>
          <strong className={lastRun?.status === 'completed' ? 'kpi-mint' : lastRun?.status === 'failed' ? 'kpi-rose' : undefined}>
            {lastRun ? `${thousands(lastRun.record_count)} records` : 'Never run'}
          </strong>
          <small>
            {lastRun ? `${absoluteTime(lastRun.created_at)} - ${lastRun.trigger}` : 'Set your schedule and click Run to begin'}
          </small>
        </article>
      </div>

      <div className="channel-grid">
        <form className="channel-card" onSubmit={saveScheduleSection}>
          <div className="channel-card-head">
            <div className="channel-title-group">
              <span className="channel-icon-box" data-enabled={status.config.enabled}>
                <CalendarClock size={16} aria-hidden="true" />
              </span>
              <div>
                <h3>Schedule &amp; Record Scope</h3>
                <p className="channel-meta">Automated Tehran time schedule &amp; retention policy</p>
              </div>
            </div>
          </div>

          <div className="channel-card-body">
            <div className={draft.frequency === 'weekly' ? 'field-row' : undefined}>
              <div className="form-field">
                <span>Frequency</span>
                <ChoiceMenu
                  label="Backup frequency"
                  value={draft.frequency}
                  options={FREQUENCY_OPTIONS}
                  onChange={(frequency) => setDraft({ ...draft, frequency })}
                />
              </div>

              {draft.frequency === 'weekly' && (
                <div className="form-field">
                  <span>Day of week</span>
                  <ChoiceMenu
                    label="Day of week"
                    value={draft.weekday}
                    options={WEEKDAY_OPTIONS}
                    onChange={(weekday) => setDraft({ ...draft, weekday })}
                  />
                </div>
              )}
            </div>

            {showClockFields && (
              <label className="form-field">
                <span>Run time (Tehran, 24h)</span>
                <input
                  type="time"
                  value={draft.time_tehran}
                  onChange={(event) => {
                    if (event.target.value) {
                      setDraft({ ...draft, time_tehran: event.target.value.slice(0, 5) })
                    }
                  }}
                />
              </label>
            )}

            <div className="field-row">
              <div className="form-field">
                <span>Record filter</span>
                <ChoiceMenu
                  label="Backup record filter"
                  value={draft.scope.verdict}
                  options={VERDICT_OPTIONS}
                  onChange={(verdict) => setDraft({ ...draft, scope: { ...draft.scope, verdict } })}
                />
              </div>
              <div className="form-field">
                <span>Time window</span>
                <ChoiceMenu
                  label="Backup time window"
                  value={draft.scope.window}
                  options={WINDOW_OPTIONS}
                  onChange={(window) => setDraft({ ...draft, scope: { ...draft.scope, window } })}
                />
              </div>
            </div>

            <div className="field-row">
              <label className="form-field">
                <span>Server snapshot retention</span>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={draft.retention_count}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      retention_count: Math.max(1, Math.min(100, e.target.valueAsNumber || 1)),
                    })
                  }
                  required
                />
              </label>

              <div className="form-field backup-inline-toggle">
                <span>Empty runs</span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.scope.skip_empty}
                  className="export-mode-row backup-compact-row"
                  data-active={draft.scope.skip_empty}
                  onClick={() => setDraft({ ...draft, scope: { ...draft.scope, skip_empty: !draft.scope.skip_empty } })}
                >
                  <span className="export-mode-text">
                    <strong>Skip when empty</strong>
                  </span>
                  <span className="export-switch-track" aria-hidden="true">
                    <span className="export-switch-thumb" />
                  </span>
                </button>
              </div>
            </div>
          </div>

          <div className="channel-card-foot">
            <button
              type="submit"
              className="primary-button"
              disabled={!scheduleDirty || savingSection === 'schedule' || togglingSchedule}
            >
              {savingSection === 'schedule' && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
              {savingSection === 'schedule' ? 'Setting…' : 'Set'}
            </button>
          </div>
        </form>

        <form className="channel-card" onSubmit={saveFormatsSection}>
          <div className="channel-card-head">
            <div className="channel-title-group">
              <span className="channel-icon-box" data-enabled={!invalidConfig}>
                <Archive size={16} aria-hidden="true" />
              </span>
              <div>
                <h3>Formats &amp; Destinations</h3>
                <p className="channel-meta">Choose archive files and where backups are stored or sent</p>
              </div>
            </div>
          </div>

          <div className="channel-card-body">
            <div className="form-field">
              <span>Backup formats</span>
              <div className="export-formats backup-format-grid" role="group" aria-label="Backup file formats">
                {FORMAT_OPTIONS.map(({ id, label, desc, icon: Icon }) => {
                  const selected = draft.formats.includes(id)
                  return (
                    <button
                      type="button"
                      key={id}
                      className="export-format-card"
                      aria-pressed={selected}
                      data-selected={selected}
                      onClick={() => toggleFormat(id)}
                    >
                      <span className="export-format-top">
                        <Icon size={15} aria-hidden="true" />
                        <span className="export-check" aria-hidden="true">
                          {selected && <Check size={11} strokeWidth={2.8} />}
                        </span>
                      </span>
                      <strong>{label}</strong>
                      <small>{desc}</small>
                    </button>
                  )
                })}
              </div>
            </div>

            <div className="form-field">
              <span>Delivery targets</span>
              <div className="export-modes">
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.destinations.server}
                  className="export-mode-row"
                  data-active={draft.destinations.server}
                  onClick={() =>
                    setDraft({
                      ...draft,
                      destinations: { ...draft.destinations, server: !draft.destinations.server },
                    })
                  }
                >
                  <span className="export-mode-icon"><HardDrive size={15} aria-hidden="true" /></span>
                  <span className="export-mode-text">
                    <strong>Server storage</strong>
                    <small>Save snapshots in {status.storage_dir_label} with auto-rotation</small>
                  </span>
                  <span className="export-switch-track" aria-hidden="true">
                    <span className="export-switch-thumb" />
                  </span>
                </button>

                <div className="mode-row-with-recipients">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={effectiveTelegramDest}
                    className="export-mode-row"
                    data-active={effectiveTelegramDest}
                    data-disabled={!telegramActive}
                    disabled={!telegramActive}
                    onClick={() => {
                      if (!telegramActive) return
                      setDraft({
                        ...draft,
                        destinations: { ...draft.destinations, telegram: !draft.destinations.telegram },
                      })
                    }}
                  >
                    <span className="export-mode-icon"><Send size={15} aria-hidden="true" /></span>
                    <span className="export-mode-text">
                      <strong>
                        Telegram
                        {!telegramActive && <span className="channel-disabled-badge">Disabled</span>}
                      </strong>
                      <small>
                        {telegramActive
                          ? 'Send interactive summary & attach backup files'
                          : 'Enable Telegram in External Connections to send backups'}
                      </small>
                    </span>
                    <span className="export-switch-track" aria-hidden="true">
                      <span className="export-switch-thumb" />
                    </span>
                  </button>
                  <RecipientMultiSelect
                    label="Telegram backup recipients"
                    options={telegramRecipientsList.map((r) => ({
                      id: r.chat_id,
                      label: r.name,
                      sublabel: r.chat_id,
                    }))}
                    selected={draft.recipients?.telegram ?? null}
                    disabled={!effectiveTelegramDest || telegramRecipientsList.length <= 1}
                    onChange={(next) =>
                      setDraft({
                        ...draft,
                        recipients: {
                          email: draft.recipients?.email ?? null,
                          telegram: next,
                        },
                      })
                    }
                  />
                </div>

                <div className="mode-row-with-recipients">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={effectiveEmailDest}
                    className="export-mode-row"
                    data-active={effectiveEmailDest}
                    data-disabled={!emailActive}
                    disabled={!emailActive}
                    onClick={() => {
                      if (!emailActive) return
                      setDraft({
                        ...draft,
                        destinations: { ...draft.destinations, email: !draft.destinations.email },
                      })
                    }}
                  >
                    <span className="export-mode-icon"><Mail size={15} aria-hidden="true" /></span>
                    <span className="export-mode-text">
                      <strong>
                        Email
                        {!emailActive && <span className="channel-disabled-badge">Disabled</span>}
                      </strong>
                      <small>
                        {emailActive
                          ? 'Send HTML backup report & attach backup files'
                          : 'Enable Email in External Connections to send backups'}
                      </small>
                    </span>
                    <span className="export-switch-track" aria-hidden="true">
                      <span className="export-switch-thumb" />
                    </span>
                  </button>
                  <RecipientMultiSelect
                    label="Email backup recipients"
                    options={emailRecipientsList.map((addr) => ({ id: addr, label: addr }))}
                    selected={draft.recipients?.email ?? null}
                    caseInsensitive
                    disabled={!effectiveEmailDest || emailRecipientsList.length <= 1}
                    onChange={(next) =>
                      setDraft({
                        ...draft,
                        recipients: {
                          email: next,
                          telegram: draft.recipients?.telegram ?? null,
                        },
                      })
                    }
                  />
                </div>
              </div>
            </div>
          </div>

          <div className="channel-card-foot">
            <button
              type="submit"
              className="primary-button"
              disabled={!formatsDirty || invalidConfig || savingSection === 'formats' || togglingSchedule}
            >
              {savingSection === 'formats' && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
              {savingSection === 'formats' ? 'Saving…' : 'Save'}
            </button>
          </div>
        </form>
      </div>

      <section className="panel extra-panel" aria-labelledby="backup-history-heading">
        <div className="section-head">
          <div>
            <h2 id="backup-history-heading">Backup history &amp; server snapshots</h2>
            <p>Download stored snapshots or review delivery status for Telegram and Email.</p>
          </div>
          <HardDrive size={17} aria-hidden="true" />
        </div>

        {status.history.length === 0 ? (
          <p className="lab-note" style={{ marginTop: 14 }}>
            No backups have been executed yet. Configure your schedule and click <strong>Run</strong> above to start automatic backups.
          </p>
        ) : (
          <div className="table-wrap" style={{ marginTop: 14 }}>
            <table className="event-table backup-history-table">
              <thead>
                <tr>
                  <th scope="col">Time (Tehran)</th>
                  <th scope="col">Records</th>
                  <th scope="col">Delivery</th>
                  <th scope="col">Server files</th>
                  <th scope="col" aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {status.history.map((run) => (
                  <tr key={run.id}>
                    <td>
                      <div className="backup-time-cell">
                        <strong>{absoluteTime(run.created_at)}</strong>
                        <small>{run.trigger === 'scheduled' ? 'Scheduled' : 'Manual'} - {run.status}</small>
                      </div>
                    </td>
                    <td className="mono">
                      <div>{thousands(run.record_count)}</div>
                      <small className="backup-muted-sub">{thousands(run.suspicious_count)} flagged</small>
                    </td>
                    <td>
                      <div className="backup-delivery-list">
                        {run.deliveries.map((d) => (
                          <span
                            key={d.target}
                            className="backup-delivery-item"
                            data-status={d.status}
                            title={d.detail || d.status}
                          >
                            {d.status === 'saved' || d.status === 'sent' ? (
                              <CheckCircle2 size={13} aria-hidden="true" />
                            ) : (
                              <XCircle size={13} aria-hidden="true" />
                            )}
                            <span>{d.target}</span>
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <div className="backup-file-links">
                        {run.files.filter((f) => f.saved_on_server).length > 0 ? (
                          run.files
                            .filter((f) => f.saved_on_server)
                            .map((file) => {
                              const fileKey = `${run.id}:${file.filename}`
                              const isDownloading = downloadingFile === fileKey
                              return (
                                <button
                                  type="button"
                                  key={file.filename}
                                  className="backup-file-btn"
                                  title={`Download ${file.filename}`}
                                  disabled={isDownloading}
                                  onClick={() => void downloadServerFile(run.id, file.filename)}
                                >
                                  {isDownloading ? (
                                    <Loader2 size={12} className="spin-icon" aria-hidden="true" />
                                  ) : (
                                    <Download size={12} aria-hidden="true" />
                                  )}
                                  <span>{file.format.toUpperCase()}</span>
                                  <small>{formatBytes(file.size_bytes)}</small>
                                </button>
                              )
                            })
                        ) : (
                          <span className="backup-muted-sub">Not stored on server</span>
                        )}
                      </div>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        type="button"
                        className="icon-button panel-button"
                        aria-label="Delete backup snapshot"
                        title="Delete backup snapshot"
                        disabled={deletingId === run.id}
                        onClick={() => setPendingDeleteRun(run)}
                      >
                        {deletingId === run.id ? <Loader2 size={14} className="spin-icon" /> : <Trash2 size={14} />}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {pendingDeleteRun && (
        <Dialog
          title="Delete backup snapshot?"
          close={() => !deletingId && setPendingDeleteRun(null)}
        >
          <div className="dialog-body">
            <p>
              Delete the backup snapshot from <strong>{absoluteTime(pendingDeleteRun.created_at)}</strong> (
              {thousands(pendingDeleteRun.record_count)} records) and any files stored on the server? This action cannot
              be undone.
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
                onClick={() => void removeRun(pendingDeleteRun.id)}
              >
                {deletingId === pendingDeleteRun.id ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : (
                  <Trash2 size={14} aria-hidden="true" />
                )}
                {deletingId === pendingDeleteRun.id ? 'Deleting…' : 'Delete snapshot'}
              </button>
            </div>
          </div>
        </Dialog>
      )}
    </div>
  )
}
