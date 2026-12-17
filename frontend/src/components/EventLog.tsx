import { useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Database,
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  Filter,
  Loader2,
  Mail,
  ScanLine,
  Search,
  Send,
  ShieldAlert,
  X,
} from 'lucide-react'
import { getEventPage, getTelemetrySources } from '../lib/api'
import { emptyFilters, eventQuery, getEventSourceKey, matchingEvents } from '../lib/eventFilters'
import { apiRequest } from '../lib/modelLab'
import { adminHeaders } from '../lib/storage'
import {
  DEFAULT_DELIVERY_MODES,
  getExportActionState,
  toggleExportFormat,
  type ExportDeliveryModes,
  type ExportFormat,
} from '../lib/exportAction'
import { executeEventsExport, warmPdfExport } from '../lib/exportEvents'
import { absoluteTime, tehranClock, thousands } from '../lib/format'
import { usePolling } from '../lib/usePolling'
import { toast } from '../lib/toastStore'
import type { ScanEvent, TelemetrySourceOption } from '../types'
import Dialog from './Dialog'
import EventFilterDialog from './EventFilterDialog'
import RecipientMultiSelect from './RecipientMultiSelect'
import { TableSkeleton } from './Skeleton'

const pageSize = 25
const recentSize = 5
const noEvents: ScanEvent[] = []
const formats: { id: ExportFormat; label: string; help: string; icon: typeof FileSpreadsheet }[] = [
  { id: 'csv', label: 'CSV', help: 'Full spreadsheet', icon: FileSpreadsheet },
  { id: 'json', label: 'JSON', help: 'Complete dataset', icon: FileJson },
  { id: 'pdf', label: 'PDF', help: 'Formatted report', icon: FileText },
]

export function Verdict({ event }: { event: ScanEvent }) {
  return (
    <span className={'verdict ' + (event.prediction === 1 ? 'verdict-warn' : 'verdict-normal')}>
      {event.prediction === 1 ? 'Suspicious' : 'Normal'}
    </span>
  )
}

function EventTable({
  records,
  loading,
  forceSkeleton,
  message,
  canScanEmpty,
  onScan,
  select,
}: {
  records: ScanEvent[]
  loading: boolean
  forceSkeleton?: boolean
  message: string
  canScanEmpty?: boolean
  onScan?: () => void
  select: (event: ScanEvent) => void
}) {
  if (forceSkeleton || (loading && !records.length)) {
    return <TableSkeleton rows={5} />
  }
  return (
    <div className="table-wrap" aria-busy={loading}>
      <table className="event-table">
        <thead>
          <tr>
            <th scope="col">Request</th>
            <th scope="col">Risk score</th>
            <th scope="col">Verdict</th>
            <th scope="col">Time</th>
          </tr>
        </thead>
        <tbody>
          {records.map((event) => (
            <tr key={event.id}>
              <td>
                <button type="button" className="event-row-link" onClick={() => select(event)}>
                  <span className={'event-icon ' + (event.prediction === 1 ? 'event-warning' : 'event-safe')}>
                    {event.prediction === 1 ? <ShieldAlert size={15} /> : <Database size={15} />}
                  </span>
                  <span>
                    <strong title={event.query}>{event.query}</strong>
                    <small>{event.method || '—'} {event.path || '—'}</small>
                  </span>
                </button>
              </td>
              <td>{(event.confidence * 100).toFixed(1)}%</td>
              <td><Verdict event={event} /></td>
              <td><time dateTime={event.ts} title={absoluteTime(event.ts) + ' - Tehran'}>{tehranClock(event.ts)}</time></td>
            </tr>
          ))}
          {!records.length && (
            <tr>
              <td colSpan={4} className="empty-table">
                <div className="empty-state-box">
                  <span>{message}</span>
                  {canScanEmpty && onScan && (
                    <button type="button" className="secondary-button" onClick={onScan}>
                      <ScanLine size={14} aria-hidden="true" /> Scan a query
                    </button>
                  )}
                </div>
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  )
}

export default function EventLog({
  records,
  server,
  waiting,
  sample,
  types,
  refreshKey,
  activeDialog,
  isSuperadmin = false,
  select,
  onScan,
}: {
  records: ScanEvent[]
  server: boolean
  waiting: boolean
  sample: boolean
  types: string[]
  refreshKey: number
  activeDialog: boolean
  isSuperadmin?: boolean
  select: (event: ScanEvent) => void
  onScan?: () => void
}) {
  const [filters, setFilters] = useState(emptyFilters)
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [searchOpen, setSearchOpen] = useState(false)
  const [viewAll, setViewAll] = useState(false)
  const [page, setPage] = useState(1)
  const [modal, setModal] = useState<'filter' | 'export' | null>(null)
  const [selectedFormats, setSelectedFormats] = useState<ExportFormat[]>([])
  const [deliveryModes, setDeliveryModes] = useState<ExportDeliveryModes>(DEFAULT_DELIVERY_MODES)
  const [channelAvailability, setChannelAvailability] = useState<{
    email: boolean
    telegram: boolean
    emailRecipients: string[]
    telegramRecipients: { chat_id: string; name: string }[]
  }>({
    email: false,
    telegram: false,
    emailRecipients: [],
    telegramRecipients: [],
  })
  const [exportRecipients, setExportRecipients] = useState<{ email: string[] | null; telegram: string[] | null }>({
    email: null,
    telegram: null,
  })
  const [savingExportRecipients, setSavingExportRecipients] = useState<{ email?: boolean; telegram?: boolean }>({})
  const [exporting, setExporting] = useState(false)
  const [serverSources, setServerSources] = useState<TelemetrySourceOption[]>([])
  const searchInput = useRef<HTMLInputElement>(null)
  const exportAbort = useRef<AbortController | null>(null)
  const query = useMemo(() => eventQuery(filters, debouncedSearch), [filters, debouncedSearch])
  const local = useMemo(() => (server ? noEvents : matchingEvents(records, query)), [server, records, query])
  const recentKey = JSON.stringify([query, refreshKey])
  const archiveKey = JSON.stringify([query, refreshKey, page])
  const recent = usePolling(async (signal) => ({ key: recentKey, ...(await getEventPage(query, recentSize, 0, signal)) }), 4000, server && !viewAll, recentKey)
  const archive = usePolling(async (signal) => ({ key: archiveKey, ...(await getEventPage(query, pageSize, (page - 1) * pageSize, signal)) }), 4000, server && viewAll, archiveKey)
  const recentResponse = recent.data?.key === recentKey ? recent.data : null
  const archiveResponse = archive.data?.key === archiveKey ? archive.data : null
  const activeResponse = viewAll ? archiveResponse : recentResponse
  const activeError = viewAll ? archive.error : recent.error
  const searchPending = search.trim() !== debouncedSearch
  const total = server ? activeResponse?.total ?? (viewAll ? archive.data?.total : undefined) ?? recent.data?.total ?? 0 : local.length
  const pageCount = Math.max(1, Math.ceil(total / pageSize))
  const recentRows = server ? (viewAll ? recent.data : recentResponse)?.events ?? noEvents : local.slice(0, recentSize)
  const archiveRows = server ? archiveResponse?.events ?? noEvents : local.slice((page - 1) * pageSize, page * pageSize)
  const hasFilter = Object.keys(query).some((field) => {
    if (field === 'search') return false
    const value = query[field as keyof typeof query]
    return Array.isArray(value) ? value.length > 0 : Boolean(value)
  })
  const loading = waiting || searchPending || (server && !activeResponse && !activeError)
  const effectiveDeliveryModes = useMemo<ExportDeliveryModes>(
    () => ({
      browser: deliveryModes.browser,
      telegram: channelAvailability.telegram && deliveryModes.telegram,
      email: channelAvailability.email && deliveryModes.email,
    }),
    [deliveryModes, channelAvailability],
  )
  const actionState = useMemo(
    () => getExportActionState(selectedFormats, effectiveDeliveryModes),
    [selectedFormats, effectiveDeliveryModes],
  )

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(search.trim())
      setPage(1)
    }, 170)
    return () => window.clearTimeout(timer)
  }, [search])

  useEffect(() => {
    if (viewAll && (!server || archiveResponse) && page > pageCount) setPage(pageCount)
  }, [server, archiveResponse, pageCount, page, viewAll])

  useEffect(() => {
    if (searchOpen) searchInput.current?.focus()
  }, [searchOpen, viewAll])

  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k' && !modal && !activeDialog) {
        event.preventDefault()
        if (searchOpen) searchInput.current?.focus()
        else setSearchOpen(true)
      }
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [searchOpen, modal, activeDialog])

  useEffect(() => {
    if (!server) return
    const controller = new AbortController()
    void getTelemetrySources(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setServerSources(res.scoped_sources ?? res.sources ?? [])
        }
      })
      .catch(() => undefined)
    return () => controller.abort()
  }, [server, refreshKey, modal])

  const sourceOptions = useMemo<TelemetrySourceOption[]>(() => {
    if (server) return serverSources
    const counts = new Map<string, number>()
    const meta = new Map<string, { label: string; sublabel?: string; kind: 'query_scan' | 'log' }>()
    for (const ev of records) {
      const key = getEventSourceKey(ev)
      counts.set(key, (counts.get(key) ?? 0) + 1)
      if (!meta.has(key)) {
        if (key === 'query_scan') {
          meta.set(key, { label: 'Query Scan', sublabel: 'Manual & API query scans', kind: 'query_scan' })
        } else {
          meta.set(key, {
            label: ev.log_source?.trim() || 'Log Monitor',
            sublabel: ev.log_path?.trim() || undefined,
            kind: 'log',
          })
        }
      }
    }
    if (!meta.has('query_scan')) {
      meta.set('query_scan', { label: 'Query Scan', sublabel: 'Manual & API query scans', kind: 'query_scan' })
    }
    return Array.from(meta.entries()).map(([id, info]) => ({
      id,
      label: info.label,
      ...(info.sublabel ? { sublabel: info.sublabel } : {}),
      kind: info.kind,
      count: counts.get(id) ?? 0,
    }))
  }, [server, serverSources, records])

  useEffect(() => {
    if (modal !== 'export') return
    warmPdfExport()
    if (!isSuperadmin) {
      setChannelAvailability({ email: false, telegram: false, emailRecipients: [], telegramRecipients: [] })
      setDeliveryModes({ browser: true, telegram: false, email: false })
      return
    }
    const controller = new AbortController()
    void apiRequest<{
      available?: boolean
      email?: { enabled?: boolean; recipients?: string[] }
      telegram?: { enabled?: boolean; recipients?: { chat_id: string; name: string }[] }
      export_recipients?: { email: string[] | null; telegram: string[] | null }
    }>(
      '/api/notifications',
      { headers: adminHeaders(), signal: controller.signal },
    )
      .then((res) => {
        if (controller.signal.aborted) return
        const emailEnabled = Boolean(res?.available && res.email?.enabled)
        const telegramEnabled = Boolean(res?.available && res.telegram?.enabled)
        setChannelAvailability({
          email: emailEnabled,
          telegram: telegramEnabled,
          emailRecipients: res?.email?.recipients ?? [],
          telegramRecipients: res?.telegram?.recipients ?? [],
        })
        setExportRecipients({
          email: Array.isArray(res?.export_recipients?.email) ? res.export_recipients.email : null,
          telegram: Array.isArray(res?.export_recipients?.telegram) ? res.export_recipients.telegram : null,
        })
        setDeliveryModes((prev) => ({
          ...prev,
          email: emailEnabled && prev.email,
          telegram: telegramEnabled && prev.telegram,
        }))
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setChannelAvailability({ email: false, telegram: false, emailRecipients: [], telegramRecipients: [] })
        }
      })
    return () => controller.abort()
  }, [modal, isSuperadmin])

  useEffect(() => () => exportAbort.current?.abort(), [])

  function openExportModal() {
    setSelectedFormats([])
    setDeliveryModes(DEFAULT_DELIVERY_MODES)
    setExporting(false)
    setModal('export')
  }

  function closeExport() {
    exportAbort.current?.abort()
    exportAbort.current = null
    setExporting(false)
    setModal(null)
  }

  function toggleMode(key: keyof ExportDeliveryModes) {
    if (key === 'telegram' && !channelAvailability.telegram) return
    if (key === 'email' && !channelAvailability.email) return
    setDeliveryModes((prev) => ({ ...prev, [key]: !prev[key] }))
  }

  function updateExportRecipientSelection(channel: 'email' | 'telegram', next: string[] | null) {
    setExportRecipients((prev) => ({ ...prev, [channel]: next }))
    setSavingExportRecipients((prev) => ({ ...prev, [channel]: true }))
    void apiRequest('/api/notifications/export-recipients', {
      method: 'PUT',
      headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ [channel]: next }),
    })
      .catch(() => undefined)
      .finally(() => setSavingExportRecipients((prev) => ({ ...prev, [channel]: false })))
  }

  const missingEmailTarget =
    effectiveDeliveryModes.email &&
    channelAvailability.emailRecipients.length > 1 &&
    Array.isArray(exportRecipients.email) &&
    exportRecipients.email.length === 0
  const missingTelegramTarget =
    effectiveDeliveryModes.telegram &&
    channelAvailability.telegramRecipients.length > 1 &&
    Array.isArray(exportRecipients.telegram) &&
    exportRecipients.telegram.length === 0

  async function confirmExport() {
    if (exportAbort.current || actionState.disabled || missingEmailTarget || missingTelegramTarget) return
    const controller = new AbortController()
    exportAbort.current = controller
    setExporting(true)
    try {
      const all: ScanEvent[] = server ? [] : local
      if (server) {
        const batchSize = 250
        let before: number | undefined
        while (true) {
          const batch = await getEventPage(query, batchSize, 0, controller.signal, before)
          all.push(...batch.events)
          if (batch.events.length < batchSize || all.length >= batch.total) break
          before = Number(batch.events[batch.events.length - 1].id)
        }
      }
      if (!all.length) throw new Error('No matching records to export.')
      if (controller.signal.aborted) return

      const summary = await executeEventsExport(
        all,
        selectedFormats,
        effectiveDeliveryModes,
        controller.signal,
        query,
        exportRecipients,
      )
      if (controller.signal.aborted) return

      const formatList = selectedFormats.map((f) => f.toUpperCase()).join(', ')
      const sentChannels = summary.deliveryResults.filter((r) => r.status === 'sent').map((r) => r.label)
      const failedChannels = summary.deliveryResults.filter((r) => r.status === 'failed')

      if (summary.downloadedFormats.length > 0 && sentChannels.length > 0) {
        toast.success(
          'Download & delivery complete',
          `Downloaded ${all.length.toLocaleString()} records (${formatList}) and sent via ${sentChannels.join(' & ')}.`,
        )
      } else if (summary.downloadedFormats.length > 0) {
        toast.success(
          'Download complete',
          `Downloaded ${all.length.toLocaleString()} records as ${formatList}.`,
        )
      } else if (sentChannels.length > 0) {
        toast.success(
          'Export sent',
          `Sent ${all.length.toLocaleString()} records (${formatList}) via ${sentChannels.join(' & ')}.`,
        )
      }

      for (const fail of failedChannels) {
        toast.error(`${fail.label} delivery failed`, fail.error || `Could not send export via ${fail.label}.`)
      }

      if (failedChannels.length === 0 || summary.downloadedFormats.length > 0 || sentChannels.length > 0) {
        setModal(null)
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        toast.error('Export failed', err instanceof Error ? err.message : 'Could not export records.')
      }
    } finally {
      if (exportAbort.current === controller) {
        exportAbort.current = null
        setExporting(false)
      }
    }
  }

  const pageNumbers = [...new Set([1, page - 1, page, page + 1, pageCount].filter((value) => value >= 1 && value <= pageCount))].sort((a, b) => a - b)

  const searchId = viewAll ? 'archive-event-search' : 'recent-event-search'
  const actions = (active: boolean) => (
    <>
      <button
        type="button"
        className="icon-button panel-button"
        aria-pressed={!!search.trim()}
        aria-expanded={active && searchOpen}
        aria-controls={active && searchOpen ? searchId : undefined}
        title="Search events (Ctrl+K)"
        aria-label="Search events"
        onClick={() => setSearchOpen(!searchOpen)}
      >
        <Search size={15} />
      </button>
      <button
        type="button"
        className="icon-button panel-button"
        aria-pressed={hasFilter}
        aria-haspopup="dialog"
        title="Filter records"
        aria-label="Filter records"
        onClick={() => setModal('filter')}
      >
        <Filter size={15} />
      </button>
      <button
        type="button"
        className="icon-button panel-button"
        aria-haspopup="dialog"
        title={total ? 'Download records' : 'No records to download'}
        aria-label="Download records"
        disabled={!total || loading}
        onClick={openExportModal}
      >
        <Download size={15} />
      </button>
    </>
  )
  const searchForm = searchOpen && (
    <form id={searchId} className="search-box event-search" role="search" onSubmit={(event) => event.preventDefault()}>
      <Search size={15} aria-hidden="true" />
      <input
        ref={searchInput}
        type="search"
        aria-label="Search query, path or IP"
        placeholder="Search query, path or IP…"
        value={search}
        onChange={(event) => setSearch(event.target.value)}
      />
      {search && (
        <button
          type="button"
          className="icon-button search-clear"
          onClick={() => {
            setSearch('')
            searchInput.current?.focus()
          }}
          aria-label="Clear search"
        >
          <X size={14} />
        </button>
      )}
    </form>
  )
  const isUnfilteredEmpty = !loading && !(server && activeError) && !query.search && !hasFilter
  const message = loading
    ? 'Loading events…'
    : server && activeError
      ? 'Could not load records.'
      : query.search || hasFilter
        ? 'No matching events for your filter.'
        : 'No events recorded yet.'
  const recentTotal = server ? recent.data?.total ?? 0 : total
  const pagination = pageCount > 1 && (
    <nav className="pagination" aria-label="Event pages">
      <button type="button" aria-label="Previous page" disabled={page <= 1} onClick={() => setPage(page - 1)}>
        <ChevronLeft size={15} />
      </button>
      {pageNumbers.map((number, index) => (
        <span key={number} className="page-number">
          {index > 0 && number > pageNumbers[index - 1] + 1 && <span aria-hidden="true">…</span>}
          <button
            type="button"
            aria-label={'Page ' + number}
            aria-current={page === number ? 'page' : undefined}
            onClick={() => setPage(number)}
          >
            {number}
          </button>
        </span>
      ))}
      <button type="button" aria-label="Next page" disabled={page >= pageCount} onClick={() => setPage(page + 1)}>
        <ChevronRight size={15} />
      </button>
    </nav>
  )

  return (
    <>
      <section className="panel events-panel" id="events" aria-labelledby="event-log-title">
        <div className="section-head">
          <div>
            <h2 id="event-log-title">Recent events</h2>
            <p>{sample ? 'Sample activity' : 'Latest reviewed requests'} - Tehran time</p>
          </div>
          <div className="section-actions">{actions(!viewAll)}</div>
        </div>
        {!viewAll && searchForm}
        <EventTable
          records={recentRows}
          loading={!viewAll && loading}
          forceSkeleton={!viewAll && waiting}
          message={message}
          canScanEmpty={isUnfilteredEmpty}
          onScan={onScan}
          select={select}
        />
        {recentTotal > recentSize && (
          <button
            type="button"
            className="table-more"
            aria-haspopup="dialog"
            onClick={() => {
              setPage(1)
              setViewAll(true)
            }}
          >
            Show all {thousands(recentTotal)} events <ArrowRight size={13} />
          </button>
        )}
      </section>

      {viewAll && (
        <Dialog title="All events" className="archive-dialog" close={() => setViewAll(false)} actions={actions(true)}>
          <div className="dialog-body archive-body">
            {searchForm}
            <EventTable key={page} records={archiveRows} loading={loading} message={message} select={select} />
            <div className="archive-footer">
              <span className="page-status" aria-live="polite">
                {!loading && total > 0 && page <= pageCount
                  ? thousands((page - 1) * pageSize + 1) + '–' + thousands(Math.min(page * pageSize, total)) + ' of ' + thousands(total)
                  : ''}
              </span>
              {pagination}
            </div>
          </div>
        </Dialog>
      )}

      {modal === 'filter' && (
        <Dialog title="Filter records" close={() => setModal(null)}>
          <EventFilterDialog
            initialFilters={filters}
            types={types}
            sources={sourceOptions}
            apply={(value) => {
              setFilters(value)
              setPage(1)
              setModal(null)
            }}
          />
        </Dialog>
      )}

      {modal === 'export' && (
        <Dialog title="Export records" className="export-modal-dialog" close={closeExport}>
          <div className="dialog-body export-dialog">
            <p>Select one or more formats for all {thousands(total)} matching records, then choose how to deliver them.</p>

            <div className="export-section-label">Formats</div>
            <div className="export-formats" role="group" aria-label="Export formats">
              {formats.map(({ id, label, help, icon: Icon }) => {
                const isSelected = selectedFormats.includes(id)
                return (
                  <button
                    type="button"
                    key={id}
                    className="export-format-card"
                    aria-pressed={isSelected}
                    data-selected={isSelected}
                    disabled={exporting}
                    onClick={() => setSelectedFormats((prev) => toggleExportFormat(prev, id))}
                  >
                    <span className="export-format-top">
                      <Icon size={16} aria-hidden="true" />
                      <span className="export-check" aria-hidden="true">
                        {isSelected && <Check size={12} strokeWidth={2.8} />}
                      </span>
                    </span>
                    <strong>{label}</strong>
                    <small>{help}</small>
                  </button>
                )
              })}
            </div>

            <div className="export-section-label">Delivery mode</div>
            <div className="export-modes" role="group" aria-label="Delivery modes">
              <button
                type="button"
                role="switch"
                aria-checked={deliveryModes.browser}
                className="export-mode-row"
                data-active={deliveryModes.browser}
                disabled={exporting}
                onClick={() => toggleMode('browser')}
              >
                <span className="export-mode-icon"><Download size={15} aria-hidden="true" /></span>
                <span className="export-mode-text">
                  <strong>Download in browser</strong>
                  <small>Save selected files directly to your device</small>
                </span>
                <span className="export-switch-track" aria-hidden="true">
                  <span className="export-switch-thumb" />
                </span>
              </button>

              {isSuperadmin ? (
                <>
                  <div className="mode-row-with-recipients">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={effectiveDeliveryModes.telegram}
                      className="export-mode-row"
                      data-active={effectiveDeliveryModes.telegram}
                      data-disabled={!channelAvailability.telegram}
                      disabled={exporting || !channelAvailability.telegram}
                      onClick={() => toggleMode('telegram')}
                    >
                      <span className="export-mode-icon"><Send size={15} aria-hidden="true" /></span>
                      <span className="export-mode-text">
                        <strong>
                          Send via Telegram
                          {!channelAvailability.telegram && <span className="channel-disabled-badge">Disabled</span>}
                        </strong>
                        <small>
                          {channelAvailability.telegram
                            ? 'Deliver summary with details button & file attachments'
                            : 'Enable Telegram in External Connections first'}
                        </small>
                      </span>
                      <span className="export-switch-track" aria-hidden="true">
                        <span className="export-switch-thumb" />
                      </span>
                    </button>
                    <RecipientMultiSelect
                      label="Telegram export recipients"
                      options={channelAvailability.telegramRecipients.map((r) => ({
                        id: r.chat_id,
                        label: r.name,
                        sublabel: r.chat_id,
                      }))}
                      selected={exportRecipients.telegram}
                      loading={!!savingExportRecipients.telegram}
                      disabled={
                        exporting ||
                        !effectiveDeliveryModes.telegram ||
                        channelAvailability.telegramRecipients.length <= 1
                      }
                      onChange={(next) => updateExportRecipientSelection('telegram', next)}
                    />
                  </div>

                  <div className="mode-row-with-recipients">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={effectiveDeliveryModes.email}
                      className="export-mode-row"
                      data-active={effectiveDeliveryModes.email}
                      data-disabled={!channelAvailability.email}
                      disabled={exporting || !channelAvailability.email}
                      onClick={() => toggleMode('email')}
                    >
                      <span className="export-mode-icon"><Mail size={15} aria-hidden="true" /></span>
                      <span className="export-mode-text">
                        <strong>
                          Send via Email
                          {!channelAvailability.email && <span className="channel-disabled-badge">Disabled</span>}
                        </strong>
                        <small>
                          {channelAvailability.email
                            ? 'Send formatted HTML report with file attachments'
                            : 'Enable Email in External Connections first'}
                        </small>
                      </span>
                      <span className="export-switch-track" aria-hidden="true">
                        <span className="export-switch-thumb" />
                      </span>
                    </button>
                    <RecipientMultiSelect
                      label="Email export recipients"
                      options={channelAvailability.emailRecipients.map((addr) => ({ id: addr, label: addr }))}
                      selected={exportRecipients.email}
                      caseInsensitive
                      loading={!!savingExportRecipients.email}
                      disabled={
                        exporting ||
                        !effectiveDeliveryModes.email ||
                        channelAvailability.emailRecipients.length <= 1
                      }
                      onChange={(next) => updateExportRecipientSelection('email', next)}
                    />
                  </div>
                </>
              ) : (
                <p className="lab-note">
                  Standard accounts can download reports directly in the browser. External Telegram and Email delivery requires Superadmin access.
                </p>
              )}
            </div>

            <div className="dialog-actions">
              <button type="button" className="secondary-button" disabled={exporting} onClick={closeExport}>
                Cancel
              </button>
              <button
                type="button"
                className="primary-button"
                disabled={actionState.disabled || exporting || missingEmailTarget || missingTelegramTarget}
                onClick={() => void confirmExport()}
              >
                {exporting ? (
                  <Loader2 size={15} className="spin-icon" aria-hidden="true" />
                ) : actionState.hasSend && !actionState.hasBrowser ? (
                  <Send size={15} aria-hidden="true" />
                ) : (
                  <Download size={15} aria-hidden="true" />
                )}
                {exporting ? actionState.busyLabel : actionState.label}
              </button>
            </div>
          </div>
        </Dialog>
      )}
    </>
  )
}
