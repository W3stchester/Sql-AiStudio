import { useEffect, useState, type FormEvent } from 'react'
import { Check, FileText, FolderPlus, Loader2, Play, RefreshCw, Server, Square, Trash2 } from 'lucide-react'
import Dialog from './Dialog'
import { LogSourcesSkeleton } from './Skeleton'
import { apiRequest } from '../lib/modelLab'
import { toast } from '../lib/toastStore'

interface DetectedServer {
  id: string
  name: string
  installed: boolean
  log_count: number
  readable_count: number
}

interface LogSourceItem {
  id: string
  label: string
  server: string
  server_label: string
  path: string
  readable: boolean
  origin: 'discovered' | 'env' | 'custom' | 'local'
  active?: boolean
  lines?: number
  recorded?: number
  error?: string | null
}

type Status = {
  mode: 'local' | 'restricted' | 'hosted'
  token_required?: boolean
  sources?: LogSourceItem[]
  detected_servers?: DetectedServer[]
  scanned_at?: string
  running?: boolean
  source?: string | null
  active_sources?: string[]
  lines?: number
  recorded?: number
  error?: string | null
  saved?: { source?: string; sources?: string[]; parameter?: string }
}

let cachedStatus: Status | null = null

export default function LogSources({ preloading = false }: { preloading?: boolean }) {
  const [status, setStatus] = useState<Status | null>(() => cachedStatus)
  const [token, setToken] = useState('')
  const [credential, setCredential] = useState('')
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [selectionTouched, setSelectionTouched] = useState(false)
  const [parameter, setParameter] = useState<string | null>(null)
  const [customLabel, setCustomLabel] = useState('')
  const [customPath, setCustomPath] = useState('')
  const [busy, setBusy] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [addingCustom, setAddingCustom] = useState(false)
  const [removingId, setRemovingId] = useState<string | null>(null)
  const [pendingRemoveSource, setPendingRemoveSource] = useState<LogSourceItem | null>(null)

  const headers = (value: string) => (value ? { 'X-Log-Token': value } : {})

  function updateStatus(next: Status) {
    cachedStatus = next
    setStatus(next)
    if (next.mode === 'local' && !selectionTouched) {
      const readableIds = new Set((next.sources ?? []).filter((s) => s.readable).map((s) => s.id))
      const initial =
        (next.active_sources?.length ? next.active_sources : null) ??
        (next.saved?.sources?.length ? next.saved.sources : null) ??
        (next.saved?.source ? [next.saved.source] : null) ??
        (next.sources?.find((s) => s.readable) ? [next.sources.find((s) => s.readable)!.id] : [])
      setSelectedIds(initial.filter((id) => readableIds.has(id)))
    }
  }

  useEffect(() => {
    const abort = new AbortController()
    let reportedError = false
    function poll() {
      void apiRequest<Status>('/api/log-source', { headers: headers(credential) as HeadersInit, signal: abort.signal }).then(
        (latest) => {
          if (!abort.signal.aborted) {
            reportedError = false
            updateStatus(latest)
          }
        },
        (error) => {
          if (!abort.signal.aborted && !reportedError) {
            reportedError = true
            toast.error('Collector status unavailable', error instanceof Error ? error.message : 'Could not reach log collector.')
          }
        },
      )
    }
    poll()
    const timer = window.setInterval(poll, 2000)
    return () => {
      abort.abort()
      window.clearInterval(timer)
    }
  }, [credential])

  function toggleSource(id: string) {
    if (status?.running || busy) return
    setSelectionTouched(true)
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]))
  }

  async function rescanServer() {
    if (scanning) return
    setScanning(true)
    try {
      const latest = await apiRequest<Status>('/api/log-source/discover', {
        method: 'POST',
        headers: headers(credential) as HeadersInit,
      })
      updateStatus(latest)
      const readableCount = (latest.sources ?? []).filter((s) => s.readable).length
      toast.success(
        'Server log scan complete',
        `Found ${(latest.sources ?? []).length} log locations (${readableCount} readable).`,
      )
    } catch (error) {
      toast.error('Server scan failed', error instanceof Error ? error.message : 'Could not scan server log paths.')
    } finally {
      setScanning(false)
    }
  }

  async function addCustomPath(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const trimmedPath = customPath.trim()
    if (!trimmedPath || addingCustom) return
    setAddingCustom(true)
    try {
      const latest = await apiRequest<Status>('/api/log-source/custom', {
        method: 'POST',
        headers: { ...headers(credential), 'Content-Type': 'application/json' } as HeadersInit,
        body: JSON.stringify({
          path: trimmedPath,
          label: customLabel.trim() || undefined,
        }),
      })
      updateStatus(latest)
      const added = (latest.sources ?? []).find((s) => s.path === trimmedPath)
      if (added && added.readable && !latest.running) {
        setSelectionTouched(true)
        setSelectedIds((prev) => (prev.includes(added.id) ? prev : [...prev, added.id]))
      }
      setCustomLabel('')
      setCustomPath('')
      toast.success(
        'Custom log path added',
        added?.readable
          ? `Registered ${trimmedPath} and ready to sniff.`
          : `Registered ${trimmedPath} (currently not readable by this process).`,
      )
    } catch (error) {
      toast.error('Could not add log path', error instanceof Error ? error.message : 'Invalid custom log path.')
    } finally {
      setAddingCustom(false)
    }
  }

  async function removeCustomPath(id: string) {
    if (removingId) return
    setRemovingId(id)
    try {
      const latest = await apiRequest<Status>(`/api/log-source/custom/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: headers(credential) as HeadersInit,
      })
      setSelectedIds((prev) => prev.filter((item) => item !== id))
      updateStatus(latest)
      setPendingRemoveSource(null)
      toast.success('Custom log path removed', 'The log location has been removed from the collector list.')
    } catch (error) {
      toast.error('Could not remove log path', error instanceof Error ? error.message : 'Remove failed.')
    } finally {
      setRemovingId(null)
    }
  }

  async function control(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    const stopping = !!status?.running
    const readableSet = new Set((status?.sources ?? []).filter((s) => s.readable).map((s) => s.id))
    const chosen = selectedIds.filter((id) => readableSet.has(id))
    try {
      await apiRequest('/api/log-source/' + (stopping ? 'stop' : 'start'), {
        method: 'POST',
        headers: { ...headers(credential), 'Content-Type': 'application/json' } as HeadersInit,
        body: JSON.stringify({
          sources: chosen,
          parameter: (parameter ?? status?.saved?.parameter ?? '').trim(),
        }),
      })
      const latest = await apiRequest<Status>('/api/log-source', { headers: headers(credential) as HeadersInit })
      updateStatus(latest)
      toast.success(
        stopping ? 'Log monitoring stopped' : 'Log monitoring started',
        stopping
          ? 'All access log watchers have been paused.'
          : `Simultaneously sniffing ${chosen.length} log ${chosen.length === 1 ? 'location' : 'locations'} in real time.`,
      )
    } catch (error) {
      toast.error(
        stopping ? 'Could not stop collector' : 'Could not start collector',
        error instanceof Error ? error.message : 'The monitor could not be updated.',
      )
    } finally {
      setBusy(false)
    }
  }

  const sources = status?.sources ?? []
  const readableIds = new Set(sources.filter((item) => item.readable).map((item) => item.id))
  const effectiveSelected = status?.running
    ? (status.active_sources ?? [])
    : selectedIds.filter((id) => readableIds.has(id))
  const canStart = effectiveSelected.length > 0
  const detectedServers = status?.detected_servers ?? []

  return (
    <section className="page-section" aria-label="Server log connection">
      {preloading || !status ? (
        <LogSourcesSkeleton />
      ) : status.mode === 'hosted' ? (
        <div className="channel-grid" style={{ marginTop: 0 }}>
          <div className="channel-card">
            <div className="channel-card-body">
              <p className="lab-note">
                This hosted preview cannot follow files on another server. Run SQL-Sniffer directly on the web server or on a host with a read-only mount of its access logs, then open this page there.
              </p>
            </div>
          </div>
        </div>
      ) : status.mode === 'restricted' ? (
        <div className="channel-grid">
          <form
            className="channel-card"
            onSubmit={(event) => {
              event.preventDefault()
              setCredential(token)
              toast.info('Collector token applied', 'Reconnecting to the log collector.')
            }}
          >
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="channel-icon-box"><Server size={16} /></span>
                <div>
                  <h3>Collector authentication</h3>
                  <p className="channel-meta">{status.token_required ? 'Token required' : 'Localhost only'}</p>
                </div>
              </div>
            </div>
            <div className="channel-card-body">
              <p className="lab-note">
                {status.token_required
                  ? 'Enter the collector token configured by the server administrator.'
                  : 'Open the dashboard on the collector host at localhost to manage its log sources.'}
              </p>
              {status.token_required && (
                <label className="form-field">
                  <span>Collector token</span>
                  <input type="password" value={token} onChange={(event) => setToken(event.target.value)} required />
                </label>
              )}
            </div>
            {status.token_required && (
              <div className="channel-card-foot">
                <button type="submit" className="primary-button">Connect</button>
              </div>
            )}
          </form>
        </div>
      ) : (
        <div className="channel-grid" style={{ marginTop: 0 }}>
          <form className="channel-card" data-active={!!status.running} onSubmit={control}>
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="channel-icon-box" data-enabled={!!status.running}>
                  <Server size={16} aria-hidden="true" />
                </span>
                <div>
                  <h3>Multi-location log collector</h3>
                  <div className="channel-meta">
                    <span className="channel-meta-state" data-enabled={!!status.running}>
                      {status.running ? `Running (${effectiveSelected.length} active)` : 'Stopped'}
                    </span>
                    <span aria-hidden="true">-</span>
                    <span>Auto-discovered &amp; custom logs</span>
                  </div>
                </div>
              </div>
              <button
                type="button"
                className="secondary-button"
                disabled={scanning}
                onClick={() => void rescanServer()}
                title="Re-scan installed web servers and log paths"
              >
                <RefreshCw size={13} className={scanning ? 'spin-icon' : undefined} aria-hidden="true" />
                {scanning ? 'Scanning…' : 'Re-scan'}
              </button>
            </div>

            <div className="channel-card-body">
              <div className="collector-stats" role="status">
                <div className="collector-stat">
                  <span>Collector state</span>
                  <strong data-running={!!status.running}>{status.running ? 'Active' : 'Idle'}</strong>
                </div>
                <div className="collector-stat">
                  <span>Lines read</span>
                  <strong>{(status.lines ?? 0).toLocaleString()}</strong>
                </div>
                <div className="collector-stat">
                  <span>Events recorded</span>
                  <strong>{(status.recorded ?? 0).toLocaleString()}</strong>
                </div>
              </div>

              {detectedServers.length > 0 && (
                <div className="log-servers-bar" aria-label="Detected web servers">
                  {detectedServers.map((srv) => (
                    <span className="log-server-chip" key={srv.id}>
                      <strong>{srv.name}</strong>
                      <span>
                        {srv.readable_count}/{srv.log_count} readable
                      </span>
                    </span>
                  ))}
                </div>
              )}

              {status.error && <p className="form-error" role="alert">{status.error}</p>}

              <div className="form-field">
                <span>Access log locations (select one or more)</span>
                {sources.length === 0 ? (
                  <p className="lab-note">
                    No access logs were auto-discovered yet. Add a custom log path on the right or click <strong>Re-scan</strong>.
                  </p>
                ) : (
                  <div className="log-source-list" role="group" aria-label="Access log sources">
                    {sources.map((item) => {
                      const checked = effectiveSelected.includes(item.id)
                      const disabled = !item.readable || !!status.running || busy
                      return (
                        <div className="log-source-row" key={item.id} data-disabled={!item.readable}>
                          <button
                            type="button"
                            className="log-source-toggle"
                            role="checkbox"
                            aria-checked={checked}
                            data-selected={checked}
                            disabled={disabled}
                            onClick={() => toggleSource(item.id)}
                          >
                            <span className="export-check" aria-hidden="true">
                              {checked && <Check size={11} strokeWidth={2.8} />}
                            </span>
                            <span className="log-source-meta">
                              <span className="log-source-top">
                                <strong>{item.label}</strong>
                                <span className="log-server-tag">{item.server_label}</span>
                                {!item.readable && <span className="channel-disabled-badge">Not readable</span>}
                                {item.active && (
                                  <span className="log-active-tag">
                                    Watching - {(item.lines ?? 0).toLocaleString()} lines - {(item.recorded ?? 0).toLocaleString()} events
                                  </span>
                                )}
                              </span>
                              <code className="log-source-path">{item.path}</code>
                            </span>
                          </button>
                          {item.origin === 'custom' && !item.active && (
                            <button
                              type="button"
                              className="icon-button log-source-remove"
                              aria-label={`Remove ${item.path}`}
                              title="Remove custom log path"
                              disabled={removingId === item.id || !!status.running}
                              onClick={() => setPendingRemoveSource(item)}
                            >
                              {removingId === item.id ? <Loader2 size={13} className="spin-icon" /> : <Trash2 size={13} />}
                            </button>
                          )}
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>

              <label className="form-field">
                <span>Query parameter (optional)</span>
                <input
                  value={parameter ?? status.saved?.parameter ?? ''}
                  maxLength={80}
                  placeholder="e.g. q"
                  disabled={busy || !!status.running}
                  onChange={(event) => setParameter(event.target.value)}
                  name="parameter"
                />
                <span className="form-field-hint">
                  Leave blank to inspect the first populated query parameter. Every captured event records its exact log source and path.
                </span>
              </label>
            </div>

            <div className="channel-card-foot">
              <button
                type="submit"
                className={status.running ? 'danger-button' : 'primary-button'}
                disabled={busy || (!status.running && !canStart)}
              >
                {busy ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : status.running ? (
                  <Square size={14} aria-hidden="true" />
                ) : (
                  <Play size={14} aria-hidden="true" />
                )}
                {busy
                  ? 'Updating…'
                  : status.running
                    ? 'Stop monitoring'
                    : `Start monitoring${effectiveSelected.length > 0 ? ` (${effectiveSelected.length})` : ''}`}
              </button>
            </div>
          </form>

          <div className="channel-card">
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="channel-icon-box">
                  <FileText size={16} aria-hidden="true" />
                </span>
                <div>
                  <h3>Add custom log path &amp; Ubuntu setup</h3>
                  <p className="channel-meta">Nginx, Apache2, OpenResty, Caddy, Lighttpd &amp; HAProxy</p>
                </div>
              </div>
            </div>
            <div className="channel-card-body">
              <form className="log-custom-form" onSubmit={(e) => void addCustomPath(e)}>
                <div className="field-row">
                  <label className="form-field">
                    <span>Source label (optional)</span>
                    <input
                      value={customLabel}
                      maxLength={80}
                      placeholder="e.g. Billing API Nginx"
                      onChange={(e) => setCustomLabel(e.target.value)}
                    />
                  </label>
                  <label className="form-field">
                    <span>Absolute log file path</span>
                    <input
                      value={customPath}
                      maxLength={512}
                      placeholder="/var/log/nginx/access.log"
                      required
                      onChange={(e) => setCustomPath(e.target.value)}
                    />
                  </label>
                </div>
                <div>
                  <button type="submit" className="secondary-button" disabled={addingCustom || !customPath.trim()}>
                    {addingCustom ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <FolderPlus size={14} aria-hidden="true" />}
                    {addingCustom ? 'Adding…' : 'Add log location'}
                  </button>
                </div>
              </form>

              <div className="setup-steps">
                <span className="setup-steps-title">Ubuntu automatic deployment</span>
                <ol>
                  <li>
                    Run the installer as <strong>root</strong> (non-root execution is rejected automatically):{' '}
                    <code>sudo deploy/ubuntu/sqlsniffer install</code>
                  </li>
                  <li>
                    The installer creates the dedicated <code>sqlsniffer</code> system user, grants read-only ACL &amp; group permissions to detected web server logs, and registers all discovered paths.
                  </li>
                  <li>
                    After installing new sites or web servers, run <code>sudo sqlsniffer grant-log-access</code> and click <strong>Re-scan</strong> above.
                  </li>
                </ol>
              </div>
            </div>
            <div className="channel-card-foot">
              <span className="lab-note">
                {sources.filter((s) => s.readable).length} of {sources.length} discovered &amp; configured log locations readable
              </span>
            </div>
          </div>
        </div>
      )}

      {pendingRemoveSource && (
        <Dialog
          title="Remove custom log path?"
          close={() => !removingId && setPendingRemoveSource(null)}
        >
          <div className="dialog-body">
            <p>
              Remove custom log location <strong>{pendingRemoveSource.label}</strong> (
              <code>{pendingRemoveSource.path}</code>) from the collector list? The log file on disk will not be deleted.
            </p>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={!!removingId}
                onClick={() => setPendingRemoveSource(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={!!removingId}
                onClick={() => void removeCustomPath(pendingRemoveSource.id)}
              >
                {removingId === pendingRemoveSource.id ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : (
                  <Trash2 size={14} aria-hidden="true" />
                )}
                {removingId === pendingRemoveSource.id ? 'Removing…' : 'Remove path'}
              </button>
            </div>
          </div>
        </Dialog>
      )}
    </section>
  )
}
