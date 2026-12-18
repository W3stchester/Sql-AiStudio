import { lazy, Suspense, useEffect, useRef, useState, type CSSProperties, type FormEvent, type MouseEvent } from 'react'
import {
  Activity, Archive, Bell, CalendarClock, ChevronDown, ChevronRight, CircleAlert, CircleCheck, Cpu, Download, ExternalLink, FileSpreadsheet,
  Gauge, Globe2, LayoutDashboard, Loader2, Lock, LogOut, Menu, Plug, Radio, RefreshCw,
  ScanLine, Server, Settings2, Shield, ShieldAlert, ShieldCheck, SlidersHorizontal, Trash2, Users,
} from 'lucide-react'
import { deleteEvent, getAlertDelivery, getEvents, getHealth, getStats, postExplainQuery, postScan } from './lib/api'
import { fetchAuthStatus, logoutAuth, type AuthUser } from './lib/auth'
import {
  fetchLogoutActivitySnapshot,
  hydrateActiveBatchJob,
  resetClientJobCacheAfterLogout,
  stopBrowserUploadsForLogout,
  type LogoutActivitySnapshot,
} from './lib/backgroundJobs'
import { resolveEventOrigin } from './lib/eventExportData'
import { isQueryScanEvent } from './lib/eventFilters'
import { absoluteTime, tehranClock, thousands } from './lib/format'
import { preview, previewEvents } from './lib/preview'
import { usePolling } from './lib/usePolling'
import { toast } from './lib/toastStore'
import AnimatedNumber from './components/AnimatedNumber'
import AuthGate from './components/AuthGate'
import Trend from './components/Trend'
import Dialog from './components/Dialog'
import EventLog, { Verdict } from './components/EventLog'
import ExplainabilityView from './components/ExplainabilityView'
import ModelStatusCard from './components/ModelStatusCard'
import SourceFlag, { countryName } from './components/SourceFlag'
import AlertToast from './components/AlertToast'
import ToastViewport from './components/ToastViewport'
import { PageSkeleton } from './components/Skeleton'
import type { AlertDeliveryJob, NotificationsSection, PreferencesSection, QueryExplanation, ScanEvent } from './types'

type Mode = 'auto' | 'live' | 'sample'
const MODE_STORAGE_KEY = 'sql-sniffer-mode'

function readMode(): Mode {
  try {
    const raw = localStorage.getItem(MODE_STORAGE_KEY)
    if (raw === 'live' || raw === 'sample') return raw
  } catch {
    // ignore storage errors
  }
  return 'auto'
}

const pages = {
  dashboard: {
    path: '/',
    label: 'Dashboard',
    title: 'Security Dashboard',
    subtitle: 'Real-time SQL injection telemetry, traffic trends, and event inspection.',
    icon: LayoutDashboard,
  },
  threats: {
    path: '/threats/',
    label: 'Threat Response',
    title: 'Threat Response',
    subtitle: 'Active security posture, top offending sources, and incident playbooks.',
    icon: Gauge,
  },
  settings: {
    path: '/settings/',
    label: 'Model',
    title: 'Detection Model',
    subtitle: 'Inspect active detector readiness, compare benchmarks, and train custom CSV models.',
    icon: Cpu,
  },
  logs: {
    path: '/log-sources/',
    label: 'Log Sources',
    title: 'Log Sources',
    subtitle: 'Stream Apache and Nginx access logs directly into the detection pipeline.',
    icon: Server,
  },
  notifications: {
    path: '/notifications/',
    label: 'Alerts & Channels',
    title: 'Alerts & Channels',
    subtitle: 'Configure real-time security alert rules and manage Email and Telegram connections.',
    icon: Bell,
  },
  access: {
    path: '/access/',
    label: 'Access & Accounts',
    title: 'Access & Accounts',
    subtitle: 'Manage Superadmin privilege, account password, and Viewer user accounts.',
    icon: Users,
  },
  preferences: {
    path: '/preferences/',
    label: 'Preferences',
    title: 'Preferences',
    subtitle: 'Manage telemetry scope, manual backup & restore, automated backup schedules, and selective data cleanup.',
    icon: Settings2,
  },
  'batch-scan': {
    path: '/batch-scan/',
    label: 'Batch Scan',
    title: 'Batch CSV Scan',
    subtitle: 'Analyze CSV query datasets with any detector model, inspect detections, and export full reports.',
    icon: FileSpreadsheet,
  },
}
type Page = keyof typeof pages
const PREF_SUBMENU_ITEMS: Array<{ id: PreferencesSection; label: string; icon: typeof Archive }> = [
  { id: 'telemetry-scope', label: 'Telemetry Scope', icon: SlidersHorizontal },
  { id: 'manual-backup', label: 'Manual Backup', icon: Archive },
  { id: 'scheduled-backup', label: 'Scheduled Backup', icon: CalendarClock },
  { id: 'clear-history', label: 'Clear History', icon: Trash2 },
]

function parsePrefSectionFromLocation(): PreferencesSection {
  const clean = window.location.pathname.replace(/\/$/, '').replace(/\/index\.html$/, '')
  if (clean === '/backups') return 'scheduled-backup'
  const params = new URLSearchParams(window.location.search)
  const raw = params.get('section') || window.location.hash.replace(/^#/, '')
  if (raw === 'telemetry-scope' || raw === 'scheduled-backup' || raw === 'clear-history' || raw === 'manual-backup') return raw
  return 'manual-backup'
}

const NOTIF_SUBMENU_ITEMS: Array<{ id: NotificationsSection; label: string; icon: typeof Bell }> = [
  { id: 'notifications', label: 'Notification', icon: Bell },
  { id: 'connections', label: 'External Connections', icon: Plug },
]

function parseNotifSectionFromLocation(): NotificationsSection {
  const params = new URLSearchParams(window.location.search)
  const raw = params.get('section') || window.location.hash.replace(/^#/, '')
  if (raw === 'connections' || raw === 'notifications') return raw
  return 'notifications'
}

const routes = {
  threats: () => import('./components/Threat'),
  settings: () => import('./components/ModelLab'),
  logs: () => import('./components/LogSources'),
  notifications: () => import('./components/NotificationSettings'),
  access: () => import('./components/UserManagement'),
  preferences: () => import('./components/PreferencesPage'),
  'batch-scan': () => import('./components/BatchScan'),
}
const ThreatResponse = lazy(routes.threats)
const ModelLab = lazy(routes.settings)
const LogSources = lazy(routes.logs)
const NotificationSettings = lazy(routes.notifications)
const UserManagement = lazy(routes.access)
const PreferencesPage = lazy(routes.preferences)
const BatchScan = lazy(routes['batch-scan'])

const currentPage = (): Page => {
  const clean = window.location.pathname.replace(/\/$/, '').replace(/\/index\.html$/, '')
  if (clean === '/backups') return 'preferences'
  return (
    (Object.keys(pages) as Page[]).find((key) => pages[key].path.replace(/\/$/, '') === clean) ?? 'dashboard'
  )
}

const palette = ['#38bdf8', '#818cf8', '#f59e0b', '#64748b']
const emptyEvents: ScanEvent[] = []
type Modal = 'scan' | 'event' | null
const adminOnlyPages = new Set<Page>(['logs', 'notifications', 'preferences'])
const toolPages = new Set<Page>(['batch-scan'])

export default function App() {
  const [authLoading, setAuthLoading] = useState(true)
  const [authInitialized, setAuthInitialized] = useState(true)
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null)
  const [hasSuperadmin, setHasSuperadmin] = useState(false)
  const [signingOut, setSigningOut] = useState(false)
  const [logoutChecking, setLogoutChecking] = useState(false)
  const [confirmLogoutOpen, setConfirmLogoutOpen] = useState(false)
  const [logoutSnapshot, setLogoutSnapshot] = useState<LogoutActivitySnapshot | null>(null)

  const authenticated = Boolean(currentUser)
  const isSuperadmin = Boolean(currentUser?.isSuperadmin)

  const [page, setPage] = useState(currentPage)
  const [prefSection, setPrefSection] = useState<PreferencesSection>(parsePrefSectionFromLocation)
  const [prefMenuOpen, setPrefMenuOpen] = useState<boolean>(() => currentPage() === 'preferences')
  const [notifSection, setNotifSection] = useState<NotificationsSection>(parseNotifSectionFromLocation)
  const [notifMenuOpen, setNotifMenuOpen] = useState<boolean>(() => currentPage() === 'notifications')
  const navigated = useRef(false)
  const navRef = useRef<HTMLElement>(null)
  const [navFadeBottom, setNavFadeBottom] = useState(false)

  const health = usePolling(getHealth, 10000, authenticated)
  const pollServerHistory = authenticated && !!health.data
  const stats = usePolling(getStats, 4000, pollServerHistory)
  const events = usePolling((signal) => getEvents(8, 'Suspicious', signal), 4000, pollServerHistory && page === 'threats')
  const [mode, setMode] = useState<Mode>(readMode)
  const [menuOpen, setMenuOpen] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [refreshKey, setRefreshKey] = useState(0)
  const [scanVersion, setScanVersion] = useState(0)
  const [modal, setModal] = useState<Modal>(null)
  const [selected, setSelected] = useState<ScanEvent | null>(null)
  const [selectedExplanation, setSelectedExplanation] = useState<QueryExplanation | null>(null)
  const [explanationLoading, setExplanationLoading] = useState(false)
  const [confirmDeleteEventId, setConfirmDeleteEventId] = useState<number | null>(null)
  const [deletingEventId, setDeletingEventId] = useState<number | null>(null)
  const [query, setQuery] = useState('')
  const [result, setResult] = useState<ScanEvent | null>(null)
  const [busy, setBusy] = useState(false)
  const [alertDelivery, setAlertDelivery] = useState<AlertDeliveryJob | null>(null)

  useEffect(() => {
    if (modal !== 'event' || !selected) {
      setSelectedExplanation(null)
      setExplanationLoading(false)
      return
    }
    if (selected.explainability) {
      setSelectedExplanation(selected.explainability)
      setExplanationLoading(false)
      return
    }
    const controller = new AbortController()
    setExplanationLoading(true)
    setSelectedExplanation(null)
    postExplainQuery(selected.query, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setSelectedExplanation(res)
      })
      .catch(() => {
        if (!controller.signal.aborted) setSelectedExplanation(null)
      })
      .finally(() => {
        if (!controller.signal.aborted) setExplanationLoading(false)
      })
    return () => controller.abort()
  }, [modal, selected])

  const liveStats = stats.data
  const showSample = mode === 'sample' || (mode === 'auto' && (liveStats?.totals.requests === 0 || (!liveStats && !!(stats.error || health.error))))
  const snapshot = showSample ? preview : liveStats
  const totals = snapshot?.totals
  const history = snapshot?.timeseries ?? []
  const allEvents = showSample ? previewEvents : events.data?.events ?? emptyEvents
  const connected = !!health.data && !health.error
  const historyLoading = (health.loading || stats.loading) && !snapshot
  const topLoading = refreshing || historyLoading || (health.loading && !health.data)
  const lastTraffic = history.slice(-8)
  const trafficPeak = Math.max(1, ...lastTraffic.map((item) => item.attacks + item.normal))
  const breakdown = snapshot?.by_type ?? []
  const chartTypes = breakdown.slice(0, 3)
  const remaining = breakdown.slice(3).reduce((total, item) => total + item.count, 0)
  if (remaining) chartTypes.push({ type: 'Other patterns', count: remaining })
  const breakdownTotal = chartTypes.reduce((total, item) => total + item.count, 0)
  let offset = 0
  const slices = chartTypes.map((item, index) => {
    const start = offset
    offset += (100 * item.count) / Math.max(1, breakdownTotal)
    return palette[index] + ' ' + start + '% ' + offset + '%'
  })
  const normalShare = totals?.requests ? Math.min(100, (100 * totals.normal) / totals.requests) : 0
  const alertCoverage = totals?.attacks ? Math.min(100, (100 * totals.alerts) / totals.attacks) : 0
  const animKey = showSample ? 'sample' : 'live'

  function changeMode(nextMode: Mode) {
    setMode(nextMode)
    try {
      localStorage.setItem(MODE_STORAGE_KEY, nextMode)
    } catch {
      return
    }
  }

  useEffect(() => {
    const controller = new AbortController()
    void fetchAuthStatus(controller.signal)
      .then((status) => {
        if (controller.signal.aborted) return
        setAuthInitialized(status.initialized)
        setCurrentUser(status.authenticated ? status.user : null)
        setHasSuperadmin(status.has_superadmin)
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setCurrentUser(null)
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setAuthLoading(false)
      })
    return () => controller.abort()
  }, [])

  // Hydrate any server-side batch scan job when user signs in
  useEffect(() => {
    if (!authenticated) return
    void hydrateActiveBatchJob(true)
  }, [authenticated, currentUser?.id])

  // Keep session & Superadmin status synced if CLI rotates/demotes Superadmin
  useEffect(() => {
    if (!authenticated) return
    const timer = window.setInterval(() => {
      void fetchAuthStatus()
        .then((status) => {
          setAuthInitialized(status.initialized)
          setHasSuperadmin(status.has_superadmin)
          if (!status.authenticated || !status.user) {
            resetClientJobCacheAfterLogout()
            setCurrentUser(null)
            return
          }
          setCurrentUser((prev) => {
            if (prev?.isSuperadmin && !status.user?.isSuperadmin) {
              toast.info('Superadmin privileges revoked', 'Your session has returned to read-only Viewer mode.')
            }
            return status.user
          })
        })
        .catch(() => undefined)
    }, 15_000)
    return () => window.clearInterval(timer)
  }, [authenticated])

  useEffect(() => {
    document.title = pages[page].title + ' - SQL-Sniffer'
  }, [page])

  useEffect(() => {
    const sync = (event: StorageEvent) => {
      if (event.storageArea !== localStorage) return
      if (!event.key || event.key === MODE_STORAGE_KEY) setMode(readMode())
    }
    const restore = (event: PageTransitionEvent) => {
      if (event.persisted) setMode(readMode())
    }
    window.addEventListener('storage', sync)
    window.addEventListener('pageshow', restore)
    return () => {
      window.removeEventListener('storage', sync)
      window.removeEventListener('pageshow', restore)
    }
  }, [])

  // Track vertical overflow on sidebar navigation to render bottom fade instead of a scrollbar
  useEffect(() => {
    const el = navRef.current
    if (!el || !authenticated) return
    const updateFade = () => {
      const remainingScroll = el.scrollHeight - el.scrollTop - el.clientHeight
      setNavFadeBottom(remainingScroll > 2)
    }
    updateFade()
    el.addEventListener('scroll', updateFade, { passive: true })
    window.addEventListener('resize', updateFade)
    let ro: ResizeObserver | null = null
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(updateFade)
      ro.observe(el)
    }
    return () => {
      el.removeEventListener('scroll', updateFade)
      window.removeEventListener('resize', updateFade)
      ro?.disconnect()
    }
  }, [authenticated, isSuperadmin, menuOpen, prefMenuOpen, notifMenuOpen])

  // Hard 15-second max lifetime for the live notification delivery pop-up
  useEffect(() => {
    if (!alertDelivery) return
    const hardTimer = window.setTimeout(() => {
      setAlertDelivery((current) => (current?.id === alertDelivery.id ? null : current))
    }, 15_000)
    return () => window.clearTimeout(hardTimer)
  }, [alertDelivery?.id])

  useEffect(() => {
    if (!alertDelivery) return
    if (alertDelivery.done) {
      const dismissTimer = window.setTimeout(() => {
        setAlertDelivery((current) => (current?.id === alertDelivery.id ? null : current))
      }, 6500)
      return () => window.clearTimeout(dismissTimer)
    }

    const controller = new AbortController()
    const timer = window.setInterval(() => {
      void getAlertDelivery(alertDelivery.id, controller.signal)
        .then((latest) => {
          if (controller.signal.aborted) return
          setAlertDelivery((current) => (current?.id === latest.id ? latest : current))
          if (latest.done && latest.channels.some((c) => c.status === 'sent')) {
            stats.refresh()
            events.refresh()
            setRefreshKey((value) => value + 1)
          }
        })
        .catch(() => undefined)
    }, 350)

    return () => {
      controller.abort()
      window.clearInterval(timer)
    }
  }, [alertDelivery?.id, alertDelivery?.done])

  useEffect(() => {
    const onBack = () => {
      navigated.current = true
      setPage(currentPage())
      setPrefSection(parsePrefSectionFromLocation())
      setNotifSection(parseNotifSectionFromLocation())
      setMenuOpen(false)
      setModal(null)
    }
    window.addEventListener('popstate', onBack)
    return () => window.removeEventListener('popstate', onBack)
  }, [])

  function preload(next: Page) {
    if (next !== 'dashboard') void routes[next]().catch(() => undefined)
  }

  function navigateToPage(next: Page) {
    setMenuOpen(false)
    if (page === next) return
    setModal(null)
    navigated.current = true
    const targetUrl =
      next === 'preferences'
        ? `${pages.preferences.path}?section=${prefSection}`
        : next === 'notifications'
          ? `${pages.notifications.path}?section=${notifSection}`
          : pages[next].path
    window.history.pushState(null, '', targetUrl)
    setPage(next)
    window.scrollTo(0, 0)
  }

  function navigateToPreferencesSection(section: PreferencesSection) {
    setMenuOpen(false)
    setModal(null)
    setPrefSection(section)
    navigated.current = true
    window.history.pushState(null, '', `${pages.preferences.path}?section=${section}`)
    setPage('preferences')
    window.scrollTo(0, 0)
  }

  function navigateToNotificationsSection(section: NotificationsSection) {
    setMenuOpen(false)
    setModal(null)
    setNotifSection(section)
    navigated.current = true
    window.history.pushState(null, '', `${pages.notifications.path}?section=${section}`)
    setPage('notifications')
    window.scrollTo(0, 0)
  }

  function navigate(event: MouseEvent<HTMLAnchorElement>, next: Page) {
    if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    navigateToPage(next)
  }

  function refresh() {
    setRefreshing(true)
    setRefreshKey((value) => value + 1)
    stats.refresh()
    events.refresh()
    health.refresh()
    toast.info('Refreshing telemetry', 'Fetching the latest dashboard metrics and events.', 2400)
    window.setTimeout(() => setRefreshing(false), 680)
  }

  function closeModal() {
    if (modal === 'scan') {
      setQuery('')
      setResult(null)
    }
    setConfirmDeleteEventId(null)
    setModal(null)
  }

  function open(kind: Modal) {
    if (kind === 'scan') {
      setQuery('')
      setResult(null)
    }
    setConfirmDeleteEventId(null)
    setModal(kind)
    setMenuOpen(false)
  }

  async function handleDeleteSelectedEvent() {
    if (!selected || selected.source === 'sample' || !isSuperadmin || !isQueryScanEvent(selected)) return
    const numericId = typeof selected.id === 'number' ? selected.id : Number(selected.id)
    if (!Number.isInteger(numericId) || numericId < 1 || deletingEventId !== null) return
    setDeletingEventId(numericId)
    try {
      await deleteEvent(numericId)
      setConfirmDeleteEventId(null)
      setModal(null)
      setSelected(null)
      stats.refresh()
      events.refresh()
      health.refresh()
      setRefreshKey((value) => value + 1)
      toast.success('Event deleted', 'Removed the event record from telemetry history.')
    } catch (err) {
      toast.error('Delete failed', err instanceof Error ? err.message : 'Could not delete event.')
    } finally {
      setDeletingEventId(null)
    }
  }

  async function requestLogout() {
    if (signingOut || logoutChecking) return
    setLogoutChecking(true)
    try {
      const activity = await fetchLogoutActivitySnapshot()
      setLogoutSnapshot(activity)
      setConfirmLogoutOpen(true)
    } finally {
      setLogoutChecking(false)
    }
  }

  async function confirmLogout() {
    if (signingOut) return
    setSigningOut(true)
    try {
      stopBrowserUploadsForLogout()
      await logoutAuth()
      resetClientJobCacheAfterLogout()
      setConfirmLogoutOpen(false)
      setLogoutSnapshot(null)
      setCurrentUser(null)
      setModal(null)
      setAlertDelivery(null)
      setAuthInitialized(true)
      toast.info('Signed out', 'Your session has been ended.')
    } finally {
      setSigningOut(false)
    }
  }

  function downloadSingleScanResult(ev: ScanEvent) {
    const blob = new Blob([JSON.stringify(ev, null, 2) + '\n'], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `sql-sniffer-scan-${ev.verdict.toLowerCase()}-${Date.now()}.json`
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1500)
  }

  async function scan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || !health.data?.model_loaded || !query.trim()) return
    setBusy(true)
    setResult(null)
    try {
      const scanned = await postScan(query.trim())
      const { alert_delivery: delivery, ...cleanEvent } = scanned
      setResult(cleanEvent)
      if (isSuperadmin && delivery && delivery.channels.length) {
        setAlertDelivery(delivery)
      }
      if (isSuperadmin) {
        stats.refresh()
        events.refresh()
        health.refresh()
        changeMode('live')
        setScanVersion((value) => value + 1)
      }
    } catch (exception) {
      toast.error('Query scan failed', exception instanceof Error ? exception.message : 'The scan could not be completed.')
    } finally {
      setBusy(false)
    }
  }

  if (authLoading) {
    return (
      <div className="auth-shell">
        <div className="auth-loading">
          <Loader2 size={24} className="spin-icon" aria-hidden="true" />
          <span>Checking session…</span>
        </div>
      </div>
    )
  }

  if (!authenticated || !currentUser) {
    return (
      <>
        <AuthGate
          initialized={authInitialized}
          onAuthenticated={(user, superadminExists) => {
            setAuthInitialized(true)
            setCurrentUser(user)
            setHasSuperadmin(superadminExists)
          }}
        />
        <ToastViewport modalActive={false} offsetForAlert={false} />
      </>
    )
  }

  const visiblePages = (Object.keys(pages) as Page[]).filter(
    (key) => !toolPages.has(key) && (isSuperadmin || !adminOnlyPages.has(key)),
  )
  const isLockedPage = !isSuperadmin && adminOnlyPages.has(page)
  return (
    <div className="workspace">
      <div className="navigation-shell">
        <header className="topbar">
          <div className="brand-group">
            <button
              type="button"
              className="icon-button mobile-menu"
              onClick={() => setMenuOpen(!menuOpen)}
              aria-label="Toggle navigation"
              aria-expanded={menuOpen}
              aria-controls="sidebar"
            >
              <Menu size={19} />
            </button>
            <a href="/" className="brand" onClick={(event) => navigate(event, 'dashboard')}>
              <span className="brand-mark"><Shield size={16} strokeWidth={2.4} /></span>
              <span>SQL<span className="brand-name-accent">-Sniffer</span></span>
            </a>
            <span className="topbar-divider" aria-hidden="true" />
            <div className="topbar-crumb" aria-label="Breadcrumb">
              <span>{toolPages.has(page) ? 'Tools' : 'Workspace'}</span>
              <span aria-hidden="true">/</span>
              <strong>{pages[page].label}</strong>
            </div>
          </div>

          <div className="top-actions">
            <div className="account-chip" title={`Signed in as ${currentUser.username} (${isSuperadmin ? 'Superadmin' : 'Viewer'})`}>
              <span className="account-name">{currentUser.username}</span>
              <span
                className={'role-badge ' + (isSuperadmin ? 'role-badge-superadmin' : 'role-badge-viewer')}
                title={isSuperadmin ? 'Superadmin' : 'Viewer'}
                aria-label={isSuperadmin ? 'Superadmin' : 'Viewer'}
              >
                {isSuperadmin ? <ShieldCheck size={14} aria-hidden="true" /> : <Lock size={14} aria-hidden="true" />}
                <span className="role-badge-label">{isSuperadmin ? 'Superadmin' : 'Viewer'}</span>
              </span>
            </div>
            <button
              type="button"
              className="icon-button refresh-control"
              data-spinning={refreshing}
              title="Refresh data"
              aria-label="Refresh data"
              onClick={refresh}
            >
              <RefreshCw size={16} />
            </button>
            <button
              type="button"
              className="icon-button"
              title="Sign out"
              aria-label="Sign out"
              disabled={signingOut || logoutChecking}
              onClick={() => void requestLogout()}
            >
              {signingOut || logoutChecking ? <Loader2 size={16} className="spin-icon" aria-hidden="true" /> : <LogOut size={16} />}
            </button>
          </div>

          <div className="topbar-progress" data-active={topLoading} aria-hidden="true" />
        </header>

        {menuOpen && <div className="sidebar-backdrop" onClick={() => setMenuOpen(false)} aria-hidden="true" />}

        <aside className={'sidebar' + (menuOpen ? ' sidebar-open' : '')} id="sidebar">
          <div className="sidebar-nav-shell" data-fade-bottom={navFadeBottom}>
            <nav ref={navRef} aria-label="Workspace">
              <p className="sidebar-label">Workspace</p>
              {visiblePages.map((key) => {
                const { path, label, icon: Icon } = pages[key]
                if (key === 'notifications') {
                  return (
                    <div key={path} className="nav-group">
                      <div className={'nav-item-split' + (page === 'notifications' ? ' nav-active' : '')}>
                        <a
                          href={`${path}?section=${notifSection}`}
                          onPointerEnter={() => preload('notifications')}
                          onFocus={() => preload('notifications')}
                          onClick={(event) => navigate(event, 'notifications')}
                          className="nav-item-link"
                          aria-current={page === 'notifications' ? 'page' : undefined}
                        >
                          <Icon size={16} strokeWidth={1.85} />
                          <span>{label}</span>
                        </a>
                        <button
                          type="button"
                          className="nav-expand-btn"
                          aria-expanded={notifMenuOpen}
                          aria-controls="notif-sidebar-submenu"
                          aria-label={notifMenuOpen ? 'Collapse Alerts & Channels submenu' : 'Expand Alerts & Channels submenu'}
                          onClick={() => setNotifMenuOpen((v) => !v)}
                        >
                          {notifMenuOpen ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}
                        </button>
                      </div>
                      {notifMenuOpen && (
                        <div id="notif-sidebar-submenu" className="nav-submenu" role="group" aria-label="Alerts & Channels sections">
                          {NOTIF_SUBMENU_ITEMS.map(({ id, label: subLabel, icon: SubIcon }) => {
                            const subActive = page === 'notifications' && notifSection === id
                            return (
                              <a
                                key={id}
                                href={`${path}?section=${id}`}
                                className={'nav-subitem' + (subActive ? ' nav-subitem-active' : '')}
                                aria-current={subActive ? 'page' : undefined}
                                onPointerEnter={() => preload('notifications')}
                                onClick={(event) => {
                                  if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
                                  event.preventDefault()
                                  navigateToNotificationsSection(id)
                                }}
                              >
                                <SubIcon size={13} strokeWidth={1.85} aria-hidden="true" />
                                <span>{subLabel}</span>
                              </a>
                            )
                          })}
                        </div>
                      )}
                    </div>
                  )
                }
                if (key === 'preferences') {
                  return (
                    <div key={path} className="nav-group">
                      <div className={'nav-item-split' + (page === 'preferences' ? ' nav-active' : '')}>
                        <a
                          href={`${path}?section=${prefSection}`}
                          onPointerEnter={() => preload('preferences')}
                          onFocus={() => preload('preferences')}
                          onClick={(event) => navigate(event, 'preferences')}
                          className="nav-item-link"
                          aria-current={page === 'preferences' ? 'page' : undefined}
                        >
                          <Icon size={16} strokeWidth={1.85} />
                          <span>{label}</span>
                        </a>
                        <button
                          type="button"
                          className="nav-expand-btn"
                          aria-expanded={prefMenuOpen}
                          aria-controls="pref-sidebar-submenu"
                          aria-label={prefMenuOpen ? 'Collapse Preferences submenu' : 'Expand Preferences submenu'}
                          onClick={() => setPrefMenuOpen((v) => !v)}
                        >
                          {prefMenuOpen ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}
                        </button>
                      </div>
                      {prefMenuOpen && (
                        <div id="pref-sidebar-submenu" className="nav-submenu" role="group" aria-label="Preferences sections">
                          {PREF_SUBMENU_ITEMS.map(({ id, label: subLabel, icon: SubIcon }) => {
                            const subActive = page === 'preferences' && prefSection === id
                            return (
                              <a
                                key={id}
                                href={`${path}?section=${id}`}
                                className={'nav-subitem' + (subActive ? ' nav-subitem-active' : '')}
                                aria-current={subActive ? 'page' : undefined}
                                onPointerEnter={() => preload('preferences')}
                                onClick={(event) => {
                                  if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
                                  event.preventDefault()
                                  navigateToPreferencesSection(id)
                                }}
                              >
                                <SubIcon size={13} strokeWidth={1.85} aria-hidden="true" />
                                <span>{subLabel}</span>
                              </a>
                            )
                          })}
                        </div>
                      )}
                    </div>
                  )
                }
                return (
                  <a
                    href={path}
                    key={path}
                    onPointerEnter={() => preload(key)}
                    onFocus={() => preload(key)}
                    onClick={(event) => navigate(event, key)}
                    className={'nav-item' + (page === key ? ' nav-active' : '')}
                    aria-current={page === key ? 'page' : undefined}
                  >
                    <Icon size={16} strokeWidth={1.85} />
                    <span>{label}</span>
                  </a>
                )
              })}
              <p className="sidebar-label tools-label">Tools</p>
              <button type="button" className="nav-item" aria-haspopup="dialog" onClick={() => open('scan')}>
                <ScanLine size={16} strokeWidth={1.85} />
                <span>Query Scan</span>
              </button>
              <a
                href={pages['batch-scan'].path}
                onPointerEnter={() => preload('batch-scan')}
                onFocus={() => preload('batch-scan')}
                onClick={(event) => navigate(event, 'batch-scan')}
                className={'nav-item' + (page === 'batch-scan' ? ' nav-active' : '')}
                aria-current={page === 'batch-scan' ? 'page' : undefined}
              >
                <FileSpreadsheet size={16} strokeWidth={1.85} />
                <span>Batch Scan</span>
              </a>
            </nav>
          </div>

          <div className="sidebar-status">
            <Server size={15} />
            <div>
              <strong>SQL-Sniffer engine</strong>
              <span>
                <i className={connected ? 'connected' : ''} />
                {connected ? 'Backend online' : health.loading ? 'Connecting…' : 'Backend offline'}
              </span>
            </div>
          </div>
        </aside>
      </div>

      <div className="workspace-body">
        <main className="page">
          <div key={page} className="page-view">
            <div className="page-head">
              <div>
                <h1>{pages[page].title}</h1>
                <p className="page-subtitle">{pages[page].subtitle}</p>
              </div>
              {(page === 'dashboard' || page === 'threats') && (
                <div className="page-actions">
                  <button
                    type="button"
                    className={'mode-control ' + (showSample ? 'is-sample' : 'is-live')}
                    aria-pressed={showSample}
                    aria-label="Sample data preview"
                    title={showSample ? 'Switch to live data' : 'Show sample data'}
                    onClick={() => changeMode(showSample ? 'live' : 'sample')}
                  >
                    <Radio size={14} />
                    {showSample ? 'Sample data' : 'Live data'}
                  </button>
                </div>
              )}
            </div>

            {(page === 'dashboard' || page === 'threats') && !showSample && (stats.error || events.error) && (
              <p className="inline-notice" role="status">
                <CircleAlert size={16} /> Live data could not be refreshed. Showing last known state.
              </p>
            )}

            {page === 'dashboard' && (
              <div className="dashboard-grid">
                <div className="metrics">
                  <section className="panel metric-card metric-flagged">
                    <div className="metric-head">
                      <h2>Flagged requests</h2>
                      <ShieldAlert size={16} />
                    </div>
                    <div className="metric-value">
                      <strong>
                        <AnimatedNumber value={totals?.attacks} format={(n) => thousands(Math.round(n))} duration={480} resetKey={animKey} />
                      </strong>
                      <span className="metric-rate">
                        <AnimatedNumber value={totals?.attack_rate} format={(n) => n.toFixed(1) + '%'} duration={480} resetKey={animKey} />
                      </span>
                    </div>
                    <p className="metric-description">Breakdown by attack type</p>
                    <div className="donut-wrap">
                      <div
                        key={animKey}
                        className="donut donut-animate"
                        role="img"
                        aria-label={breakdownTotal + ' categorized requests'}
                        style={{ background: slices.length ? 'conic-gradient(' + slices.join(',') + ')' : 'rgba(148,163,184,0.14)' }}
                      >
                        <div><Shield size={15} /></div>
                      </div>
                      <ul className="legend">
                        {chartTypes.length ? (
                          chartTypes.map((item, index) => {
                            const compactLabel =
                              item.type === 'Tautology / Auth Bypass'
                                ? 'Tautology'
                                : item.type === 'Generic / Obfuscated'
                                  ? 'Generic / Obf.'
                                  : item.type
                            return (
                              <li key={item.type}>
                                <i style={{ background: palette[index] }} />
                                <span title={item.type}>{compactLabel}</span>
                                <b><AnimatedNumber value={item.count} format={(n) => thousands(Math.round(n))} duration={460} resetKey={animKey} /></b>
                              </li>
                            )
                          })
                        ) : (
                          <li className="legend-empty">No attack types yet</li>
                        )}
                      </ul>
                    </div>
                  </section>

                  <section className="panel metric-card metric-analyzed">
                    <div className="metric-head">
                      <h2>Requests analyzed</h2>
                      <Activity size={16} />
                    </div>
                    <div className="metric-value">
                      <strong>
                        <AnimatedNumber value={totals?.requests} format={(n) => thousands(Math.round(n))} duration={500} resetKey={animKey} />
                      </strong>
                    </div>
                    <p className="metric-description">Request volume by hour</p>
                    <div key={animKey} className="volume-bars" role="img" aria-label="Most recent hourly request volumes">
                      {lastTraffic.map((item, index) => (
                        <span
                          key={item.bucket}
                          className="volume-bar-animate"
                          title={tehranClock(item.bucket) + ' Tehran: ' + (item.attacks + item.normal)}
                          style={{
                            height: Math.max(6, (100 * (item.attacks + item.normal)) / trafficPeak) + '%',
                            '--bar-i': index,
                          } as CSSProperties}
                        />
                      ))}
                    </div>
                  </section>

                  <section className="panel metric-card metric-normal">
                    <div className="metric-head">
                      <h2>Normal traffic</h2>
                      <CircleCheck size={16} />
                    </div>
                    <div className="metric-value">
                      <strong>
                        <AnimatedNumber value={totals?.normal} format={(n) => thousands(Math.round(n))} duration={480} resetKey={animKey} />
                      </strong>
                    </div>
                    <p className="metric-description">Requests classified as normal</p>
                    <div className="progress-block">
                      <div>
                        <span>Share of analyzed requests</span>
                        <b><AnimatedNumber value={normalShare} format={(n) => Math.round(n) + '%'} duration={460} resetKey={animKey} /></b>
                      </div>
                      <div className="progress-track" role="progressbar" aria-label="Share of requests classified as normal" aria-valuenow={Math.round(normalShare)} aria-valuemin={0} aria-valuemax={100}>
                        <div key={animKey} className="progress-fill progress-fill-animate" style={{ width: `${normalShare}%` }} />
                      </div>
                    </div>
                  </section>

                  <section className="panel metric-card metric-alerts">
                    <div className="metric-head">
                      <h2>Alerts sent</h2>
                      <Bell size={16} />
                    </div>
                    <div className="metric-value">
                      <strong>
                        <AnimatedNumber value={totals?.alerts} format={(n) => thousands(Math.round(n))} duration={440} resetKey={animKey} />
                      </strong>
                    </div>
                    <p className="metric-description">Notifications dispatched</p>
                    <div className="progress-block">
                      <div>
                        <span>Coverage of flagged traffic</span>
                        <b><AnimatedNumber value={alertCoverage} format={(n) => Math.round(n) + '%'} duration={440} resetKey={animKey} /></b>
                      </div>
                      <div className="progress-track" role="progressbar" aria-label="Share of flagged requests that triggered alerts" aria-valuenow={Math.round(alertCoverage)} aria-valuemin={0} aria-valuemax={100}>
                        <div key={animKey} className="progress-fill progress-fill-amber progress-fill-animate" style={{ width: `${alertCoverage}%` }} />
                      </div>
                    </div>
                  </section>
                </div>

                <Trend title="Suspicious activity" metric="attacks" tone="red" timeseries={history} loading={historyLoading} animKey={animKey} />

                <EventLog
                  key={(showSample ? 'sample:' : 'live:') + scanVersion}
                  records={showSample ? previewEvents : emptyEvents}
                  server={pollServerHistory && !showSample}
                  waiting={!showSample && health.loading && !health.error}
                  sample={showSample}
                  types={breakdown.map((item) => item.type)}
                  refreshKey={refreshKey}
                  activeDialog={!!modal}
                  isSuperadmin={isSuperadmin}
                  onScan={() => open('scan')}
                  select={(event) => {
                    setSelected(event)
                    open('event')
                  }}
                />

                <Trend title="Normal traffic over time" metric="normal" tone="mint" timeseries={history} loading={historyLoading} animKey={animKey} />
              </div>
            )}

            <Suspense fallback={<PageSkeleton page={page} />}>
              {page === 'threats' && (
                <>
                  <ThreatResponse
                    snapshot={snapshot ?? null}
                    events={allEvents}
                    loading={historyLoading}
                    animKey={animKey}
                    readOnly={!isSuperadmin}
                    restorePlaybook={!navigated.current}
                    onSelectEvent={(ev) => {
                      setSelected(ev)
                      open('event')
                    }}
                  />

                  <div className="secondary-grid" id="sources">
                    <section className="panel extra-panel">
                      <div className="section-head">
                        <div>
                          <h2>Top source IPs</h2>
                          <p>Sources ranked by flagged requests</p>
                        </div>
                        <Globe2 size={17} />
                      </div>
                      {snapshot?.top_ips.length ? (
                        <ul className="rank-list">
                          {snapshot.top_ips.slice(0, 10).map((source) => (
                            <li key={source.ip}>
                              <SourceFlag country={source.country} describe />
                              <code className="source-ip">{source.ip}</code>
                              <b>{thousands(source.count)}</b>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="empty-detail">No sources recorded yet.</p>
                      )}
                    </section>
                    <section className="panel extra-panel">
                      <div className="section-head">
                        <div>
                          <h2>Activity by country</h2>
                          <p>Locations for flagged requests</p>
                        </div>
                        <Globe2 size={17} />
                      </div>
                      {snapshot?.by_country.length ? (
                        <ul className="rank-list">
                          {snapshot.by_country.slice(0, 10).map((item) => (
                            <li key={item.country}>
                              <SourceFlag country={item.country} />
                              <span>{countryName(item.country)}</span>
                              <b>{thousands(item.count)}</b>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="empty-detail">No location data yet.</p>
                      )}
                    </section>
                  </div>
                </>
              )}

              {page === 'settings' && (
                <div className="page-stack">
                  <ModelStatusCard health={health.data ?? null} loading={health.loading} />
                  {health.data ? (
                    <ModelLab readOnly={!isSuperadmin} onModelChanged={() => health.refresh()} />
                  ) : (
                    <PageSkeleton page="settings" />
                  )}
                </div>
              )}

              {page === 'access' && (
                <UserManagement
                  currentUser={currentUser}
                  hasSuperadmin={hasSuperadmin}
                  onAuthChange={(updatedUser, superadminExists) => {
                    setCurrentUser(updatedUser)
                    setHasSuperadmin(superadminExists)
                  }}
                />
              )}

              {page === 'batch-scan' && (
                <BatchScan
                  onSelectEvent={(ev) => {
                    setSelected(ev)
                    open('event')
                  }}
                />
              )}

              {isLockedPage ? (
                <section className="panel extra-panel locked-page-panel">
                  <div className="locked-page-content">
                    <span className="channel-icon-box">
                      <Lock size={18} aria-hidden="true" />
                    </span>
                    <h2>Superadmin access required</h2>
                    <p>
                      Your account is in read-only Viewer mode. You can run Query Scan, classify recorded events, and
                      download browser reports, but modifying log sources, external connections, backups, or server
                      preferences requires the Superadmin token.
                    </p>
                    <button type="button" className="primary-button" onClick={() => navigateToPage('access')}>
                      <Users size={15} aria-hidden="true" />
                      Open Access &amp; Accounts
                    </button>
                  </div>
                </section>
              ) : (
                <>
                  {page === 'logs' && <LogSources />}
                  {page === 'notifications' && (
                    <NotificationSettings
                      activeSection={notifSection}
                      onSelectSection={navigateToNotificationsSection}
                    />
                  )}
                  {page === 'preferences' && (
                    <PreferencesPage
                      activeSection={prefSection}
                      onSelectSection={navigateToPreferencesSection}
                      onDataChanged={() => {
                        stats.refresh()
                        events.refresh()
                        health.refresh()
                        setRefreshKey((value) => value + 1)
                      }}
                    />
                  )}
                </>
              )}
            </Suspense>
          </div>

          <footer className="page-footer">
            <div className="page-footer-brand">
              <span className="page-footer-name">
                <Shield size={13} strokeWidth={2.2} aria-hidden="true" />
                SQL-Sniffer
              </span>
              <span className="page-footer-sep" aria-hidden="true">-</span>
              <span className="page-footer-desc">Intrusion detection console</span>
              <span className="page-footer-version">v{health.data?.version || '2.0.0'}</span>
            </div>
            <div className="page-footer-links" aria-label="IP intelligence providers">
              <span className="page-footer-links-label">IP data</span>
              <a href="https://www.iplocate.io" target="_blank" rel="noopener noreferrer">
                <span>IPLocate.io</span>
                <ExternalLink size={11} aria-hidden="true" />
              </a>
              <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">
                <span>DB-IP</span>
                <ExternalLink size={11} aria-hidden="true" />
              </a>
              <a href="https://www.ripe.net" target="_blank" rel="noopener noreferrer">
                <span>RIPE NCC</span>
                <ExternalLink size={11} aria-hidden="true" />
              </a>
            </div>
          </footer>
        </main>
      </div>

      {modal === 'scan' && (
        <Dialog title="Query scanner" close={closeModal}>
          <form className="dialog-body" onSubmit={scan}>
            <p>{health.data?.model_loaded ? 'Analyze a text input with the active SQL injection detector.' : 'Waiting for the detector to become available.'}</p>
            <label htmlFor="query">Query or input text</label>
            <textarea
              id="query"
              rows={4}
              value={query}
              aria-describedby="query-shortcuts"
              enterKeyHint="go"
              onChange={(event) => {
                setQuery(event.target.value)
                setResult(null)
              }}
              onKeyDown={(event) => {
                if (event.key !== 'Enter' || event.shiftKey || event.nativeEvent.isComposing || event.keyCode === 229) return
                event.preventDefault()
                if (!event.repeat) event.currentTarget.form?.requestSubmit()
              }}
              placeholder="Example: ' OR 1=1 --"
              required
            />
            <p className="query-shortcuts" id="query-shortcuts">Enter to scan - Shift+Enter for a new line</p>
            {result && (
              <>
                <div className="scan-result" role="status">
                  <div className="scan-result-main">
                    <div className="scan-result-top">
                      <Verdict event={result} />
                      <span className="mono">Risk: {(100 * result.confidence).toFixed(2)}%</span>
                      {result.attack_type && (
                        <>
                          <span className="scan-sep" aria-hidden="true">·</span>
                          <span>{result.attack_type}</span>
                        </>
                      )}
                    </div>
                    {result.source_ip_blocked && (
                      <span className="xai-blocked-note">Source IP is currently on the temporary blocklist.</span>
                    )}
                  </div>
                  <button
                    type="button"
                    className="secondary-button scan-result-download"
                    onClick={() => downloadSingleScanResult(result)}
                    title="Download scan verdict as JSON"
                  >
                    <Download size={13} aria-hidden="true" />
                    JSON
                  </button>
                </div>
                <ExplainabilityView explanation={result.explainability} compact />
              </>
            )}
            {!isSuperadmin && (
              <p className="lab-note">
                Viewer scan runs in read-only mode (results are not written to server logs or alerts).
              </p>
            )}
            <div className="dialog-actions">
              <button type="button" className="secondary-button" onClick={closeModal}>Close</button>
              <button type="submit" className="primary-button" disabled={busy || !health.data?.model_loaded || !query.trim()}>
                {busy ? <Loader2 size={15} className="spin-icon" aria-hidden="true" /> : <ScanLine size={15} />}
                {busy ? 'Analyzing…' : 'Analyze query'}
              </button>
            </div>
          </form>
        </Dialog>
      )}

      {modal === 'event' && selected && (
        <Dialog title="Event details" className="event-details" close={closeModal}>
          <div className="dialog-body">
            <div className="event-summary">
              <Verdict event={selected} />
              {selected.source === 'sample' && <span className="lab-note">- Sample event</span>}
            </div>
            <pre className="event-query">{selected.query}</pre>

            <dl className="details">
              <div><dt>Risk score</dt><dd className="mono">{(100 * selected.confidence).toFixed(2)}%</dd></div>
              <div><dt>Source IP</dt><dd className="mono">{selected.source_ip || 'Unknown'}</dd></div>
              <div>
                <dt>Estimated location</dt>
                <dd className="event-location">
                  <SourceFlag country={selected.country} />
                  <span>{[...new Set([selected.city, selected.region, selected.country && countryName(selected.country)].filter(Boolean))].join(', ') || 'Unknown'}</span>
                </dd>
              </div>
              <div><dt>Request</dt><dd className="mono">{selected.method} {selected.path}</dd></div>
              <div><dt>Recorded</dt><dd>{absoluteTime(selected.ts)} - Tehran</dd></div>
              <div>
                <dt>Attack type</dt>
                <dd>
                  {selected.attack_type || 'None assigned'}
                  {selected.attack_type && (
                    <span className="details-subnote"> (rule tag)</span>
                  )}
                </dd>
              </div>
              <div><dt>Alert</dt><dd>{selected.alerted ? 'Sent' : 'Not sent'}</dd></div>
              <div><dt>Origin / Source</dt><dd>{resolveEventOrigin(selected)}</dd></div>
              {selected.domain && <div><dt>Domain / Site</dt><dd className="mono">{selected.domain}</dd></div>}
              {selected.log_path && <div className="details-span-2"><dt>Log file path</dt><dd className="mono">{selected.log_path}</dd></div>}
            </dl>

            <ExplainabilityView explanation={selectedExplanation} loading={explanationLoading} />

            <div className="dialog-actions event-details-actions">
              {isSuperadmin && selected.source !== 'sample' && Number.isInteger(Number(selected.id)) && Number(selected.id) >= 1 && (
                !isQueryScanEvent(selected) ? (
                  <span className="lab-note">Log-source events cannot be deleted individually.</span>
                ) : (
                  <button
                    type="button"
                    className="danger-button"
                    disabled={deletingEventId === Number(selected.id)}
                    onClick={() => {
                      const eventId = Number(selected.id)
                      if (confirmDeleteEventId === eventId) {
                        void handleDeleteSelectedEvent()
                      } else {
                        setConfirmDeleteEventId(eventId)
                      }
                    }}
                  >
                    {deletingEventId === Number(selected.id) ? (
                      <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                    ) : (
                      <Trash2 size={14} aria-hidden="true" />
                    )}
                    {deletingEventId === Number(selected.id)
                      ? 'Deleting…'
                      : confirmDeleteEventId === Number(selected.id)
                        ? 'Are you sure?'
                        : 'Delete event'}
                  </button>
                )
              )}
              <button type="button" className="secondary-button event-details-close" onClick={closeModal}>Close</button>
            </div>
          </div>
        </Dialog>
      )}

      {confirmLogoutOpen && (
        <Dialog title="Sign out?" close={() => !signingOut && setConfirmLogoutOpen(false)}>
          <div className="dialog-body">
            {!logoutSnapshot?.hasAnyActive ? (
              <p>Are you sure you want to sign out of your current session?</p>
            ) : (
              <>
                <p>Active background work is currently running:</p>
                <ul className="logout-activity-list">
                  {logoutSnapshot.batchUploading && (
                    <li className="logout-activity-item is-warning">
                      <CircleAlert size={15} aria-hidden="true" />
                      <div>
                        <strong>Batch Scan upload in progress</strong>
                        <span>
                          {logoutSnapshot.batchFile ? `"${logoutSnapshot.batchFile}"` : 'CSV dataset'} is still
                          uploading from this browser. For security, signing out will immediately stop the upload and
                          cancel the incomplete scan.
                        </span>
                      </div>
                    </li>
                  )}
                  {logoutSnapshot.trainingUploadingCount > 0 && (
                    <li className="logout-activity-item is-warning">
                      <CircleAlert size={15} aria-hidden="true" />
                      <div>
                        <strong>
                          Model Training upload in progress
                          {logoutSnapshot.trainingUploadingCount > 1 ? ` (${logoutSnapshot.trainingUploadingCount})` : ''}
                        </strong>
                        <span>
                          A training dataset is still uploading from this browser. For security, signing out will
                          immediately stop the upload.
                        </span>
                      </div>
                    </li>
                  )}
                  {logoutSnapshot.batchScanning && (
                    <li className="logout-activity-item is-safe">
                      <CircleCheck size={15} aria-hidden="true" />
                      <div>
                        <strong>
                          Batch Scan running on server ({Math.round(logoutSnapshot.batchProgress)}%)
                        </strong>
                        <span>
                          {logoutSnapshot.batchFile ? `"${logoutSnapshot.batchFile}"` : 'Your file'} has finished
                          uploading and will continue scanning on the server after you sign out.
                        </span>
                      </div>
                    </li>
                  )}
                  {logoutSnapshot.trainingServerCount > 0 && (
                    <li className="logout-activity-item is-safe">
                      <CircleCheck size={15} aria-hidden="true" />
                      <div>
                        <strong>
                          Model Training running on server
                          {logoutSnapshot.trainingServerCount > 1 ? ` (${logoutSnapshot.trainingServerCount})` : ''}
                        </strong>
                        <span>
                          Dataset upload is already complete, so training will continue safely on the server after you
                          sign out.
                        </span>
                      </div>
                    </li>
                  )}
                </ul>
              </>
            )}
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={signingOut}
                onClick={() => setConfirmLogoutOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className={logoutSnapshot?.hasUploadingWork ? 'danger-button' : 'primary-button'}
                disabled={signingOut}
                onClick={() => void confirmLogout()}
              >
                {signingOut ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : (
                  <LogOut size={14} aria-hidden="true" />
                )}
                {signingOut
                  ? 'Signing out…'
                  : logoutSnapshot?.hasUploadingWork
                    ? 'Stop uploads & sign out'
                    : 'Sign out'}
              </button>
            </div>
          </div>
        </Dialog>
      )}

      <ToastViewport modalActive={modal !== null || confirmLogoutOpen} offsetForAlert={!!alertDelivery} />
      <AlertToast job={alertDelivery} modalActive={modal !== null || confirmLogoutOpen} onDismiss={() => setAlertDelivery(null)} />
    </div>
  )
}
