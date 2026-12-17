import { useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react'
import {
  AlertTriangle,
  Archive,
  CalendarClock,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  Download,
  FileArchive,
  HardDrive,
  Loader2,
  Mail,
  RefreshCw,
  RotateCcw,
  ScanLine,
  Send,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Upload,
} from 'lucide-react'
import { getTelemetryScope, updateTelemetryScope } from '../lib/api'
import { formatBytes, thousands } from '../lib/format'
import { apiRequest } from '../lib/modelLab'
import { adminHeaders } from '../lib/storage'
import { toast } from '../lib/toastStore'
import type { PreferencesSection, TelemetrySourceOption } from '../types'
import ChoiceMenu from './ChoiceMenu'
import Dialog from './Dialog'
import ScheduledBackups from './ScheduledBackups'

type DataCategory = 'events' | 'connections' | 'backups' | 'users' | 'models' | 'log_sources'
type SectionMergeStrategy = 'merge' | 'server' | 'backup'

const PREF_SUBTABS: Array<{ id: PreferencesSection; label: string; icon: typeof Archive }> = [
  { id: 'telemetry-scope', label: 'Telemetry Scope', icon: SlidersHorizontal },
  { id: 'manual-backup', label: 'Manual Backup', icon: Archive },
  { id: 'scheduled-backup', label: 'Scheduled Backup', icon: CalendarClock },
  { id: 'clear-history', label: 'Clear History', icon: Trash2 },
]

interface EventsFilterDraft {
  verdict: 'all' | 'Suspicious' | 'Normal'
  alerted: 'all' | 'alerted' | 'unalerted'
  from: string
  until: string
  sources: string[]
}

interface ConnectionFilterDraft {
  channel: 'all' | 'email' | 'telegram'
  scope: 'all' | 'secrets' | 'recipients'
}

interface BackupsFilterDraft {
  formats: Array<'csv' | 'json' | 'pdf'>
  from: string
  until: string
  resetSchedule: boolean
}

interface ClearPreviewItem {
  category: DataCategory
  label: string
  count: number
  unit: string
  filterSummary: string
  note?: string
}

interface SelectiveClearPreview {
  clearAll: boolean
  items: ClearPreviewItem[]
  totalAffected: number
}

interface SelectiveClearResult {
  cleared: {
    events: number
    connections: string[]
    backupRuns: number
    backupFiles: number
    backupScheduleReset: boolean
    usersRemoved: number
    preservedSuperadmin: string | null
    modelsRemoved: number
    logSourcesCleared: boolean
  }
  summary: string[]
}

interface RestoreConflictItem {
  id: string
  section: DataCategory
  title: string
  subtitle: string
  reason: string
  serverSummary: string
  backupSummary: string
}

interface RestoreSectionInspection {
  section: DataCategory
  label: string
  included: boolean
  status: 'clean' | 'merge_choice_needed' | 'conflicts'
  serverCount: number
  backupCount: number
  onlyOnServer: number
  newFromBackup: number
  conflicts: RestoreConflictItem[]
  mergeHint?: string
}

interface BackupInspectReport {
  schema: string
  created_at: string
  categories: DataCategory[]
  isFreshServer: boolean
  needsInteraction: boolean
  totalConflicts: number
  sections: RestoreSectionInspection[]
}

interface RestoreApplyReport {
  mode: 'simple' | 'advanced'
  restored: {
    eventsAdded: number
    eventsUpdated: number
    eventsTotal: number
    usersTotal: number
    modelsTotal: number
    connectionsUpdated: boolean
    logSourcesUpdated: boolean
    backupsUpdated: boolean
  }
  summary: string[]
}

interface ChannelAvailability {
  email_enabled: boolean
  telegram_enabled: boolean
}

const DEFAULT_EVENTS_FILTER: EventsFilterDraft = {
  verdict: 'all',
  alerted: 'all',
  from: '',
  until: '',
  sources: [],
}

const DEFAULT_CONNECTIONS_FILTER: ConnectionFilterDraft = {
  channel: 'all',
  scope: 'all',
}

const DEFAULT_BACKUPS_FILTER: BackupsFilterDraft = {
  formats: [],
  from: '',
  until: '',
  resetSchedule: false,
}

const BACKUP_CATEGORIES: { id: DataCategory; label: string; desc: string }[] = [
  { id: 'events', label: 'Security Events', desc: 'Recorded scan history and risk scores' },
  { id: 'connections', label: 'External Connections', desc: 'Email SMTP & Telegram bot settings, secrets, and recipients' },
  { id: 'backups', label: 'Scheduled Backups', desc: 'Automation schedule and backup run history' },
  { id: 'users', label: 'Access & Accounts', desc: 'All accounts, roles, primary Superadmin, and Superadmin token' },
  { id: 'models', label: 'Custom Models', desc: 'Trained custom models, test evaluations, and active model choice' },
  { id: 'log_sources', label: 'Log Sources', desc: 'Saved monitor configuration and custom log paths' },
]

function dateInputToIso(value: string, endOfDay: boolean): string | null {
  const trimmed = value.trim()
  if (!trimmed) return null
  const suffix = endOfDay ? 'T23:59:59.999Z' : 'T00:00:00.000Z'
  const parsed = Date.parse(trimmed + suffix)
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString()
}

function hasEventsFilter(f: EventsFilterDraft): boolean {
  return f.verdict !== 'all' || f.alerted !== 'all' || Boolean(f.from) || Boolean(f.until) || f.sources.length > 0
}

function hasConnectionsFilter(f: ConnectionFilterDraft): boolean {
  return f.channel !== 'all' || f.scope !== 'all'
}

function hasBackupsFilter(f: BackupsFilterDraft): boolean {
  return f.formats.length > 0 || Boolean(f.from) || Boolean(f.until) || f.resetSchedule
}

function serializeEventsFilter(f: EventsFilterDraft) {
  return {
    verdict: f.verdict,
    alerted: f.alerted,
    from: dateInputToIso(f.from, false),
    until: dateInputToIso(f.until, true),
    ...(f.sources.length > 0 ? { sources: f.sources } : {}),
  }
}

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1500)
}

export default function PreferencesPage({
  activeSection,
  onSelectSection,
  onDataChanged,
}: {
  activeSection: PreferencesSection
  onSelectSection: (section: PreferencesSection) => void
  onDataChanged: () => void
}) {
  // Channel availability for manual backup remote delivery
  const [channels, setChannels] = useState<ChannelAvailability>({
    email_enabled: false,
    telegram_enabled: false,
  })
  const [scheduledRefreshKey, setScheduledRefreshKey] = useState(0)

  // ---- Section 0: Telemetry Scope state ----
  const [scopeSources, setScopeSources] = useState<TelemetrySourceOption[]>([])
  const [savedScope, setSavedScope] = useState<string[] | null>(null)
  const [draftScope, setDraftScope] = useState<string[] | null>(null)
  const [scopeLoading, setScopeLoading] = useState(false)
  const [scopeSaving, setScopeSaving] = useState(false)
  const [scopeMenuOpen, setScopeMenuOpen] = useState(false)
  const scopeMenuRootRef = useRef<HTMLDivElement>(null)

  // ---- Section 1A: Manual Backup state ----
  const [backupCategories, setBackupCategories] = useState<Record<DataCategory, boolean>>({
    events: true,
    connections: true,
    backups: true,
    users: true,
    models: true,
    log_sources: true,
  })
  const [backupEventsFilterOpen, setBackupEventsFilterOpen] = useState(false)
  const [backupEventsFilter, setBackupEventsFilter] = useState<EventsFilterDraft>(DEFAULT_EVENTS_FILTER)
  const [backupConnFilterOpen, setBackupConnFilterOpen] = useState(false)
  const [backupConnFilter, setBackupConnFilter] = useState<ConnectionFilterDraft>(DEFAULT_CONNECTIONS_FILTER)
  const [backupFormat, setBackupFormat] = useState<'db' | 'zip'>('db')
  const [deliveryModes, setDeliveryModes] = useState<{ browser: boolean; telegram: boolean; email: boolean }>({
    browser: true,
    telegram: false,
    email: false,
  })
  const [exportingBackup, setExportingBackup] = useState(false)

  // ---- Section 1B: Upload & Restore state ----
  const restoreInputRef = useRef<HTMLInputElement>(null)
  const [restoreFile, setRestoreFile] = useState<File | null>(null)
  const [restoreMode, setRestoreMode] = useState<'simple' | 'advanced'>('advanced')
  const [simplePreference, setSimplePreference] = useState<'backup' | 'server'>('backup')
  const [simpleMerge, setSimpleMerge] = useState(true)
  const [restoreBusy, setRestoreBusy] = useState(false)

  // Advanced restore wizard session
  const [wizardRestoreId, setWizardRestoreId] = useState<string | null>(null)
  const [wizardInspection, setWizardInspection] = useState<BackupInspectReport | null>(null)
  const [wizardSectionIdx, setWizardSectionIdx] = useState(0)
  const [wizardConflictIdx, setWizardConflictIdx] = useState(0)
  const [applyToRemainingInSection, setApplyToRemainingInSection] = useState(false)
  const [sectionStrategies, setSectionStrategies] = useState<Partial<Record<DataCategory, SectionMergeStrategy>>>({})
  const [conflictChoices, setConflictChoices] = useState<Record<string, 'server' | 'backup'>>({})
  const [restoreReport, setRestoreReport] = useState<RestoreApplyReport | null>(null)

  // ---- Section 3: Selective Clear Data state ----
  const [clearAll, setClearAll] = useState(false)
  const [focusedClearCategory, setFocusedClearCategory] = useState<DataCategory>('events')
  const [clearCategories, setClearCategories] = useState<Record<DataCategory, boolean>>({
    events: false,
    connections: false,
    backups: false,
    users: false,
    models: false,
    log_sources: false,
  })
  const [clearEventsFilter, setClearEventsFilter] = useState<EventsFilterDraft>(DEFAULT_EVENTS_FILTER)
  const [clearSourceMenuOpen, setClearSourceMenuOpen] = useState(false)
  const clearSourceMenuRootRef = useRef<HTMLDivElement>(null)
  const [clearConnFilter, setClearConnFilter] = useState<ConnectionFilterDraft>(DEFAULT_CONNECTIONS_FILTER)
  const [clearBackupsFilter, setClearBackupsFilter] = useState<BackupsFilterDraft>(DEFAULT_BACKUPS_FILTER)
  const [clearPreviewLoading, setClearPreviewLoading] = useState(false)
  const [clearPreview, setClearPreview] = useState<SelectiveClearPreview | null>(null)
  const [clearingExecuting, setClearingExecuting] = useState(false)

  const anyIndividualClearSelected = useMemo(
    () => Object.values(clearCategories).some(Boolean),
    [clearCategories],
  )
  const anyBackupCategorySelected = useMemo(
    () => Object.values(backupCategories).some(Boolean),
    [backupCategories],
  )

  useEffect(() => {
    const controller = new AbortController()
    void apiRequest<{ channels?: ChannelAvailability }>('/api/backups', {
      headers: adminHeaders(),
      signal: controller.signal,
    })
      .then((res) => {
        if (res?.channels) {
          setChannels({
            email_enabled: Boolean(res.channels.email_enabled),
            telegram_enabled: Boolean(res.channels.telegram_enabled),
          })
        }
      })
      .catch(() => undefined)
    return () => controller.abort()
  }, [scheduledRefreshKey])

  async function refreshScopeSources(signal?: AbortSignal) {
    setScopeLoading(true)
    try {
      const res = await getTelemetryScope(signal)
      if (signal?.aborted) return
      setScopeSources(res.sources)
      setSavedScope(res.scope)
      setDraftScope(res.scope)
    } catch (err) {
      if (!signal?.aborted) {
        toast.error('Telemetry scope unavailable', err instanceof Error ? err.message : 'Could not load telemetry sources.')
      }
    } finally {
      if (!signal?.aborted) setScopeLoading(false)
    }
  }

  useEffect(() => {
    if (activeSection !== 'telemetry-scope' && activeSection !== 'clear-history') return
    const controller = new AbortController()
    void refreshScopeSources(controller.signal)
    return () => controller.abort()
  }, [activeSection])

  useEffect(() => {
    if (!clearCategories.events || activeSection !== 'clear-history') {
      setClearSourceMenuOpen(false)
    }
  }, [clearCategories.events, activeSection])

  useEffect(() => {
    if (!scopeMenuOpen && !clearSourceMenuOpen) return
    const handlePointerDown = (event: PointerEvent) => {
      if (scopeMenuOpen && !scopeMenuRootRef.current?.contains(event.target as Node)) {
        setScopeMenuOpen(false)
      }
      if (clearSourceMenuOpen && !clearSourceMenuRootRef.current?.contains(event.target as Node)) {
        setClearSourceMenuOpen(false)
      }
    }
    const handleKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === 'Escape') {
        setScopeMenuOpen(false)
        setClearSourceMenuOpen(false)
      }
    }
    document.addEventListener('pointerdown', handlePointerDown)
    window.addEventListener('keydown', handleKeyDown)
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown)
      window.removeEventListener('keydown', handleKeyDown)
    }
  }, [scopeMenuOpen, clearSourceMenuOpen])

  const clearSourceOptions = useMemo(() => {
    const map = new Map<string, TelemetrySourceOption>()
    for (const s of scopeSources) map.set(s.id, s)
    if (!map.has('query_scan')) {
      map.set('query_scan', {
        id: 'query_scan',
        label: 'Query Scan',
        sublabel: 'Manual & API query scans',
        kind: 'query_scan',
        count: 0,
      })
    }
    for (const id of clearEventsFilter.sources) {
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
  }, [scopeSources, clearEventsFilter.sources])

  const clearSourceSummaryText = useMemo(() => {
    if (clearEventsFilter.sources.length === 0) {
      return `All sources (${clearSourceOptions.length || 1})`
    }
    if (clearEventsFilter.sources.length === 1) {
      const match = clearSourceOptions.find((s) => s.id === clearEventsFilter.sources[0])
      return match?.label || clearEventsFilter.sources[0]
    }
    return `${clearEventsFilter.sources.length} sources selected`
  }, [clearEventsFilter.sources, clearSourceOptions])

  function toggleClearEventSource(sourceId: string) {
    setClearEventsFilter((prev) => {
      const exists = prev.sources.includes(sourceId)
      return {
        ...prev,
        sources: exists ? prev.sources.filter((id) => id !== sourceId) : [...prev.sources, sourceId],
      }
    })
  }

  const scopeEmpty = Array.isArray(draftScope) && draftScope.length === 0
  const scopeDirty = useMemo(() => {
    if (savedScope === null && draftScope === null) return false
    if (savedScope === null || draftScope === null) return true
    const a = [...new Set(savedScope)].sort()
    const b = [...new Set(draftScope)].sort()
    return a.length !== b.length || a.some((val, idx) => val !== b[idx])
  }, [savedScope, draftScope])

  const scopeSummaryText = useMemo(() => {
    if (draftScope === null) {
      return `All sources (${scopeSources.length || 1})`
    }
    if (draftScope.length === 0) return '0 sources selected'
    if (draftScope.length === 1) {
      const match = scopeSources.find((s) => s.id === draftScope[0])
      return match?.label || draftScope[0]
    }
    return `${draftScope.length} of ${Math.max(scopeSources.length, draftScope.length)} sources selected`
  }, [draftScope, scopeSources])

  function toggleScopeSource(sourceId: string) {
    setDraftScope((prev) => {
      if (prev === null) {
        return [sourceId]
      }
      if (prev.includes(sourceId)) {
        return prev.filter((id) => id !== sourceId)
      }
      return [...prev, sourceId]
    })
  }

  async function handleSaveTelemetryScope() {
    if (scopeSaving || scopeEmpty) return
    setScopeSaving(true)
    try {
      const res = await updateTelemetryScope(draftScope)
      setSavedScope(res.scope)
      setDraftScope(res.scope)
      setScopeSources(res.sources)
      onDataChanged()
      toast.success(
        'Telemetry scope updated',
        res.scope === null
          ? 'Dashboard, Recent Events, and Threat Response now include all telemetry sources.'
          : `Scoped telemetry to ${res.scope.length} selected source${res.scope.length === 1 ? '' : 's'}.`,
      )
    } catch (err) {
      toast.error('Could not save telemetry scope', err instanceof Error ? err.message : 'Update failed.')
    } finally {
      setScopeSaving(false)
    }
  }

  function toggleClearCategory(cat: DataCategory) {
    setFocusedClearCategory(cat)
    setClearCategories((prev) => {
      const next = { ...prev, [cat]: !prev[cat] }
      if (Object.values(next).some(Boolean)) {
        setClearAll(false)
      }
      return next
    })
  }

  function toggleMasterClearAll() {
    /* if (anyIndividualClearSelected) return */
    setClearAll((prev) => !prev)
  }

  function buildClearPayload() {
    if (clearAll /* && !anyIndividualClearSelected */) {
      return { clearAll: true }
    }
    return {
      clearAll: false,
      events: {
        enabled: clearCategories.events,
        filter: serializeEventsFilter(clearEventsFilter),
      },
      connections: {
        enabled: clearCategories.connections,
        filter: { ...clearConnFilter },
      },
      backups: {
        enabled: clearCategories.backups,
        filter: {
          formats: clearBackupsFilter.formats.length > 0 ? clearBackupsFilter.formats : undefined,
          from: dateInputToIso(clearBackupsFilter.from, false),
          until: dateInputToIso(clearBackupsFilter.until, true),
          resetSchedule: clearBackupsFilter.resetSchedule,
        },
      },
      users: { enabled: clearCategories.users },
      models: { enabled: clearCategories.models },
      log_sources: { enabled: clearCategories.log_sources },
    }
  }

  const effectiveDelivery = useMemo(
    () => ({
      browser: deliveryModes.browser,
      telegram: channels.telegram_enabled && deliveryModes.telegram,
      email: channels.email_enabled && deliveryModes.email,
    }),
    [deliveryModes, channels],
  )

  const backupActionState = useMemo(() => {
    const hasBrowser = effectiveDelivery.browser
    const remoteList: Array<'telegram' | 'email'> = []
    if (effectiveDelivery.telegram) remoteList.push('telegram')
    if (effectiveDelivery.email) remoteList.push('email')
    const hasSend = remoteList.length > 0
    const disabled = !anyBackupCategorySelected || (!hasBrowser && !hasSend)

    let label = 'Download Backup'
    let busyLabel = 'Preparing backup…'
    if (hasBrowser && hasSend) {
      label = `Download & Send (${backupFormat.toUpperCase()})`
      busyLabel = 'Downloading & sending…'
    } else if (hasSend) {
      if (remoteList.length === 2) {
        label = 'Send via Telegram & Email'
      } else {
        label = remoteList[0] === 'telegram' ? 'Send via Telegram' : 'Send via Email'
      }
      busyLabel = 'Sending backup…'
    } else if (hasBrowser) {
      label = `Download ${backupFormat.toUpperCase()}`
      busyLabel = 'Preparing download…'
    } else {
      label = 'Select delivery method'
    }
    return { disabled, hasBrowser, hasSend, remoteList, label, busyLabel }
  }, [anyBackupCategorySelected, effectiveDelivery, backupFormat])

  function toggleDeliveryMode(mode: 'browser' | 'telegram' | 'email') {
    if (mode === 'telegram' && !channels.telegram_enabled) return
    if (mode === 'email' && !channels.email_enabled) return
    setDeliveryModes((prev) => ({ ...prev, [mode]: !prev[mode] }))
  }

  // ---- Manual Backup handlers ----
  async function runManualBackup() {
    if (backupActionState.disabled || exportingBackup) return
    setExportingBackup(true)
    const basePayload = {
      categories: backupCategories,
      eventsFilter: serializeEventsFilter(backupEventsFilter),
      connectionsFilter: { ...backupConnFilter },
      format: backupFormat,
    }
    let downloadedName: string | null = null
    let downloadedSize = 0
    const sentChannels: string[] = []
    const failures: string[] = []

    try {
      if (backupActionState.hasBrowser) {
        try {
          const res = await fetch('/api/preferences/backup/export', {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json', ...adminHeaders() },
            body: JSON.stringify({ ...basePayload, delivery: 'download' }),
          })
          if (!res.ok) {
            const errBody = await res.json().catch(() => null)
            throw new Error(errBody?.error || `Download failed (${res.status}).`)
          }
          const blob = await res.blob()
          const disp = res.headers.get('Content-Disposition') || ''
          const match = /filename="([^"]+)"/.exec(disp)
          downloadedName = match?.[1] || `sql-sniffer-backup.${backupFormat}`
          downloadedSize = blob.size
          downloadBlob(blob, downloadedName)
        } catch (err) {
          failures.push(err instanceof Error ? err.message : 'Browser download failed.')
        }
      }

      if (backupActionState.hasSend) {
        try {
          const data = await apiRequest<{
            filename: string
            size_bytes: number
            results: Array<{ channel: string; label: string; status: string; error?: string }>
          }>('/api/preferences/backup/export', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...adminHeaders() },
            body: JSON.stringify({
              ...basePayload,
              delivery: 'remote',
              channels: backupActionState.remoteList,
            }),
          })
          for (const item of data.results ?? []) {
            if (item.status === 'failed') {
              failures.push(`${item.label || item.channel}: ${item.error || 'Delivery failed.'}`)
            } else {
              sentChannels.push(item.label || (item.channel === 'email' ? 'Email' : 'Telegram'))
            }
          }
        } catch (err) {
          failures.push(err instanceof Error ? err.message : 'Remote delivery failed.')
        }
      }

      if (failures.length > 0 && !downloadedName && sentChannels.length === 0) {
        toast.error('Manual backup failed', failures.join(' - '))
      } else {
        const okParts: string[] = []
        if (downloadedName) okParts.push(`Downloaded ${downloadedName} (${formatBytes(downloadedSize)})`)
        if (sentChannels.length > 0) okParts.push(`Sent via ${sentChannels.join(' & ')}`)
        if (failures.length > 0) {
          toast.warning('Backup partially completed', `${okParts.join(' - ')} - Errors: ${failures.join(' - ')}`)
        } else {
          toast.success('Manual backup ready', okParts.join(' - '))
        }
      }
    } finally {
      setExportingBackup(false)
    }
  }

  // ---- Restore handlers ----
  function handleRestoreFileSelect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] ?? null
    setRestoreFile(file)
    e.target.value = ''
  }

  async function applyRestoreToServer(
    restoreId: string,
    plan: {
      mode: 'simple' | 'advanced'
      simplePreference?: 'backup' | 'server'
      simpleMerge?: boolean
      sectionStrategies?: Partial<Record<DataCategory, SectionMergeStrategy>>
      conflictChoices?: Record<string, 'server' | 'backup'>
    },
  ) {
    const report = await apiRequest<RestoreApplyReport>('/api/preferences/backup/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...adminHeaders() },
      body: JSON.stringify({ restore_id: restoreId, ...plan }),
    })
    setWizardRestoreId(null)
    setWizardInspection(null)
    setRestoreFile(null)
    setRestoreReport(report)
    setScheduledRefreshKey((v) => v + 1)
    onDataChanged()
    toast.success('Backup restored', `${report.summary.length} section(s) processed successfully.`)
  }

  async function startRestore() {
    if (!restoreFile || restoreBusy) return
    setRestoreBusy(true)
    try {
      const formData = new FormData()
      formData.append('backup', restoreFile)
      const res = await fetch('/api/preferences/backup/inspect', {
        method: 'POST',
        credentials: 'include',
        headers: adminHeaders(),
        body: formData,
      })
      const data = await res.json().catch(() => null)
      if (!res.ok || !data?.restore_id || !data?.inspection) {
        throw new Error(data?.error || `Could not inspect backup (${res.status}).`)
      }
      const restoreId: string = data.restore_id
      const inspection: BackupInspectReport = data.inspection

      if (restoreMode === 'simple') {
        await applyRestoreToServer(restoreId, {
          mode: 'simple',
          simplePreference,
          simpleMerge,
        })
        return
      }

      // Advanced mode: if fresh server or zero conflicts/ambiguity, auto-apply with ZERO questions!
      if (!inspection.needsInteraction) {
        await applyRestoreToServer(restoreId, {
          mode: 'advanced',
          sectionStrategies: {},
          conflictChoices: {},
        })
        return
      }

      // Otherwise open step-by-step interactive wizard
      setWizardRestoreId(restoreId)
      setWizardInspection(inspection)
      setWizardSectionIdx(0)
      setWizardConflictIdx(0)
      setApplyToRemainingInSection(false)
      setSectionStrategies({})
      setConflictChoices({})
    } catch (err) {
      toast.error('Restore failed', err instanceof Error ? err.message : 'Could not inspect or restore backup.')
    } finally {
      setRestoreBusy(false)
    }
  }

  const interactiveSections = useMemo(
    () => (wizardInspection?.sections ?? []).filter((s) => s.included && s.status !== 'clean'),
    [wizardInspection],
  )
  const currentWizardSection = interactiveSections[wizardSectionIdx] ?? null
  const currentConflict =
    currentWizardSection?.status === 'conflicts'
      ? currentWizardSection.conflicts[wizardConflictIdx] ?? null
      : null

  async function advanceWizardSection(
    nextStrategies: Partial<Record<DataCategory, SectionMergeStrategy>>,
    nextChoices: Record<string, 'server' | 'backup'>,
  ) {
    if (wizardSectionIdx + 1 < interactiveSections.length) {
      setSectionStrategies(nextStrategies)
      setConflictChoices(nextChoices)
      setWizardSectionIdx((i) => i + 1)
      setWizardConflictIdx(0)
      setApplyToRemainingInSection(false)
      return
    }
    if (!wizardRestoreId) return
    setRestoreBusy(true)
    try {
      await applyRestoreToServer(wizardRestoreId, {
        mode: 'advanced',
        sectionStrategies: nextStrategies,
        conflictChoices: nextChoices,
      })
    } catch (err) {
      toast.error('Restore failed', err instanceof Error ? err.message : 'Could not apply restore decisions.')
    } finally {
      setRestoreBusy(false)
    }
  }

  async function handleMergeChoice(strategy: SectionMergeStrategy) {
    if (!currentWizardSection || restoreBusy) return
    const nextStrategies = { ...sectionStrategies, [currentWizardSection.section]: strategy }
    await advanceWizardSection(nextStrategies, conflictChoices)
  }

  async function handleConflictChoice(choice: 'server' | 'backup') {
    if (!currentWizardSection || !currentConflict || restoreBusy) return
    const nextChoices = { ...conflictChoices }
    if (applyToRemainingInSection) {
      for (let i = wizardConflictIdx; i < currentWizardSection.conflicts.length; i++) {
        nextChoices[currentWizardSection.conflicts[i].id] = choice
      }
      await advanceWizardSection(sectionStrategies, nextChoices)
      return
    }

    nextChoices[currentConflict.id] = choice
    if (wizardConflictIdx + 1 < currentWizardSection.conflicts.length) {
      setConflictChoices(nextChoices)
      setWizardConflictIdx((i) => i + 1)
      return
    }
    await advanceWizardSection(sectionStrategies, nextChoices)
  }

  // ---- Selective Clear handlers ----
  async function openClearConfirmation() {
    if ((!clearAll && !anyIndividualClearSelected) || clearPreviewLoading) return
    setClearPreviewLoading(true)
    try {
      const preview = await apiRequest<SelectiveClearPreview>('/api/preferences/clear/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...adminHeaders() },
        body: JSON.stringify(buildClearPayload()),
      })
      setClearPreview(preview)
    } catch (err) {
      toast.error('Could not preview clear selection', err instanceof Error ? err.message : 'Preview failed.')
    } finally {
      setClearPreviewLoading(false)
    }
  }

  async function executeConfirmedClear() {
    if (!clearPreview || clearingExecuting) return
    setClearingExecuting(true)
    try {
      const result = await apiRequest<SelectiveClearResult>('/api/preferences/clear', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...adminHeaders() },
        body: JSON.stringify(buildClearPayload()),
      })
      setClearPreview(null)
      setClearAll(false)
      setClearCategories({
        events: false,
        connections: false,
        backups: false,
        users: false,
        models: false,
        log_sources: false,
      })
      setClearEventsFilter(DEFAULT_EVENTS_FILTER)
      setClearSourceMenuOpen(false)
      setClearConnFilter(DEFAULT_CONNECTIONS_FILTER)
      setClearBackupsFilter(DEFAULT_BACKUPS_FILTER)
      setScheduledRefreshKey((v) => v + 1)
      void refreshScopeSources()
      onDataChanged()
      toast.success(
        'Selected data cleared',
        result.summary.length ? result.summary.join(' - ') : 'Cleanup completed.',
      )
    } catch (err) {
      toast.error('Clear operation failed', err instanceof Error ? err.message : 'Could not clear selected data.')
    } finally {
      setClearingExecuting(false)
    }
  }

  function toggleBackupClearFormat(fmt: 'csv' | 'json' | 'pdf') {
    setClearBackupsFilter((prev) => ({
      ...prev,
      formats: prev.formats.includes(fmt) ? prev.formats.filter((x) => x !== fmt) : [...prev.formats, fmt],
    }))
  }

  return (
    <div className="page-stack pref-hub">
      <div className="pref-subtabs" role="tablist" aria-label="Preferences sections">
        {PREF_SUBTABS.map(({ id, label, icon: Icon }) => {
          const active = activeSection === id
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={active}
              className="pref-subtab"
              data-active={active}
              onClick={() => onSelectSection(id)}
            >
              <Icon size={15} aria-hidden="true" />
              <span>{label}</span>
            </button>
          )
        })}
      </div>

      {/* ================================================================
          SECTION 0: TELEMETRY SOURCE SCOPE
         ================================================================ */}
      {activeSection === 'telemetry-scope' && (
      <section className="pref-section-block" aria-labelledby="pref-scope-heading">
        <div className="pref-section-banner">
          <div>
            <span className="pref-section-kicker">Dashboard &amp; Response Scope</span>
            <h2 id="pref-scope-heading">Telemetry Data Scope</h2>
            <p>
              Control which sources feed Dashboard charts, Recent Events, and Threat Response. Select All sources, only Query Scan, specific monitored logs, or any custom combination.
            </p>
          </div>
          <SlidersHorizontal size={18} aria-hidden="true" />
        </div>

        <div className="panel extra-panel pref-scope-panel">
          <div className="pref-scope-toolbar">
            <div className="pref-scope-select-wrap" ref={scopeMenuRootRef}>
              <span className="pref-scope-label">Quick multi-select</span>
              <div className="pref-scope-select-controls">
                <div className="pref-scope-dropdown">
                  <button
                    type="button"
                    className="recipient-select-trigger pref-scope-trigger"
                    aria-haspopup="menu"
                    aria-expanded={scopeMenuOpen}
                    data-empty={scopeEmpty}
                    disabled={scopeLoading || scopeSaving}
                    onClick={() => setScopeMenuOpen((prev) => !prev)}
                  >
                    <SlidersHorizontal size={13} aria-hidden="true" />
                    <span>{scopeLoading && !scopeSources.length ? 'Loading sources…' : scopeSummaryText}</span>
                    <ChevronDown size={13} aria-hidden="true" />
                  </button>
                  {scopeMenuOpen && (
                    <div className="choice-list pref-scope-menu" role="menu" aria-label="Telemetry sources multi-select">
                      <button
                        type="button"
                        role="menuitemcheckbox"
                        aria-checked={draftScope === null}
                        className="recipient-multi-item recipient-multi-all"
                        data-selected={draftScope === null}
                        onClick={() => setDraftScope(null)}
                      >
                        <span className="export-check" aria-hidden="true">
                          {draftScope === null && <Check size={11} strokeWidth={2.8} />}
                        </span>
                        <span className="recipient-multi-copy">
                          <strong>All sources</strong>
                          <small>Include Query Scan &amp; every current or future log</small>
                        </span>
                      </button>
                      <div className="recipient-multi-divider" role="separator" />
                      {scopeSources.map((src) => {
                        const checked = draftScope === null || draftScope.includes(src.id)
                        return (
                          <button
                            type="button"
                            key={src.id}
                            role="menuitemcheckbox"
                            aria-checked={checked}
                            className="recipient-multi-item"
                            data-selected={checked}
                            onClick={() => toggleScopeSource(src.id)}
                          >
                            <span className="export-check" aria-hidden="true">
                              {checked && <Check size={11} strokeWidth={2.8} />}
                            </span>
                            <span className="recipient-multi-copy">
                              <strong>{src.label}</strong>
                              {src.sublabel && <small className="mono">{src.sublabel}</small>}
                            </span>
                          </button>
                        )
                      })}
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  className="secondary-button"
                  disabled={scopeLoading || scopeSaving}
                  onClick={() => void refreshScopeSources()}
                >
                  {scopeLoading ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <RefreshCw size={14} aria-hidden="true" />}
                  Refresh
                </button>
              </div>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={draftScope === null}
            className="export-mode-row pref-scope-all-row"
            data-active={draftScope === null}
            disabled={scopeLoading || scopeSaving}
            onClick={() => setDraftScope((prev) => (prev === null ? (scopeSources[0] ? [scopeSources[0].id] : []) : null))}
          >
            <span className="export-mode-icon">
              <Database size={16} aria-hidden="true" />
            </span>
            <span className="export-mode-text">
              <strong>All Telemetry Sources</strong>
              <small>Include events from Query Scan and every discovered or historical server log file.</small>
            </span>
            <span className="export-switch-track" aria-hidden="true">
              <span className="export-switch-thumb" />
            </span>
          </button>

          <div className="pref-scope-list" role="group" aria-label="Selectable telemetry sources">
            {scopeSources.map((src) => {
              const checked = draftScope === null || draftScope.includes(src.id)
              return (
                <button
                  type="button"
                  key={src.id}
                  className="pref-scope-card"
                  aria-pressed={checked}
                  data-selected={checked}
                  data-all-mode={draftScope === null}
                  disabled={scopeLoading || scopeSaving}
                  onClick={() => toggleScopeSource(src.id)}
                >
                  <span className="export-check" aria-hidden="true">
                    {checked && <Check size={12} strokeWidth={2.8} />}
                  </span>
                  <span className="pref-scope-icon" aria-hidden="true">
                    {src.kind === 'query_scan' ? <ScanLine size={15} /> : <Server size={15} />}
                  </span>
                  <span className="pref-scope-copy">
                    <strong>{src.label}</strong>
                    {src.sublabel && <small className="mono">{src.sublabel}</small>}
                  </span>
                  <span className="pref-scope-count tabular-nums">
                    {thousands(src.count)} {src.count === 1 ? 'event' : 'events'}
                  </span>
                </button>
              )
            })}
          </div>

          {scopeEmpty && (
            <p className="form-error" role="alert">
              Select at least one telemetry source or enable All Telemetry Sources before saving.
            </p>
          )}

          <div className="pref-clear-foot">
            <span className="lab-note">
              {draftScope === null
                ? 'Active mode: all Query Scan and server log events are visible across Dashboard, Recent Events, and Threat Response.'
                : `Active mode: restricted to ${draftScope.length} selected source${draftScope.length === 1 ? '' : 's'}.`}
            </span>
            <button
              type="button"
              className="primary-button"
              disabled={scopeLoading || scopeSaving || !scopeDirty || scopeEmpty}
              onClick={() => void handleSaveTelemetryScope()}
            >
              {scopeSaving ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <CheckCircle2 size={14} aria-hidden="true" />}
              {scopeSaving ? 'Saving scope…' : 'Save telemetry scope'}
            </button>
          </div>
        </div>
      </section>
      )}

      {/* ================================================================
          SECTION 1: MANUAL BACKUP & RESTORE
         ================================================================ */}
      {activeSection === 'manual-backup' && (
      <section className="pref-section-block" aria-labelledby="pref-manual-backup-heading">
        <div className="pref-section-banner">
          <div>
            <span className="pref-section-kicker">Portability &amp; Recovery</span>
            <h2 id="pref-manual-backup-heading">Manual Backup &amp; Restore</h2>
            <p>
              Export a full or filtered SQLite snapshot (.db or .zip), send it to Email or Telegram, or restore with
              automatic conflict resolution.
            </p>
          </div>
          <Archive size={18} aria-hidden="true" />
        </div>

        <div className="channel-grid pref-backup-grid">
          {/* Manual Backup Card */}
          <div className="channel-card">
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="channel-icon-box" data-enabled={anyBackupCategorySelected}>
                  <Download size={16} aria-hidden="true" />
                </span>
                <div>
                  <h3>Create Manual Backup</h3>
                  <p className="channel-meta">All categories included by default - including Superadmin &amp; token</p>
                </div>
              </div>
            </div>

            <div className="channel-card-body">
              <div className="pref-checklist" role="group" aria-label="Backup categories">
                {BACKUP_CATEGORIES.map((item) => {
                  const checked = backupCategories[item.id]
                  const showEventFilterToggle = item.id === 'events' && checked
                  const showConnFilterToggle = item.id === 'connections' && checked
                  return (
                    <div key={item.id} className="pref-check-card" data-checked={checked}>
                      <label className="pref-check-row">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() =>
                            setBackupCategories((prev) => ({ ...prev, [item.id]: !prev[item.id] }))
                          }
                        />
                        <span className="pref-check-box" aria-hidden="true">
                          {checked && <Check size={12} strokeWidth={2.8} />}
                        </span>
                        <span className="pref-check-copy">
                          <strong>{item.label}</strong>
                          <small>{item.desc}</small>
                        </span>
                      </label>

                      {showEventFilterToggle && (
                        <div className="pref-subfilter-wrap">
                          <button
                            type="button"
                            className="pref-filter-disclosure"
                            aria-expanded={backupEventsFilterOpen}
                            onClick={() => setBackupEventsFilterOpen((v) => !v)}
                          >
                            {backupEventsFilterOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                            <SlidersHorizontal size={12} aria-hidden="true" />
                            <span>
                              Optional event filters
                              {hasEventsFilter(backupEventsFilter)
                                ? ' (active)'
                                : ' - None active (all events included)'}
                            </span>
                          </button>
                          {backupEventsFilterOpen && (
                            <div className="pref-subfilter-grid">
                              <div className="form-field">
                                <span>Verdict</span>
                                <ChoiceMenu
                                  label="Backup event verdict"
                                  value={backupEventsFilter.verdict}
                                  onChange={(verdict) => setBackupEventsFilter((p) => ({ ...p, verdict }))}
                                  options={[
                                    { value: 'all', label: 'All verdicts' },
                                    { value: 'Suspicious', label: 'Suspicious only' },
                                    { value: 'Normal', label: 'Normal only' },
                                  ]}
                                />
                              </div>
                              <div className="form-field">
                                <span>Alert status</span>
                                <ChoiceMenu
                                  label="Backup alert status"
                                  value={backupEventsFilter.alerted}
                                  onChange={(alerted) => setBackupEventsFilter((p) => ({ ...p, alerted }))}
                                  options={[
                                    { value: 'all', label: 'All' },
                                    { value: 'alerted', label: 'Alerted only' },
                                    { value: 'unalerted', label: 'Unalerted only' },
                                  ]}
                                />
                              </div>
                              <div className="pref-date-pair">
                                <label className="form-field">
                                  <span>From date</span>
                                  <input
                                    type="date"
                                    value={backupEventsFilter.from}
                                    onChange={(e) => setBackupEventsFilter((p) => ({ ...p, from: e.target.value }))}
                                  />
                                </label>
                                <label className="form-field">
                                  <span>Until date</span>
                                  <input
                                    type="date"
                                    value={backupEventsFilter.until}
                                    onChange={(e) => setBackupEventsFilter((p) => ({ ...p, until: e.target.value }))}
                                  />
                                </label>
                              </div>
                            </div>
                          )}
                        </div>
                      )}

                      {showConnFilterToggle && (
                        <div className="pref-subfilter-wrap">
                          <button
                            type="button"
                            className="pref-filter-disclosure"
                            aria-expanded={backupConnFilterOpen}
                            onClick={() => setBackupConnFilterOpen((v) => !v)}
                          >
                            {backupConnFilterOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                            <SlidersHorizontal size={12} aria-hidden="true" />
                            <span>
                              Optional connection filters
                              {hasConnectionsFilter(backupConnFilter)
                                ? ' (active)'
                                : ' - None active (all settings & secrets included)'}
                            </span>
                          </button>
                          {backupConnFilterOpen && (
                            <div className="pref-subfilter-grid pref-subfilter-grid-2">
                              <div className="form-field">
                                <span>Channel</span>
                                <ChoiceMenu
                                  label="Backup connection channel"
                                  value={backupConnFilter.channel}
                                  onChange={(channel) => setBackupConnFilter((p) => ({ ...p, channel }))}
                                  options={[
                                    { value: 'all', label: 'Email & Telegram' },
                                    { value: 'email', label: 'Email only' },
                                    { value: 'telegram', label: 'Telegram only' },
                                  ]}
                                />
                              </div>
                              <div className="form-field">
                                <span>Scope</span>
                                <ChoiceMenu
                                  label="Backup connection scope"
                                  value={backupConnFilter.scope}
                                  onChange={(scope) => setBackupConnFilter((p) => ({ ...p, scope }))}
                                  options={[
                                    { value: 'all', label: 'Everything (settings, tokens & recipients)' },
                                    { value: 'secrets', label: 'Tokens & passwords only' },
                                    { value: 'recipients', label: 'Recipients only' },
                                  ]}
                                />
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>

              <div className="form-field">
                <span>Archive format</span>
                <div className="pref-format-pair" role="radiogroup" aria-label="Manual backup format">
                  <button
                    type="button"
                    role="radio"
                    className="export-format-card pref-radio-format-card"
                    data-selected={backupFormat === 'db'}
                    aria-checked={backupFormat === 'db'}
                    onClick={() => setBackupFormat('db')}
                  >
                    <span className="export-format-top">
                      <Database size={15} aria-hidden="true" />
                      <span className="pref-square-radio" data-selected={backupFormat === 'db'} aria-hidden="true">
                        <span className="pref-square-radio-dot" />
                      </span>
                    </span>
                    <strong>SQLite Database (.db)</strong>
                    <small>Native portable SQLite database</small>
                  </button>
                  <button
                    type="button"
                    role="radio"
                    className="export-format-card pref-radio-format-card"
                    data-selected={backupFormat === 'zip'}
                    aria-checked={backupFormat === 'zip'}
                    onClick={() => setBackupFormat('zip')}
                  >
                    <span className="export-format-top">
                      <FileArchive size={15} aria-hidden="true" />
                      <span className="pref-square-radio" data-selected={backupFormat === 'zip'} aria-hidden="true">
                        <span className="pref-square-radio-dot" />
                      </span>
                    </span>
                    <strong>ZIP Archive (.zip)</strong>
                    <small>Compressed .db snapshot + manifest</small>
                  </button>
                </div>
              </div>

              <div className="form-field">
                <span>Delivery mode</span>
                <div className="export-modes" role="group" aria-label="Manual backup delivery modes">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={effectiveDelivery.browser}
                    className="export-mode-row"
                    data-active={effectiveDelivery.browser}
                    disabled={exportingBackup}
                    onClick={() => toggleDeliveryMode('browser')}
                  >
                    <span className="export-mode-icon">
                      <Download size={15} aria-hidden="true" />
                    </span>
                    <span className="export-mode-text">
                      <strong>Download in browser</strong>
                      <small>Save the backup file directly to your device</small>
                    </span>
                    <span className="export-switch-track" aria-hidden="true">
                      <span className="export-switch-thumb" />
                    </span>
                  </button>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={effectiveDelivery.telegram}
                    className="export-mode-row"
                    data-active={effectiveDelivery.telegram}
                    data-disabled={!channels.telegram_enabled}
                    disabled={exportingBackup || !channels.telegram_enabled}
                    onClick={() => toggleDeliveryMode('telegram')}
                  >
                    <span className="export-mode-icon">
                      <Send size={15} aria-hidden="true" />
                    </span>
                    <span className="export-mode-text">
                      <strong>
                        Send via Telegram
                        {!channels.telegram_enabled && <span className="channel-disabled-badge">Disabled</span>}
                      </strong>
                      <small>
                        {channels.telegram_enabled
                          ? 'Deliver the backup snapshot to configured Telegram recipients'
                          : 'Enable Telegram in External Connections first'}
                      </small>
                    </span>
                    <span className="export-switch-track" aria-hidden="true">
                      <span className="export-switch-thumb" />
                    </span>
                  </button>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={effectiveDelivery.email}
                    className="export-mode-row"
                    data-active={effectiveDelivery.email}
                    data-disabled={!channels.email_enabled}
                    disabled={exportingBackup || !channels.email_enabled}
                    onClick={() => toggleDeliveryMode('email')}
                  >
                    <span className="export-mode-icon">
                      <Mail size={15} aria-hidden="true" />
                    </span>
                    <span className="export-mode-text">
                      <strong>
                        Send via Email
                        {!channels.email_enabled && <span className="channel-disabled-badge">Disabled</span>}
                      </strong>
                      <small>
                        {channels.email_enabled
                          ? 'Deliver the backup attachment to configured Email recipients'
                          : 'Enable Email in External Connections first'}
                      </small>
                    </span>
                    <span className="export-switch-track" aria-hidden="true">
                      <span className="export-switch-thumb" />
                    </span>
                  </button>
                </div>
              </div>
            </div>

            <div className="channel-card-foot pref-backup-actions">
              <button
                type="button"
                className="primary-button"
                disabled={backupActionState.disabled || exportingBackup}
                onClick={() => void runManualBackup()}
              >
                {exportingBackup ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : backupActionState.hasSend && !backupActionState.hasBrowser ? (
                  <Send size={14} aria-hidden="true" />
                ) : (
                  <Download size={14} aria-hidden="true" />
                )}
                {exportingBackup ? backupActionState.busyLabel : backupActionState.label}
              </button>
            </div>
          </div>

          {/* Upload & Restore Card */}
          <div className="channel-card">
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="channel-icon-box" data-enabled={Boolean(restoreFile)}>
                  <RotateCcw size={16} aria-hidden="true" />
                </span>
                <div>
                  <h3>Upload &amp; Restore</h3>
                  <p className="channel-meta">Import a .db, .zip, or legacy .json SQL-Sniffer backup</p>
                </div>
              </div>
            </div>

            <div className="channel-card-body">
              <div className="form-field">
                <span>Backup file (.db, .zip, or .json)</span>
                <input
                  ref={restoreInputRef}
                  type="file"
                  accept=".db,.zip,.json,application/x-sqlite3,application/vnd.sqlite3,application/zip,application/json"
                  className="batch-hidden-input"
                  onChange={handleRestoreFileSelect}
                />
                <button
                  type="button"
                  className="file-dropzone pref-restore-dropzone"
                  onClick={() => restoreInputRef.current?.click()}
                >
                  <Upload size={15} aria-hidden="true" />
                  <span className={restoreFile ? 'file-dropzone-name' : undefined}>
                    {restoreFile
                      ? `${restoreFile.name} (${formatBytes(restoreFile.size)})`
                      : 'Select a SQL-Sniffer backup (.db, .zip, or .json)…'}
                  </span>
                </button>
              </div>

              <div className="form-field">
                <span>Restore mode</span>
                <div className="pref-mode-grid" role="radiogroup" aria-label="Restore mode">
                  <button
                    type="button"
                    role="radio"
                    aria-checked={restoreMode === 'advanced'}
                    className="pref-mode-card"
                    data-active={restoreMode === 'advanced'}
                    onClick={() => setRestoreMode('advanced')}
                  >
                    <strong>Advanced (Interactive)</strong>
                    <small>
                      Auto-restores silently on a clean server; walks through merges and conflicts item-by-item when
                      existing data differs.
                    </small>
                  </button>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={restoreMode === 'simple'}
                    className="pref-mode-card"
                    data-active={restoreMode === 'simple'}
                    onClick={() => setRestoreMode('simple')}
                  >
                    <strong>Simple (One-shot)</strong>
                    <small>
                      Choose a global merge/overwrite rule upfront and apply the entire backup in one step with a full
                      summary report.
                    </small>
                  </button>
                </div>
              </div>

              {restoreMode === 'simple' && (
                <div className="pref-simple-options">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={simpleMerge}
                    className="export-mode-row backup-compact-row"
                    data-active={simpleMerge}
                    onClick={() => setSimpleMerge((v) => !v)}
                  >
                    <span className="export-mode-text">
                      <strong>Merge non-conflicting records</strong>
                      <small>Combine unique users, events, and custom models from both sides</small>
                    </span>
                    <span className="export-switch-track" aria-hidden="true">
                      <span className="export-switch-thumb" />
                    </span>
                  </button>

                  <div className="form-field pref-conflict-pref-field" data-disabled={!simpleMerge}>
                    <span>When both server and backup have conflicting items</span>
                    <ChoiceMenu
                      label="Simple restore conflict priority"
                      value={simplePreference}
                      disabled={!simpleMerge}
                      onChange={setSimplePreference}
                      options={[
                        { value: 'backup', label: 'Prefer uploaded Backup (overwrite conflicts)' },
                        { value: 'server', label: 'Prefer current Server (keep existing on conflict)' },
                      ]}
                    />
                    {!simpleMerge && (
                      <small className="pref-field-hint">
                        Disabled while Merge is off - uploaded backup replaces existing server data for included
                        categories.
                      </small>
                    )}
                  </div>
                </div>
              )}

              <div className="pref-info-note">
                <ShieldCheck size={15} aria-hidden="true" />
                <span>
                  Restored secrets are re-encrypted immediately with AES-256-GCM before being persisted to SQLite.
                </span>
              </div>
            </div>

            <div className="channel-card-foot">
              <button
                type="button"
                className="primary-button"
                disabled={!restoreFile || restoreBusy}
                onClick={() => void startRestore()}
              >
                {restoreBusy ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : (
                  <RotateCcw size={14} aria-hidden="true" />
                )}
                {restoreBusy
                  ? 'Inspecting & restoring…'
                  : restoreMode === 'advanced'
                    ? 'Inspect & Restore'
                    : 'Restore Now'}
              </button>
            </div>
          </div>
        </div>
      </section>
      )}

      {/* ================================================================
          SECTION 2: SCHEDULED BACKUPS
         ================================================================ */}
      {activeSection === 'scheduled-backup' && (
      <section className="pref-section-block" aria-labelledby="pref-scheduled-heading">
        <div className="pref-section-banner">
          <div>
            <span className="pref-section-kicker">Automated Snapshots</span>
            <h2 id="pref-scheduled-heading">Scheduled Backups</h2>
            <p>
              Automate recurring exports to server storage, Telegram, and Email with retention policies and individual
              snapshot management.
            </p>
          </div>
          <CalendarClock size={18} aria-hidden="true" />
        </div>

        <ScheduledBackups key={scheduledRefreshKey} />
      </section>
      )}

      {/* ================================================================
          SECTION 3: SELECTIVE CLEAR DATA
         ================================================================ */}
      {activeSection === 'clear-history' && (
      <section className="pref-section-block" aria-labelledby="pref-clear-heading">
        <div className="pref-section-banner pref-section-banner-danger">
          <div>
            <span className="pref-section-kicker">Data Hygiene</span>
            <h2 id="pref-clear-heading">Clear History &amp; Data</h2>
            <p>
              Clear everything at once or select specific categories and filters. Primary Superadmin and its token are
              always protected.
            </p>
          </div>
          <Trash2 size={18} aria-hidden="true" />
        </div>

        <div className="panel extra-panel pref-clear-panel">
          {/* Master Clear Everything Switch */}
          <div className="pref-master-clear" data-active={clearAll} data-disabled={anyIndividualClearSelected}>
            <button
              type="button"
              role="switch"
              aria-checked={clearAll}
              /* disabled={anyIndividualClearSelected} */
              className="export-mode-row pref-master-clear-btn"
              data-active={clearAll}
              /* data-disabled={anyIndividualClearSelected} */
              onClick={toggleMasterClearAll}
            >
              <span className="export-mode-icon pref-danger-icon">
                <ShieldAlert size={16} aria-hidden="true" />
              </span>
              <span className="export-mode-text">
                <strong>Clear Everything</strong>
                <small>
                  Wipes all events, connections, backups, non-superadmin users, custom models, and log sources (keeps primary Superadmin & token).
                </small>
                {/* <small>
                  {anyIndividualClearSelected 
                    ? 'Disabled while one or more individual categories below are checked.'
                    : 'Wipes all events, connections, backups, non-superadmin users, custom models, and log sources (keeps primary Superadmin & token).'}
                </small> */}
              </span>
              <span className="export-switch-track" aria-hidden="true">
                <span className="export-switch-thumb" />
              </span>
            </button>
          </div>

          <div className="pref-clear-workbench">
            {/* Left column: Fixed-height category list (never expands or shifts) */}
            <div className="pref-clear-list" role="list" aria-label="Data categories to clear">
              {(
                [
                  {
                    id: 'events' as const,
                    label: 'Security Events',
                    desc: 'Scan logs by verdict, alert status, or date',
                    filtered: hasEventsFilter(clearEventsFilter),
                  },
                  {
                    id: 'connections' as const,
                    label: 'External Connections',
                    desc: 'Email SMTP & Telegram credentials, tokens, or recipients',
                    filtered: hasConnectionsFilter(clearConnFilter),
                  },
                  {
                    id: 'backups' as const,
                    label: 'Backup Archives & History',
                    desc: 'Stored backup snapshots by format/date or schedule reset',
                    filtered: hasBackupsFilter(clearBackupsFilter),
                  },
                  {
                    id: 'users' as const,
                    label: 'Access & Accounts',
                    desc: 'Viewer accounts & sessions (Superadmin always kept)',
                    filtered: false,
                  },
                  {
                    id: 'models' as const,
                    label: 'Custom Trained Models',
                    desc: 'Saved custom models & tests (reverts to built-in default)',
                    filtered: false,
                  },
                  {
                    id: 'log_sources' as const,
                    label: 'Log Sources Configuration',
                    desc: 'Active log monitors, monitor settings, and custom paths',
                    filtered: false,
                  },
                ]
              ).map((cat) => {
                const checked = clearAll || clearCategories[cat.id]
                const focused = !clearAll && focusedClearCategory === cat.id
                return (
                  <div
                    key={cat.id}
                    role="listitem"
                    className="pref-clear-row"
                    data-checked={checked}
                    data-focused={focused}
                    data-locked={clearAll}
                  >
                    <label className="pref-clear-row-check" aria-label={`Select ${cat.label} for deletion`}>
                      <input
                        type="checkbox"
                        checked={clearCategories[cat.id]}
                        disabled={clearAll}
                        onChange={() => toggleClearCategory(cat.id)}
                      />
                      <span className="pref-check-box" aria-hidden="true">
                        {checked && <Check size={12} strokeWidth={2.8} />}
                      </span>
                    </label>
                    <button
                      type="button"
                      className="pref-clear-row-trigger"
                      disabled={clearAll}
                      aria-current={focused ? 'true' : undefined}
                      onClick={() => setFocusedClearCategory(cat.id)}
                    >
                      <span className="pref-check-copy">
                        <strong>{cat.label}</strong>
                        <small>{cat.desc}</small>
                      </span>
                      <span className="pref-clear-row-meta">
                        {clearAll ? (
                          <span className="pref-scope-tag pref-scope-tag-danger">All</span>
                        ) : clearCategories[cat.id] ? (
                          <span className={cat.filtered ? 'pref-scope-tag pref-scope-tag-filtered' : 'pref-scope-tag pref-scope-tag-danger'}>
                            {cat.filtered ? 'Filtered' : 'All'}
                          </span>
                        ) : (
                          <ChevronRight size={14} className="pref-clear-row-arrow" aria-hidden="true" />
                        )}
                      </span>
                    </button>
                  </div>
                )
              })}
            </div>

            {/* Right column: Pre-allocated, fixed-slot Scope & Filters inspector */}
            <div className="pref-clear-detail" aria-live="polite">
              {clearAll ? (
                <div className="pref-clear-detail-inner">
                  <div className="pref-clear-detail-head">
                    <div>
                      <span className="pref-section-kicker">Full Reset Scope</span>
                      <h3>Clear Everything is enabled</h3>
                    </div>
                  </div>
                  <p className="pref-all-scope-warning">
                    <AlertTriangle size={14} aria-hidden="true" />
                    <span>
                      All 6 categories on the left will be wiped in one atomic transaction once you confirm in the next
                      step.
                    </span>
                  </p>
                  <ul className="pref-clear-impact-list">
                    <li>All recorded security scan events</li>
                    <li>All Email SMTP &amp; Telegram credentials, tokens, and recipients</li>
                    <li>All stored backup snapshots, run history, and schedule rules</li>
                    <li>All Viewer accounts and their active sessions</li>
                    <li>All custom trained models and evaluation runs</li>
                    <li>Active log monitors and custom log source paths</li>
                  </ul>
                  <div className="pref-info-note">
                    <ShieldCheck size={15} aria-hidden="true" />
                    <span>Your primary Superadmin account and Superadmin token are always preserved.</span>
                  </div>
                </div>
              ) : focusedClearCategory === 'events' ? (
                <div className="pref-clear-detail-inner">
                  <div className="pref-clear-detail-head">
                    <div>
                      <span className="pref-section-kicker">Category Scope &amp; Filters</span>
                      <h3>Security Events</h3>
                    </div>
                    <button
                      type="button"
                      className={clearCategories.events ? 'danger-button pref-include-btn' : 'secondary-button pref-include-btn'}
                      onClick={() => toggleClearCategory('events')}
                    >
                      {clearCategories.events ? 'Selected to clear' : 'Include in clear'}
                    </button>
                  </div>

                  {!clearCategories.events ? (
                    <p className="pref-neutral-scope-note">
                      Not selected yet - enable this category to include matching scan events when clearing.
                    </p>
                  ) : !hasEventsFilter(clearEventsFilter) ? (
                    <p className="pref-all-scope-warning">
                      <AlertTriangle size={13} aria-hidden="true" />
                      <span>No filters active - ALL recorded events will be permanently deleted.</span>
                    </p>
                  ) : (
                    <p className="pref-filtered-scope-note">
                      <SlidersHorizontal size={13} aria-hidden="true" />
                      <span>Filters active - only matching events will be permanently deleted.</span>
                    </p>
                  )}

                  <div className="pref-subfilter-grid" data-inactive={!clearCategories.events}>
                    <div className="form-field pref-subfilter-source" ref={clearSourceMenuRootRef}>
                      <span>Event source</span>
                      <div className="pref-scope-dropdown">
                        <button
                          type="button"
                          className="recipient-select-trigger pref-scope-trigger"
                          aria-label="Clear event source filter"
                          aria-haspopup="menu"
                          aria-expanded={clearSourceMenuOpen}
                          disabled={!clearCategories.events}
                          onClick={() => setClearSourceMenuOpen((prev) => !prev)}
                        >
                          <SlidersHorizontal size={13} aria-hidden="true" />
                          <span>{clearSourceSummaryText}</span>
                          <ChevronDown size={13} aria-hidden="true" />
                        </button>
                        {clearSourceMenuOpen && clearCategories.events && (
                          <div className="choice-list pref-scope-menu" role="menu" aria-label="Clear History event sources">
                            <button
                              type="button"
                              role="menuitemcheckbox"
                              aria-checked={clearEventsFilter.sources.length === 0}
                              className="recipient-multi-item recipient-multi-all"
                              data-selected={clearEventsFilter.sources.length === 0}
                              onClick={() => setClearEventsFilter((p) => ({ ...p, sources: [] }))}
                            >
                              <span className="export-check" aria-hidden="true">
                                {clearEventsFilter.sources.length === 0 && <Check size={11} strokeWidth={2.8} />}
                              </span>
                              <span className="recipient-multi-copy">
                                <strong>All sources</strong>
                                <small>Query Scan &amp; all log files</small>
                              </span>
                            </button>
                            <div className="recipient-multi-divider" role="separator" />
                            {clearSourceOptions.map((src) => {
                              const checked = clearEventsFilter.sources.includes(src.id)
                              return (
                                <button
                                  type="button"
                                  key={src.id}
                                  role="menuitemcheckbox"
                                  aria-checked={checked}
                                  className="recipient-multi-item"
                                  data-selected={checked}
                                  onClick={() => toggleClearEventSource(src.id)}
                                >
                                  <span className="export-check" aria-hidden="true">
                                    {checked && <Check size={11} strokeWidth={2.8} />}
                                  </span>
                                  <span className="recipient-multi-copy">
                                    <strong>{src.label}</strong>
                                    {src.sublabel && <small className="mono">{src.sublabel}</small>}
                                  </span>
                                  <span className="pref-scope-count tabular-nums">
                                    {thousands(src.count)}
                                  </span>
                                </button>
                              )
                            })}
                          </div>
                        )}
                      </div>
                    </div>
                    <div className="form-field">
                      <span>Verdict</span>
                      <ChoiceMenu
                        label="Clear event verdict"
                        value={clearEventsFilter.verdict}
                        disabled={!clearCategories.events}
                        onChange={(verdict) => setClearEventsFilter((p) => ({ ...p, verdict }))}
                        options={[
                          { value: 'all', label: 'All verdicts' },
                          { value: 'Suspicious', label: 'Suspicious only' },
                          { value: 'Normal', label: 'Normal only' },
                        ]}
                      />
                    </div>
                    <div className="form-field">
                      <span>Alert status</span>
                      <ChoiceMenu
                        label="Clear event alert status"
                        value={clearEventsFilter.alerted}
                        disabled={!clearCategories.events}
                        onChange={(alerted) => setClearEventsFilter((p) => ({ ...p, alerted }))}
                        options={[
                          { value: 'all', label: 'Alerted & unalerted' },
                          { value: 'alerted', label: 'Alerted only' },
                          { value: 'unalerted', label: 'Unalerted only' },
                        ]}
                      />
                    </div>
                    <div className="pref-date-pair">
                      <label className="form-field">
                        <span>From date</span>
                        <input
                          type="date"
                          disabled={!clearCategories.events}
                          value={clearEventsFilter.from}
                          onChange={(e) => setClearEventsFilter((p) => ({ ...p, from: e.target.value }))}
                        />
                      </label>
                      <label className="form-field">
                        <span>Until date</span>
                        <input
                          type="date"
                          disabled={!clearCategories.events}
                          value={clearEventsFilter.until}
                          onChange={(e) => setClearEventsFilter((p) => ({ ...p, until: e.target.value }))}
                        />
                      </label>
                    </div>
                  </div>
                </div>
              ) : focusedClearCategory === 'connections' ? (
                <div className="pref-clear-detail-inner">
                  <div className="pref-clear-detail-head">
                    <div>
                      <span className="pref-section-kicker">Category Scope &amp; Filters</span>
                      <h3>External Connections</h3>
                    </div>
                    <button
                      type="button"
                      className={clearCategories.connections ? 'danger-button pref-include-btn' : 'secondary-button pref-include-btn'}
                      onClick={() => toggleClearCategory('connections')}
                    >
                      {clearCategories.connections ? 'Selected to clear' : 'Include in clear'}
                    </button>
                  </div>

                  {!clearCategories.connections ? (
                    <p className="pref-neutral-scope-note">
                      Not selected yet - enable this category to clear Email SMTP and/or Telegram settings.
                    </p>
                  ) : !hasConnectionsFilter(clearConnFilter) ? (
                    <p className="pref-all-scope-warning">
                      <AlertTriangle size={13} aria-hidden="true" />
                      <span>
                        No filters active - ALL Email &amp; Telegram settings, tokens, passwords, and recipients will be
                        cleared.
                      </span>
                    </p>
                  ) : (
                    <p className="pref-filtered-scope-note">
                      <SlidersHorizontal size={13} aria-hidden="true" />
                      <span>Filters active - only the selected channel and scope will be cleared.</span>
                    </p>
                  )}

                  <div className="pref-subfilter-grid pref-subfilter-grid-2" data-inactive={!clearCategories.connections}>
                    <div className="form-field">
                      <span>Channel</span>
                      <ChoiceMenu
                        label="Clear connection channel"
                        value={clearConnFilter.channel}
                        disabled={!clearCategories.connections}
                        onChange={(channel) => setClearConnFilter((p) => ({ ...p, channel }))}
                        options={[
                          { value: 'all', label: 'All channels (Email & Telegram)' },
                          { value: 'email', label: 'Email only' },
                          { value: 'telegram', label: 'Telegram only' },
                        ]}
                      />
                    </div>
                    <div className="form-field">
                      <span>Target scope</span>
                      <ChoiceMenu
                        label="Clear connection scope"
                        value={clearConnFilter.scope}
                        disabled={!clearCategories.connections}
                        onChange={(scope) => setClearConnFilter((p) => ({ ...p, scope }))}
                        options={[
                          { value: 'all', label: 'Everything (settings, secrets & recipients)' },
                          { value: 'secrets', label: 'Tokens & passwords only' },
                          { value: 'recipients', label: 'Recipients only' },
                        ]}
                      />
                    </div>
                  </div>
                </div>
              ) : focusedClearCategory === 'backups' ? (
                <div className="pref-clear-detail-inner">
                  <div className="pref-clear-detail-head">
                    <div>
                      <span className="pref-section-kicker">Category Scope &amp; Filters</span>
                      <h3>Backup Archives &amp; History</h3>
                    </div>
                    <button
                      type="button"
                      className={clearCategories.backups ? 'danger-button pref-include-btn' : 'secondary-button pref-include-btn'}
                      onClick={() => toggleClearCategory('backups')}
                    >
                      {clearCategories.backups ? 'Selected to clear' : 'Include in clear'}
                    </button>
                  </div>

                  {!clearCategories.backups ? (
                    <p className="pref-neutral-scope-note">
                      Not selected yet - enable this category to bulk-delete stored snapshots or reset the schedule.
                    </p>
                  ) : !hasBackupsFilter(clearBackupsFilter) ? (
                    <p className="pref-all-scope-warning">
                      <AlertTriangle size={13} aria-hidden="true" />
                      <span>No filters active - ALL stored backup snapshots and history will be deleted.</span>
                    </p>
                  ) : (
                    <p className="pref-filtered-scope-note">
                      <SlidersHorizontal size={13} aria-hidden="true" />
                      <span>Filters active - only matching backup files and selected options will be removed.</span>
                    </p>
                  )}

                  <div className="pref-clear-detail-fields" data-inactive={!clearCategories.backups}>
                    <div className="pref-format-chips" role="group" aria-label="Filter backup file formats">
                      <span className="pref-chip-label">File types (optional):</span>
                      {(['csv', 'json', 'pdf'] as const).map((fmt) => {
                        const active = clearBackupsFilter.formats.includes(fmt)
                        return (
                          <button
                            key={fmt}
                            type="button"
                            className="pref-mini-toggle"
                            disabled={!clearCategories.backups}
                            data-active={active}
                            aria-pressed={active}
                            onClick={() => toggleBackupClearFormat(fmt)}
                          >
                            {fmt.toUpperCase()}
                          </button>
                        )
                      })}
                    </div>
                    <div className="pref-date-pair">
                      <label className="form-field">
                        <span>From date</span>
                        <input
                          type="date"
                          disabled={!clearCategories.backups}
                          value={clearBackupsFilter.from}
                          onChange={(e) => setClearBackupsFilter((p) => ({ ...p, from: e.target.value }))}
                        />
                      </label>
                      <label className="form-field">
                        <span>Until date</span>
                        <input
                          type="date"
                          disabled={!clearCategories.backups}
                          value={clearBackupsFilter.until}
                          onChange={(e) => setClearBackupsFilter((p) => ({ ...p, until: e.target.value }))}
                        />
                      </label>
                    </div>
                    <label className="pref-inline-checkbox">
                      <input
                        type="checkbox"
                        disabled={!clearCategories.backups}
                        checked={clearBackupsFilter.resetSchedule}
                        onChange={(e) => setClearBackupsFilter((p) => ({ ...p, resetSchedule: e.target.checked }))}
                      />
                      <span>Also pause and reset the automated backup schedule to defaults</span>
                    </label>
                  </div>
                </div>
              ) : focusedClearCategory === 'users' ? (
                <div className="pref-clear-detail-inner">
                  <div className="pref-clear-detail-head">
                    <div>
                      <span className="pref-section-kicker">Category Scope</span>
                      <h3>Access &amp; Accounts</h3>
                    </div>
                    <button
                      type="button"
                      className={clearCategories.users ? 'danger-button pref-include-btn' : 'secondary-button pref-include-btn'}
                      onClick={() => toggleClearCategory('users')}
                    >
                      {clearCategories.users ? 'Selected to clear' : 'Include in clear'}
                    </button>
                  </div>
                  <p className="pref-detail-copy">
                    Removes all non-Superadmin Viewer accounts and revokes their active sessions immediately. No extra
                    sub-filters apply to this category.
                  </p>
                  <div className="pref-info-note">
                    <ShieldCheck size={15} aria-hidden="true" />
                    <span>Primary Superadmin account and Superadmin token are always preserved.</span>
                  </div>
                </div>
              ) : focusedClearCategory === 'models' ? (
                <div className="pref-clear-detail-inner">
                  <div className="pref-clear-detail-head">
                    <div>
                      <span className="pref-section-kicker">Category Scope</span>
                      <h3>Custom Trained Models</h3>
                    </div>
                    <button
                      type="button"
                      className={clearCategories.models ? 'danger-button pref-include-btn' : 'secondary-button pref-include-btn'}
                      onClick={() => toggleClearCategory('models')}
                    >
                      {clearCategories.models ? 'Selected to clear' : 'Include in clear'}
                    </button>
                  </div>
                  <p className="pref-detail-copy">
                    Deletes all custom CSV-trained models and saved evaluation test runs from SQLite. Built-in baseline
                    models remain available.
                  </p>
                  <div className="pref-info-note">
                    <ShieldCheck size={15} aria-hidden="true" />
                    <span>If a custom model is active, the detector reverts safely to Default Logistic Regression.</span>
                  </div>
                </div>
              ) : (
                <div className="pref-clear-detail-inner">
                  <div className="pref-clear-detail-head">
                    <div>
                      <span className="pref-section-kicker">Category Scope</span>
                      <h3>Log Sources Configuration</h3>
                    </div>
                    <button
                      type="button"
                      className={clearCategories.log_sources ? 'danger-button pref-include-btn' : 'secondary-button pref-include-btn'}
                      onClick={() => toggleClearCategory('log_sources')}
                    >
                      {clearCategories.log_sources ? 'Selected to clear' : 'Include in clear'}
                    </button>
                  </div>
                  <p className="pref-detail-copy">
                    Stops any running background log monitors, removes saved custom log file paths, and clears persisted
                    monitor settings.
                  </p>
                  <div className="pref-info-note">
                    <ShieldCheck size={15} aria-hidden="true" />
                    <span>System log files on disk are never modified or deleted - only SQL-Sniffer settings.</span>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="pref-clear-foot">
            <span className="lab-note">
              <HardDrive size={13} aria-hidden="true" /> Changes commit atomically to SQLite after final confirmation.
            </span>
            <button
              type="button"
              className="danger-button"
              disabled={(!clearAll && !anyIndividualClearSelected) || clearPreviewLoading}
              onClick={() => void openClearConfirmation()}
            >
              {clearPreviewLoading ? (
                <Loader2 size={14} className="spin-icon" aria-hidden="true" />
              ) : (
                <Trash2 size={14} aria-hidden="true" />
              )}
              {clearPreviewLoading ? 'Calculating impact…' : 'Review & Clear Selected…'}
            </button>
          </div>
        </div>
      </section>
      )}

      {/* ================================================================
          DIALOG 1: FINAL CLEAR DATA CONFIRMATION
         ================================================================ */}
      {clearPreview && (
        <Dialog
          title={clearPreview.clearAll ? 'Confirm Clear Everything?' : 'Confirm Selective Clear?'}
          close={() => !clearingExecuting && setClearPreview(null)}
        >
          <div className="dialog-body">
            <p>
              Review the exact items below that will be permanently removed from the SQLite database. This action cannot
              be undone.
            </p>
            <ul className="pref-preview-list">
              {clearPreview.items.map((item) => (
                <li key={item.category} className="pref-preview-item">
                  <div className="pref-preview-head">
                    <strong>{item.label}</strong>
                    <span className="mono pref-preview-count">
                      {thousands(item.count)} {item.unit}
                    </span>
                  </div>
                  <p className="pref-preview-filter">{item.filterSummary}</p>
                  {item.note && <small className="pref-preview-note">{item.note}</small>}
                </li>
              ))}
            </ul>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={clearingExecuting}
                onClick={() => setClearPreview(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={clearingExecuting}
                onClick={() => void executeConfirmedClear()}
              >
                {clearingExecuting ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : (
                  <Trash2 size={14} aria-hidden="true" />
                )}
                {clearingExecuting ? 'Clearing…' : 'Permanently Clear Selected'}
              </button>
            </div>
          </div>
        </Dialog>
      )}

      {/* ================================================================
          DIALOG 2: ADVANCED RESTORE INTERACTIVE WIZARD
         ================================================================ */}
      {wizardInspection && currentWizardSection && (
        <Dialog
          title={`Restore Review - ${currentWizardSection.label}`}
          className="pref-restore-dialog"
          close={() => {
            if (!restoreBusy) {
              setWizardRestoreId(null)
              setWizardInspection(null)
            }
          }}
        >
          <div className="dialog-body">
            <div className="pref-wizard-progress">
              <span>
                Section {wizardSectionIdx + 1} of {interactiveSections.length}
              </span>
              {currentWizardSection.status === 'conflicts' && (
                <span className="mono">
                  Conflict {wizardConflictIdx + 1} / {currentWizardSection.conflicts.length}
                </span>
              )}
            </div>

            {currentWizardSection.status === 'merge_choice_needed' && (
              <>
                <div className="pref-merge-banner">
                  <CheckCircle2 size={16} aria-hidden="true" />
                  <div>
                    <strong>No direct conflicts found in {currentWizardSection.label}</strong>
                    <p>
                      {currentWizardSection.mergeHint ||
                        `Current server has ${thousands(currentWizardSection.onlyOnServer)} unique item(s) and the backup adds ${thousands(currentWizardSection.newFromBackup)} new item(s). Choose how to combine them:`}
                    </p>
                  </div>
                </div>

                <div className="pref-merge-stats">
                  <div>
                    <span>Current Server</span>
                    <strong className="mono">{thousands(currentWizardSection.serverCount)}</strong>
                  </div>
                  <div>
                    <span>Uploaded Backup</span>
                    <strong className="mono">{thousands(currentWizardSection.backupCount)}</strong>
                  </div>
                  <div>
                    <span>New from Backup</span>
                    <strong className="mono">+{thousands(currentWizardSection.newFromBackup)}</strong>
                  </div>
                </div>

                <div className="pref-merge-actions">
                  <button
                    type="button"
                    className="primary-button"
                    disabled={restoreBusy}
                    onClick={() => void handleMergeChoice('merge')}
                  >
                    {restoreBusy && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    Merge Both (Recommended)
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={restoreBusy}
                    onClick={() => void handleMergeChoice('server')}
                  >
                    Keep Current Server Only
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={restoreBusy}
                    onClick={() => void handleMergeChoice('backup')}
                  >
                    Replace with Backup Only
                  </button>
                </div>
              </>
            )}

            {currentWizardSection.status === 'conflicts' && currentConflict && (
              <>
                <div className="pref-conflict-header">
                  <strong>{currentConflict.title}</strong>
                  <span>{currentConflict.subtitle}</span>
                  <p className="pref-conflict-reason">
                    <AlertTriangle size={13} aria-hidden="true" />
                    {currentConflict.reason}
                  </p>
                </div>

                <div className="pref-conflict-compare">
                  <div className="pref-compare-col">
                    <span className="pref-compare-label">Current Server</span>
                    <p>{currentConflict.serverSummary}</p>
                  </div>
                  <div className="pref-compare-col pref-compare-col-backup">
                    <span className="pref-compare-label">Uploaded Backup</span>
                    <p>{currentConflict.backupSummary}</p>
                  </div>
                </div>

                {currentWizardSection.conflicts.length > 1 && (
                  <label className="pref-inline-checkbox pref-apply-all-box">
                    <input
                      type="checkbox"
                      checked={applyToRemainingInSection}
                      onChange={(e) => setApplyToRemainingInSection(e.target.checked)}
                    />
                    <span>
                      Apply my choice to all {currentWizardSection.conflicts.length - wizardConflictIdx} remaining
                      conflicts in <strong>{currentWizardSection.label}</strong>
                    </span>
                  </label>
                )}

                <div className="dialog-actions">
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={restoreBusy}
                    onClick={() => void handleConflictChoice('server')}
                  >
                    Keep Current Server
                  </button>
                  <button
                    type="button"
                    className="primary-button"
                    disabled={restoreBusy}
                    onClick={() => void handleConflictChoice('backup')}
                  >
                    {restoreBusy && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    Use Uploaded Backup
                  </button>
                </div>
              </>
            )}
          </div>
        </Dialog>
      )}

      {/* ================================================================
          DIALOG 3: RESTORE COMPLETE SUMMARY REPORT
         ================================================================ */}
      {restoreReport && (
        <Dialog title="Restore Summary Report" close={() => setRestoreReport(null)}>
          <div className="dialog-body pref-restore-summary-body">
            <div className="pref-merge-banner">
              <CheckCircle2 size={16} aria-hidden="true" />
              <div>
                <strong>Restore completed ({restoreReport.mode === 'simple' ? 'Simple' : 'Advanced'} mode)</strong>
                <p>All changes have been persisted to SQLite.</p>
              </div>
            </div>
            <div className="pref-summary-box">
              <ul className="pref-summary-list">
                {restoreReport.summary.map((line, idx) => (
                  <li key={idx}>
                    <Check size={13} aria-hidden="true" />
                    <span>{line}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div className="dialog-actions">
              <button type="button" className="primary-button" onClick={() => setRestoreReport(null)}>
                Done
              </button>
            </div>
          </div>
        </Dialog>
      )}
    </div>
  )
}
