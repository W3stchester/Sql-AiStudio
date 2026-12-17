import { useEffect, useRef, useState, type CSSProperties, type FormEvent } from 'react'
import { AlertCircle, AlertTriangle, Bell, Loader2, Mail, Plug, Plus, Send, Trash2, X } from 'lucide-react'
import { sameStringList } from '../lib/format'
import { apiRequest } from '../lib/modelLab'
import { adminHeaders, isAdminAuthError } from '../lib/storage'
import { toast } from '../lib/toastStore'
import type { NotificationsSection, TelemetrySourceOption, TelegramRecipient } from '../types'
import AdminAccess from './AdminAccess'
import ChoiceMenu from './ChoiceMenu'
import Dialog from './Dialog'
import RecipientMultiSelect, { type RecipientOption } from './RecipientMultiSelect'
import { NotificationSkeleton } from './Skeleton'

type Channel = 'email' | 'telegram'

const NOTIF_SUBTABS: Array<{ id: NotificationsSection; label: string; icon: typeof Bell }> = [
  { id: 'notifications', label: 'Notification', icon: Bell },
  { id: 'connections', label: 'External Connections', icon: Plug },
]

interface Email {
  enabled: boolean
  alert_enabled: boolean
  alert_recipients: string[] | null
  alert_min_risk?: number
  alert_sources?: string[] | null
  configured: boolean
  host: string
  port: number
  tls: string
  username: string
  sender: string
  recipient: string
  recipients: string[]
  has_secret: boolean
}

interface Telegram {
  enabled: boolean
  alert_enabled: boolean
  alert_recipients: string[] | null
  alert_min_risk?: number
  alert_sources?: string[] | null
  configured: boolean
  chat_id: string
  chat_ids: string[]
  recipients: TelegramRecipient[]
  has_secret: boolean
}

type Config =
  | { available: false }
  | {
      available: true
      alert_min_risk?: number
      email: Email
      telegram: Telegram
      export_recipients?: { email: string[] | null; telegram: string[] | null }
    }

let cachedConfig: Config | undefined
let cachedSources: TelemetrySourceOption[] | undefined

const DEFAULT_FALLBACK_SOURCES: TelemetrySourceOption[] = [
  { id: 'query_scan', label: 'Query Scan', sublabel: 'Manual & API query scans', kind: 'query_scan', count: 0 },
]

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const CHAT_ID_RE = /^-?[1-9][0-9]{0,15}$/

const PREREQ_ERROR: Record<Channel, string> = {
  email: 'Enter the required SMTP details and at least one recipient, then click Save first before enabling Email.',
  telegram: 'Enter the bot token and at least one named Telegram recipient, then click Save first before enabling Telegram.',
}


const ALERT_MIN_RISK_BOUND = 50
const ALERT_MAX_RISK_BOUND = 100

function clampAlertRisk(value: number): number {
  if (!Number.isFinite(value)) return ALERT_MIN_RISK_BOUND
  return Math.max(ALERT_MIN_RISK_BOUND, Math.min(ALERT_MAX_RISK_BOUND, Math.round(value)))
}

function sameTelegramList(a: readonly TelegramRecipient[], b: readonly TelegramRecipient[]): boolean {
  if (a.length !== b.length) return false
  return a.every((item, idx) => item.chat_id === b[idx].chat_id && item.name === b[idx].name)
}

function buildSourceOptions(
  available: TelemetrySourceOption[],
  selected: string[] | null | undefined,
): RecipientOption[] {
  const map = new Map<string, RecipientOption>()
  const baseList = available.length > 0 ? available : DEFAULT_FALLBACK_SOURCES
  for (const s of baseList) {
    map.set(s.id, { id: s.id, label: s.label, ...(s.sublabel ? { sublabel: s.sublabel } : {}) })
  }
  if (Array.isArray(selected)) {
    for (const id of selected) {
      if (!map.has(id)) {
        map.set(id, {
          id,
          label: id === 'query_scan' ? 'Query Scan' : id.replace(/^log:/, '').replace(/^log_name:/, ''),
          ...(id.startsWith('log:') ? { sublabel: id.slice(4) } : {}),
        })
      }
    }
  }
  return Array.from(map.values())
}

export default function NotificationSettings({
  preloading = false,
  activeSection = 'notifications',
  onSelectSection,
}: {
  preloading?: boolean
  activeSection?: NotificationsSection
  onSelectSection?: (section: NotificationsSection) => void
}) {
  const [config, setConfig] = useState<Config | undefined>(() => cachedConfig)
  const [needsAdmin, setNeedsAdmin] = useState(false)
  const [loadFailed, setLoadFailed] = useState('')
  const [pending, setPending] = useState<Record<string, boolean>>({})
  const [connectionError, setConnectionError] = useState<{ email: string; telegram: string }>({
    email: '',
    telegram: '',
  })

  function setBusy(key: string, active: boolean) {
    setPending((prev) => {
      if (!!prev[key] === active) return prev
      const next = { ...prev }
      if (active) next[key] = true
      else delete next[key]
      return next
    })
  }

  // Controlled Email form state (for dirty-tracked Save button)
  const [emailHost, setEmailHost] = useState(() => (cachedConfig?.available ? cachedConfig.email.host : ''))
  const [emailPort, setEmailPort] = useState(() => (cachedConfig?.available ? String(cachedConfig.email.port) : '587'))
  const [tls, setTls] = useState(() => (cachedConfig?.available ? cachedConfig.email.tls : 'starttls'))
  const [emailUsername, setEmailUsername] = useState(() => (cachedConfig?.available ? cachedConfig.email.username : ''))
  const [emailPassword, setEmailPassword] = useState('')
  const [emailSender, setEmailSender] = useState(() => (cachedConfig?.available ? cachedConfig.email.sender : ''))
  const [emailRecipients, setEmailRecipients] = useState<string[]>(() =>
    cachedConfig?.available ? cachedConfig.email.recipients ?? [] : [],
  )
  const [emailDraft, setEmailDraft] = useState('')

  // Controlled Telegram form state (for dirty-tracked Save button)
  const [telegramToken, setTelegramToken] = useState('')
  const [telegramRecipients, setTelegramRecipients] = useState<TelegramRecipient[]>(() =>
    cachedConfig?.available ? cachedConfig.telegram.recipients ?? [] : [],
  )
  const [telegramNameDraft, setTelegramNameDraft] = useState('')
  const [telegramIdDraft, setTelegramIdDraft] = useState('')

  // Per-channel minimum risk score thresholds (50%-100%) for triggering alerts
  const [emailAlertMinRisk, setEmailAlertMinRisk] = useState<number>(() =>
    cachedConfig?.available
      ? clampAlertRisk(cachedConfig.email.alert_min_risk ?? cachedConfig.alert_min_risk ?? ALERT_MIN_RISK_BOUND)
      : ALERT_MIN_RISK_BOUND,
  )
  const [telegramAlertMinRisk, setTelegramAlertMinRisk] = useState<number>(() =>
    cachedConfig?.available
      ? clampAlertRisk(cachedConfig.telegram.alert_min_risk ?? cachedConfig.alert_min_risk ?? ALERT_MIN_RISK_BOUND)
      : ALERT_MIN_RISK_BOUND,
  )
  const [emailRiskInputText, setEmailRiskInputText] = useState<string>(() =>
    String(
      cachedConfig?.available
        ? clampAlertRisk(cachedConfig.email.alert_min_risk ?? cachedConfig.alert_min_risk ?? ALERT_MIN_RISK_BOUND)
        : ALERT_MIN_RISK_BOUND,
    ),
  )
  const [telegramRiskInputText, setTelegramRiskInputText] = useState<string>(() =>
    String(
      cachedConfig?.available
        ? clampAlertRisk(cachedConfig.telegram.alert_min_risk ?? cachedConfig.alert_min_risk ?? ALERT_MIN_RISK_BOUND)
        : ALERT_MIN_RISK_BOUND,
    ),
  )
  const [availableSources, setAvailableSources] = useState<TelemetrySourceOption[]>(
    () => cachedSources ?? DEFAULT_FALLBACK_SOURCES,
  )

  // Confirmation dialog state before removing a recipient chip
  const [pendingRemoveRecipient, setPendingRemoveRecipient] = useState<{
    channel: Channel
    value: string
    label: string
  } | null>(null)

  // Serialize/coalesce rapid multi-select clicks so the dropdown stays open and every toggle sticks
  const alertRecInFlight = useRef<Record<Channel, boolean>>({ email: false, telegram: false })
  const alertRecQueued = useRef<Record<Channel, { hasValue: boolean; value: string[] | null }>>({
    email: { hasValue: false, value: null },
    telegram: { hasValue: false, value: null },
  })
  const alertSrcInFlight = useRef<Record<Channel, boolean>>({ email: false, telegram: false })
  const alertSrcQueued = useRef<Record<Channel, { hasValue: boolean; value: string[] | null }>>({
    email: { hasValue: false, value: null },
    telegram: { hasValue: false, value: null },
  })

  function syncFromConfig(next: Config, resetSecrets: Channel | 'all' = 'all') {
    cachedConfig = next
    setConfig(next)
    if (next.available) {
      const fallbackRisk = typeof next.alert_min_risk === 'number' ? next.alert_min_risk : ALERT_MIN_RISK_BOUND
      const emailRisk = clampAlertRisk(
        typeof next.email.alert_min_risk === 'number' ? next.email.alert_min_risk : fallbackRisk,
      )
      const tgRisk = clampAlertRisk(
        typeof next.telegram.alert_min_risk === 'number' ? next.telegram.alert_min_risk : fallbackRisk,
      )
      setEmailAlertMinRisk(emailRisk)
      setTelegramAlertMinRisk(tgRisk)
      setEmailRiskInputText(String(emailRisk))
      setTelegramRiskInputText(String(tgRisk))
      setEmailHost(next.email.host)
      setEmailPort(String(next.email.port))
      setTls(next.email.tls)
      setEmailUsername(next.email.username)
      setEmailSender(next.email.sender)
      setEmailRecipients(next.email.recipients ?? (next.email.recipient ? [next.email.recipient] : []))
      setTelegramRecipients(
        next.telegram.recipients ??
          (next.telegram.chat_ids ?? (next.telegram.chat_id ? [next.telegram.chat_id] : [])).map((id) => ({
            chat_id: id,
            name: `User ${id}`,
          })),
      )
      if (resetSecrets === 'all' || resetSecrets === 'email') setEmailPassword('')
      if (resetSecrets === 'all' || resetSecrets === 'telegram') setTelegramToken('')
    }
  }

  async function loadSources(signal?: AbortSignal) {
    try {
      const scopeRes = await apiRequest<{ sources?: TelemetrySourceOption[] }>('/api/preferences/telemetry-scope', {
        headers: adminHeaders(),
        signal,
      })
      if (signal?.aborted) return
      if (Array.isArray(scopeRes?.sources) && scopeRes.sources.length > 0) {
        cachedSources = scopeRes.sources
        setAvailableSources(scopeRes.sources)
        return
      }
    } catch {
      if (signal?.aborted) return
    }
    try {
      const telRes = await apiRequest<{ sources?: TelemetrySourceOption[] }>('/api/telemetry-sources', {
        headers: adminHeaders(),
        signal,
      })
      if (signal?.aborted) return
      if (Array.isArray(telRes?.sources) && telRes.sources.length > 0) {
        cachedSources = telRes.sources
        setAvailableSources(telRes.sources)
      }
    } catch {
      // Keep fallback sources if telemetry sources endpoint is unavailable
    }
  }

  async function load(signal?: AbortSignal) {
    setLoadFailed('')
    setNeedsAdmin(false)
    setBusy('load', true)
    try {
      const [response] = await Promise.all([
        apiRequest<Config>('/api/notifications', { headers: adminHeaders(), signal }),
        loadSources(signal),
      ])
      syncFromConfig(response)
    } catch (failure) {
      if (signal?.aborted) return
      const msg = failure instanceof Error ? failure.message : 'Settings could not be loaded.'
      setLoadFailed(msg)
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error('Could not load connections', msg)
    } finally {
      if (!signal?.aborted) setBusy('load', false)
    }
  }

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [])

  function addEmailRecipient() {
    const clean = emailDraft.trim()
    if (!clean) return
    if (!EMAIL_RE.test(clean)) {
      toast.error('Invalid email address', `Please enter a valid recipient email (got "${clean}").`)
      return
    }
    if (emailRecipients.some((r) => r.toLowerCase() === clean.toLowerCase())) {
      toast.info('Already added', `${clean} is already in the Email recipient list.`)
      setEmailDraft('')
      return
    }
    if (emailRecipients.length >= 25) {
      toast.error('Recipient limit reached', 'You can add up to 25 email recipients.')
      return
    }
    setEmailRecipients((prev) => [...prev, clean])
    setEmailDraft('')
  }

  function removeEmailRecipient(address: string) {
    setEmailRecipients((prev) => prev.filter((item) => item.toLowerCase() !== address.toLowerCase()))
  }

  function addTelegramRecipient() {
    const cleanName = telegramNameDraft.trim()
    const cleanId = telegramIdDraft.trim()
    if (!cleanName && !cleanId) return
    if (!cleanName) {
      toast.error('Display name required', 'Enter a display name alongside the numeric Telegram user ID.')
      return
    }
    if (!cleanId || !CHAT_ID_RE.test(cleanId)) {
      toast.error('Invalid Telegram ID', `Enter a valid numeric Telegram ID (got "${cleanId || 'empty'}").`)
      return
    }
    if (telegramRecipients.some((r) => r.chat_id === cleanId)) {
      toast.info('Already added', `Telegram ID ${cleanId} is already in the recipient list.`)
      setTelegramNameDraft('')
      setTelegramIdDraft('')
      return
    }
    if (telegramRecipients.length >= 25) {
      toast.error('Recipient limit reached', 'You can add up to 25 Telegram recipients.')
      return
    }
    setTelegramRecipients((prev) => [...prev, { chat_id: cleanId, name: cleanName }])
    setTelegramNameDraft('')
    setTelegramIdDraft('')
  }

  function removeTelegramRecipient(chatId: string) {
    setTelegramRecipients((prev) => prev.filter((item) => item.chat_id !== chatId))
  }

  async function toggleConnection(channel: Channel, nextEnabled: boolean) {
    const key = channel + 'toggle'
    if (!config?.available || pending[key] || pending[channel + 'save']) return
    const label = channel === 'email' ? 'Email' : 'Telegram'

    if (nextEnabled && !config[channel].configured) {
      const message = PREREQ_ERROR[channel]
      setConnectionError((prev) => ({ ...prev, [channel]: message }))
      toast.error(`Cannot enable ${label}`, message)
      return
    }

    setConnectionError((prev) => ({ ...prev, [channel]: '' }))
    setBusy(key, true)
    try {
      const updated = await apiRequest<Config>(`/api/notifications/${channel}/connection`, {
        method: 'PUT',
        headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: nextEnabled }),
      })
      syncFromConfig(updated)
      setNeedsAdmin(false)
      toast.success(
        `${label} connection ${nextEnabled ? 'enabled' : 'disabled'}`,
        nextEnabled
          ? `${label} is now available for alert notifications, exports, and backups.`
          : `${label} has been disconnected across alerts, exports, and backups.`,
      )
    } catch (failure) {
      const msg = failure instanceof Error ? failure.message : `Could not update ${label} connection.`
      const isForbidden = isAdminAuthError(msg)
      if (isForbidden) setNeedsAdmin(true)
      setConnectionError((prev) => ({ ...prev, [channel]: msg }))
      toast.error(isForbidden ? `Permission denied (${label})` : `Cannot update ${label}`, msg)
    } finally {
      setBusy(key, false)
    }
  }

  async function toggleAlertNotification(channel: Channel) {
    const key = channel + 'alert'
    if (!config?.available || pending[key] || pending[channel + 'toggle']) return
    if (!config[channel].enabled) return
    const label = channel === 'email' ? 'Email' : 'Telegram'
    const nextAlert = !config[channel].alert_enabled

    setBusy(key, true)
    try {
      const updated = await apiRequest<Config>(`/api/notifications/${channel}/alerts`, {
        method: 'PUT',
        headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ alert_enabled: nextAlert }),
      })
      syncFromConfig(updated)
      setNeedsAdmin(false)
      toast.success(
        `${label} notifications ${nextAlert ? 'enabled' : 'paused'}`,
        nextAlert
          ? `Suspicious detections will trigger real-time ${label} alerts.`
          : `Real-time ${label} alerts are paused. ${label} remains connected for exports & backups.`,
      )
    } catch (failure) {
      const msg = failure instanceof Error ? failure.message : `Could not update ${label} notifications.`
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error(`Failed to update ${label} notifications`, msg)
    } finally {
      setBusy(key, false)
    }
  }

  async function updateAlertRecipients(channel: Channel, nextRecipients: string[] | null) {
    if (!config?.available) return
    const key = channel + 'alertrec'
    const label = channel === 'email' ? 'Email' : 'Telegram'

    // Optimistically reflect selection immediately so multi-clicks feel instant & never close the menu
    setConfig((prev) => {
      if (!prev?.available) return prev
      const nextCfg: Config = {
        ...prev,
        [channel]: { ...prev[channel], alert_recipients: nextRecipients },
      }
      cachedConfig = nextCfg
      return nextCfg
    })

    alertRecQueued.current[channel] = { hasValue: true, value: nextRecipients }
    if (alertRecInFlight.current[channel]) return

    alertRecInFlight.current[channel] = true
    setBusy(key, true)
    try {
      while (alertRecQueued.current[channel].hasValue) {
        const toSend = alertRecQueued.current[channel].value
        alertRecQueued.current[channel] = { hasValue: false, value: null }
        const updated = await apiRequest<Config>(`/api/notifications/${channel}/alerts`, {
          method: 'PUT',
          headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
          body: JSON.stringify({ alert_recipients: toSend }),
        })
        if (!alertRecQueued.current[channel].hasValue) {
          syncFromConfig(updated)
        }
        setNeedsAdmin(false)
      }
    } catch (failure) {
      alertRecQueued.current[channel] = { hasValue: false, value: null }
      const msg = failure instanceof Error ? failure.message : `Could not update ${label} alert recipients.`
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error(`Failed to update ${label} recipients`, msg)
      void load()
    } finally {
      alertRecInFlight.current[channel] = false
      setBusy(key, false)
    }
  }

  async function updateAlertSources(channel: Channel, nextSources: string[] | null) {
    if (!config?.available) return
    const key = channel + 'alertsrc'
    const label = channel === 'email' ? 'Email' : 'Telegram'

    setConfig((prev) => {
      if (!prev?.available) return prev
      const nextCfg: Config = {
        ...prev,
        [channel]: { ...prev[channel], alert_sources: nextSources },
      }
      cachedConfig = nextCfg
      return nextCfg
    })

    alertSrcQueued.current[channel] = { hasValue: true, value: nextSources }
    if (alertSrcInFlight.current[channel]) return

    alertSrcInFlight.current[channel] = true
    setBusy(key, true)
    try {
      while (alertSrcQueued.current[channel].hasValue) {
        const toSend = alertSrcQueued.current[channel].value
        alertSrcQueued.current[channel] = { hasValue: false, value: null }
        const updated = await apiRequest<Config>(`/api/notifications/${channel}/alerts`, {
          method: 'PUT',
          headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
          body: JSON.stringify({ alert_sources: toSend }),
        })
        if (!alertSrcQueued.current[channel].hasValue) {
          syncFromConfig(updated)
        }
        setNeedsAdmin(false)
      }
    } catch (failure) {
      alertSrcQueued.current[channel] = { hasValue: false, value: null }
      const msg = failure instanceof Error ? failure.message : `Could not update ${label} event sources.`
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error(`Failed to update ${label} sources`, msg)
      void load()
    } finally {
      alertSrcInFlight.current[channel] = false
      setBusy(key, false)
    }
  }

  async function saveChannelAlertThreshold(channel: Channel, event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const key = channel + 'threshold'
    if (!config?.available || pending[key] || !config[channel].enabled) return
    const rawText = channel === 'email' ? emailRiskInputText : telegramRiskInputText
    const rawNum = Number(rawText)
    const fallbackNum = channel === 'email' ? emailAlertMinRisk : telegramAlertMinRisk
    const clamped = clampAlertRisk(rawText.trim() !== '' && Number.isFinite(rawNum) ? rawNum : fallbackNum)
    if (channel === 'email') {
      setEmailAlertMinRisk(clamped)
      setEmailRiskInputText(String(clamped))
    } else {
      setTelegramAlertMinRisk(clamped)
      setTelegramRiskInputText(String(clamped))
    }
    const label = channel === 'email' ? 'Email' : 'Telegram'
    setBusy(key, true)
    try {
      const updated = await apiRequest<Config>(`/api/notifications/${channel}/alerts`, {
        method: 'PUT',
        headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ alert_min_risk: clamped }),
      })
      syncFromConfig(updated)
      setNeedsAdmin(false)
      toast.success(
        `${label} alert threshold updated`,
        `${label} alerts will trigger when risk score ≥ ${clamped}%.`,
      )
    } catch (failure) {
      const msg = failure instanceof Error ? failure.message : `Could not update ${label} alert risk threshold.`
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error(`Failed to update ${label} threshold`, msg)
    } finally {
      setBusy(key, false)
    }
  }

  async function perform(channel: Channel, action: 'save' | 'test', event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault()
    const key = channel + action
    if (!config?.available || pending[key]) return
    setBusy(key, true)
    const label = channel === 'email' ? 'Email' : 'Telegram'
    try {
      if (event) {
        const currentEnabled = config[channel].enabled
        let body: Record<string, unknown>

        if (channel === 'email') {
          const finalEmails = [...emailRecipients]
          const pending = emailDraft.trim()
          if (pending) {
            if (!EMAIL_RE.test(pending)) {
              throw new Error(`Invalid recipient email address: ${pending}`)
            }
            if (!finalEmails.some((r) => r.toLowerCase() === pending.toLowerCase())) {
              finalEmails.push(pending)
            }
          }
          body = {
            host: emailHost.trim(),
            port: Number(emailPort) || 587,
            username: emailUsername.trim(),
            password: emailPassword,
            sender: emailSender.trim(),
            enabled: currentEnabled,
            alert_enabled: config.email.alert_enabled,
            tls,
            recipients: finalEmails,
          }
        } else {
          const finalTg = [...telegramRecipients]
          const pendingId = telegramIdDraft.trim()
          const pendingName = telegramNameDraft.trim()
          if (pendingId || pendingName) {
            if (!pendingName) throw new Error('Enter a display name for the Telegram recipient.')
            if (!CHAT_ID_RE.test(pendingId)) throw new Error(`Enter a valid numeric Telegram ID (got "${pendingId}").`)
            if (!finalTg.some((r) => r.chat_id === pendingId)) {
              finalTg.push({ chat_id: pendingId, name: pendingName })
            }
          }
          body = {
            token: telegramToken.trim(),
            enabled: currentEnabled,
            alert_enabled: config.telegram.alert_enabled,
            recipients: finalTg,
          }
        }

        const updated = await apiRequest<Config>('/api/notifications/' + channel, {
          method: 'PUT',
          headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        })
        syncFromConfig(updated, channel)
        if (channel === 'email') setEmailDraft('')
        else {
          setTelegramNameDraft('')
          setTelegramIdDraft('')
        }
        setConnectionError((prev) => ({ ...prev, [channel]: '' }))
        setNeedsAdmin(false)
        if (updated.available) {
          const ch = updated[channel]
          toast.success(
            `${label} credentials saved`,
            ch.enabled
              ? `${label} connection is active and ready.`
              : ch.configured
                ? `Credentials stored. You can now turn on the ${label} connection switch.`
                : `Saved partial ${label} settings. Complete all required fields before enabling.`,
          )
        }
      } else {
        await apiRequest('/api/notifications/' + channel + '/test', { method: 'POST', headers: adminHeaders() })
        toast.success(
          `${label} test alert sent`,
          `Delivered a test message to your saved ${channel === 'email' ? 'Email recipients' : 'Telegram recipients'}.`,
        )
      }
    } catch (failure) {
      const msg = failure instanceof Error ? failure.message : `The ${label} connection could not be updated.`
      const isForbidden = isAdminAuthError(msg)
      if (isForbidden) setNeedsAdmin(true)
      toast.error(
        isForbidden
          ? `Permission denied (${label})`
          : action === 'save'
            ? `Failed to save ${label}`
            : `${label} test failed`,
        msg,
      )
    } finally {
      setBusy(key, false)
    }
  }

  const savedEmailRecipients = config?.available
    ? (config.email.recipients ?? (config.email.recipient ? [config.email.recipient] : []))
    : []
  const savedTelegramRecipients = config?.available ? (config.telegram.recipients ?? []) : []

  const emailDirty = Boolean(
    config?.available &&
      (emailHost.trim() !== config.email.host ||
        emailPort.trim() !== String(config.email.port) ||
        tls !== config.email.tls ||
        emailUsername.trim() !== config.email.username ||
        emailPassword.length > 0 ||
        emailSender.trim() !== config.email.sender ||
        emailDraft.trim().length > 0 ||
        !sameStringList(emailRecipients, savedEmailRecipients)),
  )

  const telegramDirty = Boolean(
    config?.available &&
      (telegramToken.trim().length > 0 ||
        telegramNameDraft.trim().length > 0 ||
        telegramIdDraft.trim().length > 0 ||
        !sameTelegramList(telegramRecipients, savedTelegramRecipients)),
  )

  const savedEmailAlertMinRisk = config?.available
    ? clampAlertRisk(config.email.alert_min_risk ?? config.alert_min_risk ?? ALERT_MIN_RISK_BOUND)
    : ALERT_MIN_RISK_BOUND
  const savedTelegramAlertMinRisk = config?.available
    ? clampAlertRisk(config.telegram.alert_min_risk ?? config.alert_min_risk ?? ALERT_MIN_RISK_BOUND)
    : ALERT_MIN_RISK_BOUND
  const emailThresholdDirty = Boolean(config?.available && clampAlertRisk(emailAlertMinRisk) !== savedEmailAlertMinRisk)
  const telegramThresholdDirty = Boolean(
    config?.available && clampAlertRisk(telegramAlertMinRisk) !== savedTelegramAlertMinRisk,
  )

  return (
    <section className="page-section" aria-label="Alerts and external connections">
      <div className="page-stack pref-hub">
        <div className="pref-subtabs" role="tablist" aria-label="Alerts & Channels sections">
          {NOTIF_SUBTABS.map(({ id, label, icon: Icon }) => {
            const active = activeSection === id
            return (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={active}
                className="pref-subtab"
                data-active={active}
                onClick={() => onSelectSection?.(id)}
              >
                <Icon size={15} aria-hidden="true" />
                <span>{label}</span>
              </button>
            )
          })}
        </div>

        {needsAdmin && <AdminAccess onConnect={() => { void load() }} />}

        {preloading ? (
          <NotificationSkeleton />
        ) : !config?.available ? (
          <div>
            {config?.available === false && (
              <div className="panel extra-panel">
                <p className="lab-note">
                  Email and Telegram connections require a running SQL-Sniffer server. Open this page on that server to configure credentials.
                </p>
              </div>
            )}
            {!config && !loadFailed && <NotificationSkeleton />}
            {loadFailed && !needsAdmin && (
              <div className="panel extra-panel empty-state-box" style={{ paddingBlock: 32 }}>
                <p>{loadFailed}</p>
                <button type="button" className="secondary-button" disabled={!!pending.load} onClick={() => void load()}>
                  {pending.load && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                  {pending.load ? 'Retrying…' : 'Retry'}
                </button>
              </div>
            )}
          </div>
        ) : activeSection === 'notifications' ? (
          <section className="pref-section-block" aria-labelledby="notif-section-heading">
            <div className="pref-section-banner">
              <div>
                <span className="pref-section-kicker">Real-Time Alerting</span>
                <h2 id="notif-section-heading">Notification</h2>
                <p>
                  Configure independent alert rules, recipients, event sources, and minimum risk thresholds for each active channel.
                </p>
              </div>
              <Bell size={18} aria-hidden="true" />
            </div>

            <div className="channel-grid" role="group" aria-label="Per-channel alert notification rules">
              {(['email', 'telegram'] as const).map((channel) => {
                const isEmail = channel === 'email'
                const label = isEmail ? 'Email' : 'Telegram'
                const chCfg = config[channel]
                const connected = chCfg.enabled
                const alertActive = connected && chCfg.alert_enabled
                const savedMinRisk = isEmail ? savedEmailAlertMinRisk : savedTelegramAlertMinRisk
                const draftMinRisk = clampAlertRisk(isEmail ? emailAlertMinRisk : telegramAlertMinRisk)
                const riskInputText = isEmail ? emailRiskInputText : telegramRiskInputText
                const setDraftMinRisk = isEmail ? setEmailAlertMinRisk : setTelegramAlertMinRisk
                const setRiskInputText = isEmail ? setEmailRiskInputText : setTelegramRiskInputText
                const thresholdDirty = isEmail ? emailThresholdDirty : telegramThresholdDirty
                const riskPct =
                  ((draftMinRisk - ALERT_MIN_RISK_BOUND) / (ALERT_MAX_RISK_BOUND - ALERT_MIN_RISK_BOUND)) * 100
                const channelState = !connected ? 'disabled' : alertActive ? 'active' : 'paused'
                const recipientOptions: RecipientOption[] = isEmail
                  ? config.email.recipients.map((addr) => ({ id: addr, label: addr }))
                  : config.telegram.recipients.map((r) => ({ id: r.chat_id, label: r.name, sublabel: r.chat_id }))
                const sourceOptions = buildSourceOptions(availableSources, chCfg.alert_sources)
                const sourceSummary =
                  chCfg.alert_sources === null || chCfg.alert_sources === undefined
                    ? 'All sources'
                    : chCfg.alert_sources.length === 0
                      ? '0 sources'
                      : `${chCfg.alert_sources.length} source${chCfg.alert_sources.length === 1 ? '' : 's'}`

                return (
                  <article
                    key={channel}
                    className="channel-card"
                    data-active={alertActive}
                    data-connected={connected}
                    aria-labelledby={`alert-card-${channel}-heading`}
                  >
                    <div className="channel-card-head">
                      <div className="channel-title-group">
                        <span className="channel-icon-box" data-enabled={alertActive}>
                          {isEmail ? <Mail size={17} aria-hidden="true" /> : <Send size={16} aria-hidden="true" />}
                        </span>
                        <div>
                          <h3 id={`alert-card-${channel}-heading`}>{label} Notifications</h3>
                          <div className="channel-meta">
                            <span className="channel-meta-state" data-enabled={alertActive} data-state={channelState}>
                              {!connected ? 'Disabled' : alertActive ? 'Active' : 'Paused'}
                            </span>
                            <span aria-hidden="true">-</span>
                            <span>{sourceSummary}</span>
                            <span aria-hidden="true">-</span>
                            <span>Min risk {savedMinRisk}%</span>
                          </div>
                        </div>
                      </div>
                      <label
                        className="switch"
                        aria-label={`Enable ${label} alert notifications`}
                        data-disabled={!connected}
                        data-loading={!!pending[channel + 'alert']}
                        title={!connected ? `Enable ${label} in External Connections first` : undefined}
                      >
                        <input
                          type="checkbox"
                          role="switch"
                          aria-busy={!!pending[channel + 'alert']}
                          checked={alertActive}
                          disabled={!connected || !!pending[channel + 'alert'] || !!pending[channel + 'toggle']}
                          onChange={() => void toggleAlertNotification(channel)}
                        />
                        <span className="switch-track">
                          <span className="switch-thumb">
                            {pending[channel + 'alert'] && (
                              <Loader2 size={11} className="spin-icon switch-spinner" aria-hidden="true" />
                            )}
                          </span>
                        </span>
                      </label>
                    </div>

                    <div className="channel-card-body">
                      {!connected && (
                        <div className="notif-channel-locked-note" role="note">
                          <span className="notif-locked-icon" aria-hidden="true">
                            <AlertTriangle size={15} />
                          </span>
                          <p>
                            {label} is not configured or enabled yet. Enable it in{' '}
                            <strong>External Connections</strong> to customize recipients, event sources, and risk
                            threshold.
                          </p>
                          <button
                            type="button"
                            className="notif-locked-action"
                            onClick={() => onSelectSection?.('connections')}
                          >
                            <Plug size={13} aria-hidden="true" />
                            Open External Connections
                          </button>
                        </div>
                      )}

                      <div className="field-row" data-disabled={!connected}>
                        <div className="form-field">
                          <span>Alert recipients</span>
                          <RecipientMultiSelect
                            label={`${label} alert recipients`}
                            variant="recipients"
                            options={recipientOptions}
                            selected={chCfg.alert_recipients}
                            caseInsensitive={isEmail}
                            loading={!!pending[channel + 'alertrec']}
                            disabled={!connected || recipientOptions.length <= 1}
                            onChange={(next) => void updateAlertRecipients(channel, next)}
                          />
                        </div>

                        <div className="form-field">
                          <span>Event sources</span>
                          <RecipientMultiSelect
                            label={`${label} alert sources`}
                            variant="sources"
                            options={sourceOptions}
                            selected={chCfg.alert_sources ?? null}
                            loading={!!pending[channel + 'alertsrc']}
                            disabled={!connected || sourceOptions.length <= 1}
                            onChange={(next) => void updateAlertSources(channel, next)}
                          />
                        </div>
                      </div>

                      <form
                        className="alert-threshold-box channel-threshold-box"
                        data-disabled={!connected}
                        onSubmit={(e) => void saveChannelAlertThreshold(channel, e)}
                      >
                        <div className="alert-threshold-copy">
                          <strong>Minimum risk score</strong>
                          <small>
                            Send {label} alerts only for suspicious detections from {draftMinRisk}% to 100%.
                          </small>
                        </div>
                        <div className="alert-threshold-controls">
                          <input
                            type="range"
                            className="alert-threshold-slider"
                            aria-label={`${label} minimum risk score percentage`}
                            min={ALERT_MIN_RISK_BOUND}
                            max={ALERT_MAX_RISK_BOUND}
                            step={1}
                            disabled={!connected}
                            value={draftMinRisk}
                            style={{ '--risk-pct': `${riskPct}%` } as CSSProperties}
                            onChange={(e) => {
                              const next = clampAlertRisk(
                                Number.isFinite(e.target.valueAsNumber) ? e.target.valueAsNumber : ALERT_MIN_RISK_BOUND,
                              )
                              setDraftMinRisk(next)
                              setRiskInputText(String(next))
                            }}
                          />
                          <label
                            className="alert-threshold-input-wrap"
                            aria-label={`${label} minimum risk score input`}
                          >
                            <input
                              type="number"
                              min={ALERT_MIN_RISK_BOUND}
                              max={ALERT_MAX_RISK_BOUND}
                              step={1}
                              disabled={!connected}
                              value={riskInputText}
                              onChange={(e) => {
                                const raw = e.target.value
                                setRiskInputText(raw)
                                if (raw === '') return
                                const num = Number(raw)
                                if (Number.isFinite(num)) {
                                  const rounded = Math.round(num)
                                  if (rounded >= ALERT_MIN_RISK_BOUND && rounded <= ALERT_MAX_RISK_BOUND) {
                                    setDraftMinRisk(rounded)
                                  }
                                }
                              }}
                              onBlur={() => {
                                const parsed = Number(riskInputText)
                                const next = clampAlertRisk(
                                  riskInputText.trim() !== '' && Number.isFinite(parsed) ? parsed : ALERT_MIN_RISK_BOUND,
                                )
                                setDraftMinRisk(next)
                                setRiskInputText(String(next))
                              }}
                            />
                            <span>%</span>
                          </label>
                          <button
                            type="submit"
                            className="primary-button"
                            disabled={!connected || !thresholdDirty || !!pending[channel + 'threshold']}
                          >
                            {pending[channel + 'threshold'] && (
                              <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                            )}
                            {pending[channel + 'threshold'] ? 'Saving…' : 'Save'}
                          </button>
                        </div>
                      </form>
                    </div>
                  </article>
                )
              })}
            </div>
          </section>
        ) : (
          <section className="pref-section-block" aria-labelledby="conn-section-heading">
            <div className="pref-section-banner">
              <div>
                <span className="pref-section-kicker">Messaging Integrations</span>
                <h2 id="conn-section-heading">External Connections</h2>
                <p>
                  Configure SMTP email credentials and Telegram bot settings used across security alerts, exports, and backups.
                </p>
              </div>
              <Plug size={18} aria-hidden="true" />
            </div>

            <div className="channel-grid">
            <form
              className="channel-card"
              data-active={config.email.enabled}
              onSubmit={(event) => void perform('email', 'save', event)}
            >
              <div className="channel-card-head">
                <div className="channel-title-group">
                  <span className="channel-icon-box" data-enabled={config.email.enabled}>
                    <Mail size={17} aria-hidden="true" />
                  </span>
                  <div>
                    <h3>Email (SMTP)</h3>
                    <div className="channel-meta">
                      <span className="channel-meta-state" data-enabled={config.email.enabled}>
                        {config.email.enabled ? 'Connected' : 'Disabled'}
                      </span>
                      <span aria-hidden="true">-</span>
                      <span>{config.email.recipients.length} {config.email.recipients.length === 1 ? 'recipient' : 'recipients'}</span>
                      <span aria-hidden="true">-</span>
                      <span>{config.email.has_secret ? 'Password stored' : 'Password not set'}</span>
                    </div>
                  </div>
                </div>
                <label
                  className="switch"
                  aria-label="Enable Email connection"
                  data-loading={!!pending.emailtoggle}
                >
                  <input
                    type="checkbox"
                    role="switch"
                    aria-busy={!!pending.emailtoggle}
                    checked={config.email.enabled}
                    disabled={!!pending.emailtoggle || !!pending.emailsave}
                    onChange={(e) => void toggleConnection('email', e.target.checked)}
                  />
                  <span className="switch-track">
                    <span className="switch-thumb">
                      {pending.emailtoggle && <Loader2 size={11} className="spin-icon switch-spinner" aria-hidden="true" />}
                    </span>
                  </span>
                </label>
              </div>

              <div className="channel-card-body">
                {connectionError.email && (
                  <p className="connection-inline-error" role="alert">
                    <AlertCircle size={14} aria-hidden="true" />
                    <span>{connectionError.email}</span>
                  </p>
                )}

                <div className="field-row-3">
                  <label className="form-field">
                    <span>SMTP hostname</span>
                    <input
                      name="host"
                      value={emailHost}
                      onChange={(e) => setEmailHost(e.target.value)}
                      placeholder="smtp.gmail.com"
                    />
                  </label>
                  <label className="form-field">
                    <span>Port</span>
                    <input
                      type="number"
                      name="port"
                      min={1}
                      max={65535}
                      value={emailPort}
                      onChange={(e) => setEmailPort(e.target.value)}
                      required
                    />
                  </label>
                  <div className="form-field">
                    <span>Encryption</span>
                    <ChoiceMenu
                      label="Encryption"
                      value={tls}
                      onChange={setTls}
                      options={[
                        { value: 'starttls', label: 'STARTTLS' },
                        { value: 'tls', label: 'TLS' },
                      ]}
                    />
                  </div>
                </div>

                <div className="field-row">
                  <label className="form-field">
                    <span>SMTP username</span>
                    <input
                      name="smtp_username"
                      value={emailUsername}
                      onChange={(e) => setEmailUsername(e.target.value)}
                      placeholder="alerts@example.com"
                      autoComplete="off"
                      data-lpignore="true"
                      data-1p-ignore="true"
                    />
                  </label>
                  <label className="form-field">
                    <span>App password</span>
                    <input
                      name="smtp_app_password"
                      type="password"
                      value={emailPassword}
                      onChange={(e) => setEmailPassword(e.target.value)}
                      autoComplete="new-password"
                      data-lpignore="true"
                      data-1p-ignore="true"
                      placeholder={config.email.has_secret ? '•••••••• (saved)' : 'Enter app password'}
                    />
                  </label>
                </div>

                <label className="form-field">
                  <span>Sender email</span>
                  <input
                    type="email"
                    name="sender"
                    value={emailSender}
                    onChange={(e) => setEmailSender(e.target.value)}
                    placeholder="alerts@example.com"
                  />
                </label>

                <div className="form-field">
                  <span>Recipient emails</span>
                  <div className="recipient-add-row">
                    <input
                      type="email"
                      value={emailDraft}
                      placeholder="security@example.com"
                      aria-label="New recipient email"
                      onChange={(e) => setEmailDraft(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault()
                          addEmailRecipient()
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="secondary-button recipient-add-btn"
                      onClick={addEmailRecipient}
                      disabled={!emailDraft.trim()}
                    >
                      <Plus size={14} aria-hidden="true" />
                      Add
                    </button>
                  </div>
                  {emailRecipients.length > 0 && (
                    <ul className="recipient-chip-list" aria-label="Configured email recipients">
                      {emailRecipients.map((addr) => (
                        <li className="recipient-chip" key={addr}>
                          <span>{addr}</span>
                          <button
                            type="button"
                            className="recipient-chip-remove"
                            aria-label={`Remove ${addr}`}
                            onClick={() =>
                              setPendingRemoveRecipient({
                                channel: 'email',
                                value: addr,
                                label: addr,
                              })
                            }
                          >
                            <X size={12} aria-hidden="true" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div className="channel-card-foot">
                <div className="channel-foot-actions">
                  <button
                    type="submit"
                    className="primary-button"
                    disabled={!emailDirty || !!pending.emailsave || !!pending.emailtoggle}
                  >
                    {pending.emailsave && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    {pending.emailsave ? 'Saving…' : 'Save email'}
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={!!pending.emailtest || !!pending.emailsave || !config.email.enabled}
                    onClick={() => void perform('email', 'test')}
                  >
                    {pending.emailtest && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    {pending.emailtest ? 'Sending…' : 'Send test'}
                  </button>
                </div>
              </div>
            </form>

            <form
              className="channel-card"
              data-active={config.telegram.enabled}
              onSubmit={(event) => void perform('telegram', 'save', event)}
            >
              <div className="channel-card-head">
                <div className="channel-title-group">
                  <span className="channel-icon-box" data-enabled={config.telegram.enabled}>
                    <Send size={16} aria-hidden="true" />
                  </span>
                  <div>
                    <h3>Telegram Bot</h3>
                    <div className="channel-meta">
                      <span className="channel-meta-state" data-enabled={config.telegram.enabled}>
                        {config.telegram.enabled ? 'Connected' : 'Disabled'}
                      </span>
                      <span aria-hidden="true">-</span>
                      <span>{config.telegram.recipients.length} {config.telegram.recipients.length === 1 ? 'recipient' : 'recipients'}</span>
                      <span aria-hidden="true">-</span>
                      <span>{config.telegram.has_secret ? 'Bot token stored' : 'Token not set'}</span>
                    </div>
                  </div>
                </div>
                <label
                  className="switch"
                  aria-label="Enable Telegram connection"
                  data-loading={!!pending.telegramtoggle}
                >
                  <input
                    type="checkbox"
                    role="switch"
                    aria-busy={!!pending.telegramtoggle}
                    checked={config.telegram.enabled}
                    disabled={!!pending.telegramtoggle || !!pending.telegramsave}
                    onChange={(e) => void toggleConnection('telegram', e.target.checked)}
                  />
                  <span className="switch-track">
                    <span className="switch-thumb">
                      {pending.telegramtoggle && <Loader2 size={11} className="spin-icon switch-spinner" aria-hidden="true" />}
                    </span>
                  </span>
                </label>
              </div>

              <div className="channel-card-body">
                {connectionError.telegram && (
                  <p className="connection-inline-error" role="alert">
                    <AlertCircle size={14} aria-hidden="true" />
                    <span>{connectionError.telegram}</span>
                  </p>
                )}

                <label className="form-field">
                  <span>Bot token</span>
                  <input
                    name="token"
                    type="password"
                    value={telegramToken}
                    onChange={(e) => setTelegramToken(e.target.value)}
                    autoComplete="new-password"
                    placeholder={config.telegram.has_secret ? '•••••••• (saved)' : '123456:ABC-DEF…'}
                  />
                </label>

                <div className="form-field">
                  <span>Telegram recipients (display name &amp; numeric ID)</span>
                  <div className="recipient-add-row recipient-add-row-tg">
                    <input
                      value={telegramNameDraft}
                      maxLength={60}
                      placeholder="Display name (e.g. SOC Lead)"
                      aria-label="Telegram recipient display name"
                      onChange={(e) => setTelegramNameDraft(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault()
                          addTelegramRecipient()
                        }
                      }}
                    />
                    <input
                      value={telegramIdDraft}
                      inputMode="numeric"
                      maxLength={18}
                      placeholder="Numeric ID (e.g. 987654321)"
                      aria-label="Numeric Telegram user ID"
                      onChange={(e) => setTelegramIdDraft(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault()
                          addTelegramRecipient()
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="secondary-button recipient-add-btn"
                      onClick={addTelegramRecipient}
                      disabled={!telegramNameDraft.trim() || !telegramIdDraft.trim()}
                    >
                      <Plus size={14} aria-hidden="true" />
                      Add
                    </button>
                  </div>
                  {telegramRecipients.length > 0 && (
                    <ul className="recipient-chip-list" aria-label="Configured Telegram recipients">
                      {telegramRecipients.map((item) => (
                        <li className="recipient-chip" key={item.chat_id}>
                          <span>
                            <strong>{item.name}</strong>
                            <code className="recipient-chip-sub">{item.chat_id}</code>
                          </span>
                          <button
                            type="button"
                            className="recipient-chip-remove"
                            aria-label={`Remove ${item.name}`}
                            onClick={() =>
                              setPendingRemoveRecipient({
                                channel: 'telegram',
                                value: item.chat_id,
                                label: `${item.name} (${item.chat_id})`,
                              })
                            }
                          >
                            <X size={12} aria-hidden="true" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="setup-steps">
                  <span className="setup-steps-title">Quick setup</span>
                  <ol>
                    <li>Create a bot via <code>@BotFather</code> and copy its HTTP API token.</li>
                    <li>Have each recipient open a private chat with your bot and press <strong>Start</strong>.</li>
                    <li>Add each recipient with a display name and numeric ID, click <strong>Save Telegram</strong>, then turn on the connection switch.</li>
                  </ol>
                </div>
              </div>

              <div className="channel-card-foot">
                <div className="channel-foot-actions">
                  <button
                    type="submit"
                    className="primary-button"
                    disabled={!telegramDirty || !!pending.telegramsave || !!pending.telegramtoggle}
                  >
                    {pending.telegramsave && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    {pending.telegramsave ? 'Saving…' : 'Save Telegram'}
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={!!pending.telegramtest || !!pending.telegramsave || !config.telegram.enabled}
                    onClick={() => void perform('telegram', 'test')}
                  >
                    {pending.telegramtest && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    {pending.telegramtest ? 'Sending…' : 'Send test'}
                  </button>
                </div>
              </div>
            </form>
            </div>
          </section>
        )}
      </div>

      {pendingRemoveRecipient && (
        <Dialog
          title={`Remove ${pendingRemoveRecipient.channel === 'email' ? 'Email' : 'Telegram'} recipient?`}
          close={() => setPendingRemoveRecipient(null)}
        >
          <div className="dialog-body">
            <p>
              Remove <strong>{pendingRemoveRecipient.label}</strong> from the{' '}
              {pendingRemoveRecipient.channel === 'email' ? 'Email' : 'Telegram'} recipient list? Click{' '}
              <strong>Save {pendingRemoveRecipient.channel === 'email' ? 'email' : 'Telegram'}</strong> afterward to
              apply changes to the server.
            </p>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                onClick={() => setPendingRemoveRecipient(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="danger-button"
                onClick={() => {
                  if (pendingRemoveRecipient.channel === 'email') {
                    removeEmailRecipient(pendingRemoveRecipient.value)
                  } else {
                    removeTelegramRecipient(pendingRemoveRecipient.value)
                  }
                  setPendingRemoveRecipient(null)
                }}
              >
                <Trash2 size={14} aria-hidden="true" />
                Remove recipient
              </button>
            </div>
          </div>
        </Dialog>
      )}
    </section>
  )
}
