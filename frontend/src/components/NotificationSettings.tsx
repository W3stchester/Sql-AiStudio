import { useEffect, useRef, useState, type CSSProperties, type FormEvent } from 'react'
import { AlertCircle, Bell, Loader2, Mail, Plug, Plus, Send, Trash2, X } from 'lucide-react'
import { sameStringList } from '../lib/format'
import { apiRequest } from '../lib/modelLab'
import { adminHeaders, isAdminAuthError } from '../lib/storage'
import { toast } from '../lib/toastStore'
import type { NotificationsSection, TelegramRecipient } from '../types'
import AdminAccess from './AdminAccess'
import ChoiceMenu from './ChoiceMenu'
import Dialog from './Dialog'
import RecipientMultiSelect from './RecipientMultiSelect'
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

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const CHAT_ID_RE = /^-?[1-9][0-9]{0,15}$/

const PREREQ_ERROR: Record<Channel, string> = {
  email: 'Enter the required SMTP details and at least one recipient, then click Save first before enabling Email.',
  telegram: 'Enter the bot token and at least one named Telegram recipient, then click Save first before enabling Telegram.',
}


function sameTelegramList(a: readonly TelegramRecipient[], b: readonly TelegramRecipient[]): boolean {
  if (a.length !== b.length) return false
  return a.every((item, idx) => item.chat_id === b[idx].chat_id && item.name === b[idx].name)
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

  // Minimum risk score threshold (%) for triggering alerts
  const [alertMinRisk, setAlertMinRisk] = useState<number>(() =>
    cachedConfig?.available && typeof cachedConfig.alert_min_risk === 'number' ? cachedConfig.alert_min_risk : 50,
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

  function syncFromConfig(next: Config, resetSecrets: Channel | 'all' = 'all') {
    cachedConfig = next
    setConfig(next)
    if (next.available) {
      if (typeof next.alert_min_risk === 'number') {
        setAlertMinRisk(Math.max(0, Math.min(100, Math.round(next.alert_min_risk))))
      }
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

  async function load(signal?: AbortSignal) {
    setLoadFailed('')
    setNeedsAdmin(false)
    setBusy('load', true)
    try {
      const response = await apiRequest<Config>('/api/notifications', { headers: adminHeaders(), signal })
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

  async function saveAlertThreshold(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!config?.available || pending.threshold) return
    const clamped = Math.max(0, Math.min(100, Math.round(Number.isFinite(alertMinRisk) ? alertMinRisk : 50)))
    setBusy('threshold', true)
    try {
      const updated = await apiRequest<Config>('/api/notifications/threshold', {
        method: 'PUT',
        headers: { ...adminHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ alert_min_risk: clamped }),
      })
      syncFromConfig(updated)
      setNeedsAdmin(false)
      toast.success(
        'Alert threshold updated',
        `Alerts will only trigger for suspicious events with risk score ≥ ${clamped}%.`,
      )
    } catch (failure) {
      const msg = failure instanceof Error ? failure.message : 'Could not update alert risk score threshold.'
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error('Failed to update alert threshold', msg)
    } finally {
      setBusy('threshold', false)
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

  const savedAlertMinRisk =
    config?.available && typeof config.alert_min_risk === 'number' ? Math.round(config.alert_min_risk) : 50
  const thresholdDirty = Boolean(config?.available && Math.round(alertMinRisk) !== savedAlertMinRisk)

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
                  Enable or pause real-time security alerts, choose target recipients per channel, and set the minimum risk threshold.
                </p>
              </div>
              <Bell size={18} aria-hidden="true" />
            </div>

            <section className="panel extra-panel alerts-control-panel" aria-labelledby="alert-notifications-heading">
              <div className="section-head">
                <div>
                  <h2 id="alert-notifications-heading">Alert Notifications</h2>
                  <p>Enable or pause real-time security alerts and pick target recipients for each connected channel.</p>
                </div>
                <Bell size={17} aria-hidden="true" />
              </div>

            <div className="alerts-toggle-grid" role="group" aria-label="Security alert notification channels">
              <div className="mode-row-with-recipients">
                <button
                  type="button"
                  role="switch"
                  aria-checked={config.email.enabled && config.email.alert_enabled}
                  aria-busy={!!pending.emailalert}
                  className="export-mode-row"
                  data-active={config.email.enabled && config.email.alert_enabled}
                  data-disabled={!config.email.enabled}
                  data-loading={!!pending.emailalert}
                  disabled={!config.email.enabled || !!pending.emailalert || !!pending.emailtoggle}
                  onClick={() => void toggleAlertNotification('email')}
                >
                  <span className="export-mode-icon">
                    {pending.emailalert ? (
                      <Loader2 size={15} className="spin-icon" aria-hidden="true" />
                    ) : (
                      <Mail size={15} aria-hidden="true" />
                    )}
                  </span>
                  <span className="export-mode-text">
                    <strong>
                      Email notifications
                      {!config.email.enabled && <span className="channel-disabled-badge">Disabled</span>}
                    </strong>
                    <small>
                      {!config.email.enabled
                        ? 'Connect and enable Email in External Connections first'
                        : config.email.alert_enabled
                          ? 'Sending HTML alert emails when SQLi attacks are detected'
                          : 'Paused — Email remains connected for exports & backups'}
                    </small>
                  </span>
                  <span className="export-switch-track" aria-hidden="true">
                    <span className="export-switch-thumb">
                      {pending.emailalert && <Loader2 size={10} className="spin-icon switch-spinner" />}
                    </span>
                  </span>
                </button>
                <RecipientMultiSelect
                  label="Email alert recipients"
                  options={config.email.recipients.map((addr) => ({ id: addr, label: addr }))}
                  selected={config.email.alert_recipients}
                  caseInsensitive
                  loading={!!pending.emailalertrec}
                  disabled={
                    !config.email.enabled ||
                    !config.email.alert_enabled ||
                    config.email.recipients.length <= 1
                  }
                  onChange={(next) => void updateAlertRecipients('email', next)}
                />
              </div>

              <div className="mode-row-with-recipients">
                <button
                  type="button"
                  role="switch"
                  aria-checked={config.telegram.enabled && config.telegram.alert_enabled}
                  aria-busy={!!pending.telegramalert}
                  className="export-mode-row"
                  data-active={config.telegram.enabled && config.telegram.alert_enabled}
                  data-disabled={!config.telegram.enabled}
                  data-loading={!!pending.telegramalert}
                  disabled={!config.telegram.enabled || !!pending.telegramalert || !!pending.telegramtoggle}
                  onClick={() => void toggleAlertNotification('telegram')}
                >
                  <span className="export-mode-icon">
                    {pending.telegramalert ? (
                      <Loader2 size={15} className="spin-icon" aria-hidden="true" />
                    ) : (
                      <Send size={15} aria-hidden="true" />
                    )}
                  </span>
                  <span className="export-mode-text">
                    <strong>
                      Telegram notifications
                      {!config.telegram.enabled && <span className="channel-disabled-badge">Disabled</span>}
                    </strong>
                    <small>
                      {!config.telegram.enabled
                        ? 'Connect and enable Telegram in External Connections first'
                        : config.telegram.alert_enabled
                          ? 'Sending interactive Telegram alerts for flagged requests'
                          : 'Paused — Telegram remains connected for exports & backups'}
                    </small>
                  </span>
                  <span className="export-switch-track" aria-hidden="true">
                    <span className="export-switch-thumb">
                      {pending.telegramalert && <Loader2 size={10} className="spin-icon switch-spinner" />}
                    </span>
                  </span>
                </button>
                <RecipientMultiSelect
                  label="Telegram alert recipients"
                  options={config.telegram.recipients.map((r) => ({
                    id: r.chat_id,
                    label: r.name,
                    sublabel: r.chat_id,
                  }))}
                  selected={config.telegram.alert_recipients}
                  loading={!!pending.telegramalertrec}
                  disabled={
                    !config.telegram.enabled ||
                    !config.telegram.alert_enabled ||
                    config.telegram.recipients.length <= 1
                  }
                  onChange={(next) => void updateAlertRecipients('telegram', next)}
                />
              </div>
            </div>

            <form className="alert-threshold-box" onSubmit={(e) => void saveAlertThreshold(e)}>
              <div className="alert-threshold-copy">
                <strong>Minimum risk score for alerts</strong>
                <small>
                  Trigger real-time Email and Telegram alerts only when a suspicious event reaches at least this risk
                  score.
                </small>
              </div>
              <div className="alert-threshold-controls">
                <input
                  type="range"
                  className="alert-threshold-slider"
                  aria-label="Minimum risk score threshold percentage"
                  min={0}
                  max={100}
                  step={1}
                  value={alertMinRisk}
                  style={{ '--risk-pct': `${alertMinRisk}%` } as CSSProperties}
                  onChange={(e) => setAlertMinRisk(Math.max(0, Math.min(100, e.target.valueAsNumber || 0)))}
                />
                <label className="alert-threshold-input-wrap" aria-label="Minimum risk score percentage input">
                  <input
                    type="number"
                    min={0}
                    max={100}
                    step={1}
                    value={alertMinRisk}
                    onChange={(e) => {
                      const raw = e.target.value
                      if (raw === '') {
                        setAlertMinRisk(0)
                        return
                      }
                      const num = Number(raw)
                      if (Number.isFinite(num)) {
                        setAlertMinRisk(Math.max(0, Math.min(100, Math.round(num))))
                      }
                    }}
                  />
                  <span>%</span>
                </label>
                <button
                  type="submit"
                  className="primary-button"
                  disabled={!thresholdDirty || !!pending.threshold}
                >
                  {pending.threshold && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                  {pending.threshold ? 'Saving…' : 'Save'}
                </button>
              </div>
            </form>
            </section>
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
