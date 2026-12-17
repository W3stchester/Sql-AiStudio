import { randomBytes, randomUUID } from 'node:crypto'
import { lookup as dnsLookup } from 'node:dns/promises'
import { isIP } from 'node:net'
import nodemailer from 'nodemailer'
import { isPrivateOrLocal } from './geoip.ts'
import { getEventSourceKey, type MemoryStore, type StoredEvent } from './store.ts'
import {
  EMAIL_BRAND_ICON_CID,
  EMAIL_BRAND_ICON_FILENAME,
  formatAlertEmail,
  formatAlertTelegram,
  formatCooldownNoticeEmail,
  formatCooldownNoticeTelegram,
  formatExportEmail,
  formatExportTelegram,
  getEmailBrandIconPng,
  type ExportReportMeta,
  type RenderedTelegramMessage,
} from './messageTemplates.ts'
import { defaultScheduler, TaskPriority } from './priorityScheduler.ts'

export type AlertChannel = 'email' | 'telegram'
export type AlertChannelState = 'sending' | 'sent' | 'failed' | 'cooldown'
export type ExportAttachmentFormat = 'csv' | 'json' | 'pdf' | 'zip' | 'db'

export interface TelegramRecipient {
  chat_id: string
  name: string
}

export interface EmailChannelConfig {
  enabled: boolean
  alert_enabled?: boolean
  alert_recipients?: string[] | null
  alert_min_risk?: number
  alert_sources?: string[] | null
  host: string
  port: number
  tls: 'starttls' | 'tls'
  username: string
  password: string
  sender: string
  recipient: string
  recipients?: string[]
}

export interface TelegramChannelConfig {
  enabled: boolean
  alert_enabled?: boolean
  alert_recipients?: string[] | null
  alert_min_risk?: number
  alert_sources?: string[] | null
  token: string
  chat_id: string
  chat_ids?: string[]
  recipients?: TelegramRecipient[]
}

export interface ExportRecipientSelection {
  email: string[] | null
  telegram: string[] | null
}

export interface NotificationChannels {
  email: EmailChannelConfig
  telegram: TelegramChannelConfig
  export_recipients?: ExportRecipientSelection
  alert_min_risk?: number
}

export interface AlertChannelDelivery {
  channel: AlertChannel
  label: string
  status: AlertChannelState
  error?: string
}

export interface AlertDeliveryJob {
  id: string
  event_id?: number | string
  created_at: string
  done: boolean
  channels: AlertChannelDelivery[]
}

export interface ExportAttachmentFile {
  filename: string
  format: ExportAttachmentFormat
  content: Buffer
  mimeType: string
}

export interface ExportDeliveryResult {
  channel: AlertChannel
  label: string
  status: 'sent' | 'failed'
  error?: string
}

export interface ChannelAlertPayload {
  subject: string
  text: string
  html: string
  telegram: RenderedTelegramMessage
}

export type ChannelSendResult = { ok: boolean; error?: string }

export type ChannelSender = (
  channel: AlertChannel,
  settings: EmailChannelConfig | TelegramChannelConfig,
  subject: string,
  text: string,
  payload?: ChannelAlertPayload,
) => Promise<boolean | ChannelSendResult>

export type ExportAttachmentSender = (
  channel: AlertChannel,
  settings: EmailChannelConfig | TelegramChannelConfig,
  files: ExportAttachmentFile[],
  meta: ExportReportMeta,
) => Promise<{ ok: boolean; error?: string }>

interface StoredInteractiveMessage {
  chatId: string
  compactHtml: string
  expandedHtml: string
  expandButtonLabel: string
  collapseButtonLabel: string
  createdMs: number
}

const CHANNEL_LABELS: Record<AlertChannel, string> = {
  email: 'Email',
  telegram: 'Telegram',
}

const MIME_BY_FORMAT: Record<ExportAttachmentFormat, string> = {
  csv: 'text/csv; charset=utf-8',
  json: 'application/json; charset=utf-8',
  pdf: 'application/pdf',
  zip: 'application/zip',
  db: 'application/vnd.sqlite3',
}

interface ChannelRateState {
  timestamps: number[]
  cooldownUntil: number
}

const channelRates = new Map<AlertChannel, ChannelRateState>()
const deliveryJobs = new Map<string, { job: AlertDeliveryJob; createdMs: number }>()
const interactiveMessages = new Map<string, StoredInteractiveMessage>()

const JOB_TTL_MS = 10 * 60 * 1000
const MAX_JOBS = 200
const INTERACTIVE_TTL_MS = 24 * 60 * 60 * 1000
const MAX_INTERACTIVE = 500
const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
const MAX_TOTAL_ATTACHMENT_BYTES = 18 * 1024 * 1024
export const DEFAULT_ALERT_MIN_RISK = 50

export function resetAlertTrackingForTests(): void {
  channelRates.clear()
  deliveryJobs.clear()
  interactiveMessages.clear()
}

export function getAlertMinRisk(cfg: Pick<NotificationChannels, 'alert_min_risk'>): number {
  const n = Number(cfg.alert_min_risk)
  if (!Number.isFinite(n)) return DEFAULT_ALERT_MIN_RISK
  return Math.max(0, Math.min(100, Math.round(n)))
}

export function getChannelAlertMinRisk(
  channelCfg: Pick<EmailChannelConfig | TelegramChannelConfig, 'alert_min_risk'>,
  globalCfg?: Pick<NotificationChannels, 'alert_min_risk'>,
): number {
  if (typeof channelCfg.alert_min_risk === 'number' && Number.isFinite(channelCfg.alert_min_risk)) {
    return Math.max(0, Math.min(100, Math.round(channelCfg.alert_min_risk)))
  }
  return globalCfg ? getAlertMinRisk(globalCfg) : DEFAULT_ALERT_MIN_RISK
}

export function validateAlertMinRisk(raw: unknown): number {
  const n = typeof raw === 'number' ? raw : typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN
  if (!Number.isFinite(n) || n < 0 || n > 100) {
    throw new Error('Alert risk threshold must be a number between 0 and 100.')
  }
  return Math.round(n)
}

export function validateAlertSources(raw: unknown): string[] | null {
  if (raw === null || raw === undefined) return null
  if (!Array.isArray(raw)) {
    throw new Error('Alert sources must be an array of source IDs or null for All sources.')
  }
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of raw) {
    if (typeof item !== 'string') {
      throw new Error('Alert source entries must be strings.')
    }
    const clean = item.trim()
    if (!clean || clean === 'all') continue
    if (clean.length > 512 || /[\x00-\x1f\x7f]/.test(clean)) {
      throw new Error('Alert source list contains an invalid identifier.')
    }
    if (!seen.has(clean)) {
      seen.add(clean)
      out.push(clean)
    }
  }
  if (out.length > 100) {
    throw new Error('Too many alert sources selected (max 100).')
  }
  return out
}

const MAX_RECIPIENTS = 25

export function getEmailRecipients(email: Pick<EmailChannelConfig, 'recipient' | 'recipients'>): string[] {
  const raw = Array.isArray(email.recipients) && email.recipients.length > 0
    ? email.recipients
    : email.recipient
      ? [email.recipient]
      : []
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of raw) {
    const clean = typeof item === 'string' ? item.trim() : ''
    if (!clean) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(clean)
  }
  return out
}

export function getTelegramRecipients(
  tg: Pick<TelegramChannelConfig, 'chat_id' | 'chat_ids' | 'recipients'>,
): TelegramRecipient[] {
  const seen = new Set<string>()
  const out: TelegramRecipient[] = []
  if (Array.isArray(tg.recipients) && tg.recipients.length > 0) {
    for (const item of tg.recipients) {
      if (!item || typeof item !== 'object') continue
      const chatId = typeof item.chat_id === 'string' ? item.chat_id.trim() : ''
      if (!chatId || seen.has(chatId)) continue
      seen.add(chatId)
      const name = typeof item.name === 'string' && item.name.trim() ? item.name.trim() : `User ${chatId}`
      out.push({ chat_id: chatId, name })
    }
    return out
  }
  const raw = Array.isArray(tg.chat_ids) && tg.chat_ids.length > 0
    ? tg.chat_ids
    : tg.chat_id
      ? [tg.chat_id]
      : []
  for (const item of raw) {
    const clean = typeof item === 'string' ? item.trim() : ''
    if (!clean || seen.has(clean)) continue
    seen.add(clean)
    out.push({ chat_id: clean, name: `User ${clean}` })
  }
  return out
}

export function getTelegramChatIds(tg: Pick<TelegramChannelConfig, 'chat_id' | 'chat_ids' | 'recipients'>): string[] {
  return getTelegramRecipients(tg).map((r) => r.chat_id)
}

export function resolveSelectedRecipients(
  allIds: string[],
  selection: string[] | null | undefined,
  caseInsensitive = false,
): string[] {
  if (selection === null || selection === undefined) return [...allIds]
  const norm = (v: string) => (caseInsensitive ? v.trim().toLowerCase() : v.trim())
  const allowed = new Set(selection.map(norm))
  return allIds.filter((id) => allowed.has(norm(id)))
}

export function normalizeRecipientSelection(
  raw: unknown,
  validIds: string[],
  caseInsensitive = false,
): string[] | null {
  if (raw === null || raw === undefined) return null
  if (!Array.isArray(raw)) {
    throw new Error('Recipient selection must be a list of recipients or null for Select All.')
  }
  const norm = (v: string) => (caseInsensitive ? v.trim().toLowerCase() : v.trim())
  const validMap = new Map<string, string>()
  for (const id of validIds) validMap.set(norm(id), id)
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of raw) {
    if (typeof item !== 'string') throw new Error('Invalid recipient selection item.')
    const key = norm(item)
    const canonical = validMap.get(key)
    if (canonical && !seen.has(key)) {
      seen.add(key)
      out.push(canonical)
    }
  }
  return out
}

export function defaultChannels(): NotificationChannels {
  return {
    email: {
      enabled: false,
      alert_enabled: true,
      alert_recipients: null,
      alert_min_risk: DEFAULT_ALERT_MIN_RISK,
      alert_sources: null,
      host: 'smtp.gmail.com',
      port: 587,
      tls: 'starttls',
      username: '',
      password: '',
      sender: '',
      recipient: '',
      recipients: [],
    },
    telegram: {
      enabled: false,
      alert_enabled: true,
      alert_recipients: null,
      alert_min_risk: DEFAULT_ALERT_MIN_RISK,
      alert_sources: null,
      token: '',
      chat_id: '',
      chat_ids: [],
      recipients: [],
    },
    export_recipients: {
      email: null,
      telegram: null,
    },
    alert_min_risk: DEFAULT_ALERT_MIN_RISK,
  }
}

export function isChannelConfigured(
  channel: AlertChannel,
  settings: EmailChannelConfig | TelegramChannelConfig,
): boolean {
  if (channel === 'email') {
    const email = settings as EmailChannelConfig
    return Boolean(email.host && email.username && email.sender && getEmailRecipients(email).length > 0 && email.password)
  }
  const tg = settings as TelegramChannelConfig
  return Boolean(tg.token && getTelegramChatIds(tg).length > 0)
}

export function isChannelAlertActive(settings: EmailChannelConfig | TelegramChannelConfig): boolean {
  return Boolean(settings.enabled && settings.alert_enabled !== false)
}

export function getNotificationChannels(store: MemoryStore): NotificationChannels {
  return store.getSetting<NotificationChannels>('notifications', defaultChannels())
}

export function alertsEnabled(store: MemoryStore): boolean {
  const cfg = getNotificationChannels(store)
  return Boolean(isChannelAlertActive(cfg.email) || isChannelAlertActive(cfg.telegram))
}

function cleanField(data: Record<string, unknown>, name: string, limit: number): string {
  const value = data[name] ?? ''
  if (typeof value !== 'string' || value.length > limit || /[\x00-\x1f]/.test(value)) {
    throw new Error(`Invalid ${name.replace(/_/g, ' ')}.`)
  }
  return value.trim()
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'fd00:ec2::254',
])

function isLinkLocalOrMetadataIp(ip: string): boolean {
  const lower = ip.trim().toLowerCase().replace(/^::ffff:/, '')
  if (BLOCKED_METADATA_HOSTS.has(lower)) return true
  if (lower.startsWith('169.254.')) return true
  if (/^fe[89ab][0-9a-f]:/.test(lower)) return true
  return false
}

export function assertSafeSmtpHost(host: string): void {
  const clean = host.trim().toLowerCase().replace(/\.+$/, '')
  if (!clean) return
  if (BLOCKED_METADATA_HOSTS.has(clean) || isLinkLocalOrMetadataIp(clean)) {
    throw new Error('SMTP hostname points to a restricted metadata or link-local address.')
  }
  if (process.env.ALLOW_PRIVATE_SMTP === 'true') return
  if (
    clean === 'localhost' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal')
  ) {
    throw new Error('Private or loopback SMTP hostnames are blocked. Set ALLOW_PRIVATE_SMTP=true to permit internal relays.')
  }
  if (isIP(clean) && isPrivateOrLocal(clean)) {
    throw new Error('Private or loopback SMTP IP addresses are blocked. Set ALLOW_PRIVATE_SMTP=true to permit internal relays.')
  }
}

export async function assertSafeSmtpResolution(host: string): Promise<void> {
  assertSafeSmtpHost(host)
  const clean = host.trim().toLowerCase().replace(/\.+$/, '')
  if (!clean || isIP(clean)) return
  let records: Array<{ address: string }>
  try {
    records = await dnsLookup(clean, { all: true })
  } catch {
    return
  }
  const allowPrivate = process.env.ALLOW_PRIVATE_SMTP === 'true'
  for (const rec of records) {
    if (isLinkLocalOrMetadataIp(rec.address)) {
      throw new Error('SMTP hostname resolved to a restricted metadata or link-local address.')
    }
    if (!allowPrivate && isPrivateOrLocal(rec.address)) {
      throw new Error('SMTP hostname resolved to a private or loopback IP address.')
    }
  }
}

export function validateChannelUpdate(
  channel: AlertChannel,
  data: Record<string, unknown>,
  saved: EmailChannelConfig | TelegramChannelConfig,
): EmailChannelConfig | TelegramChannelConfig {
  if (typeof data.enabled !== 'boolean') {
    throw new Error('Choose whether this channel is enabled.')
  }
  if (channel === 'email') {
    const prev = saved as EmailChannelConfig
    const rawPassword = cleanField(data, 'password', 512).replace(/\s+/g, '')
    const password = rawPassword || (prev.password || '').replace(/\s+/g, '')
    const host = cleanField(data, 'host', 253)
    const username = cleanField(data, 'username', 254)
    const sender = cleanField(data, 'sender', 254)
    if (data.recipients !== undefined && !Array.isArray(data.recipients)) {
      throw new Error('Email recipients must be provided as a list.')
    }
    const rawRecipients: unknown[] = Array.isArray(data.recipients)
      ? data.recipients
      : typeof data.recipient === 'string' && data.recipient.trim()
        ? [data.recipient]
        : []
    const recipients: string[] = []
    const seenEmails = new Set<string>()
    for (const item of rawRecipients) {
      if (typeof item !== 'string' || item.length > 254 || /[\x00-\x1f]/.test(item)) {
        throw new Error('Invalid recipient email address.')
      }
      const trimmed = item.trim()
      if (!trimmed) continue
      if (!EMAIL_RE.test(trimmed)) {
        throw new Error(`Invalid recipient email address: ${trimmed}`)
      }
      const key = trimmed.toLowerCase()
      if (!seenEmails.has(key)) {
        seenEmails.add(key)
        recipients.push(trimmed)
      }
    }
    if (recipients.length > MAX_RECIPIENTS) {
      throw new Error(`You can configure up to ${MAX_RECIPIENTS} email recipients.`)
    }
    const rawPort = data.port
    const port =
      typeof rawPort === 'number'
        ? rawPort
        : typeof rawPort === 'string' && /^\d{1,5}$/.test(rawPort.trim())
          ? Number.parseInt(rawPort.trim(), 10)
          : NaN
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Enter a valid SMTP port (1–65535).')
    }
    const tls = data.tls
    if (tls !== 'starttls' && tls !== 'tls') {
      throw new Error('Enter a valid port and encryption mode.')
    }
    if (host && !/^[A-Za-z0-9.-]+$/.test(host)) {
      throw new Error('Enter the SMTP hostname without a URL or port.')
    }
    if (host) {
      assertSafeSmtpHost(host)
    }
    if (sender && !EMAIL_RE.test(sender)) {
      throw new Error('Enter a valid sender email address.')
    }
    if (data.enabled && !(host && username && sender && recipients.length > 0 && password)) {
      throw new Error('Enter the required SMTP details and click Save first before enabling Email.')
    }
    const alertEnabled = typeof data.alert_enabled === 'boolean' ? data.alert_enabled : prev.alert_enabled !== false
    const nextAlertRecipients = Array.isArray(prev.alert_recipients)
      ? resolveSelectedRecipients(recipients, prev.alert_recipients, true)
      : null
    return {
      enabled: data.enabled,
      alert_enabled: alertEnabled,
      alert_recipients: nextAlertRecipients,
      ...(typeof prev.alert_min_risk === 'number' ? { alert_min_risk: prev.alert_min_risk } : {}),
      alert_sources: Array.isArray(prev.alert_sources) ? [...prev.alert_sources] : null,
      host,
      port,
      tls,
      username,
      password,
      sender,
      recipient: recipients[0] ?? '',
      recipients,
    }
  }

  const prev = saved as TelegramChannelConfig
  const token = cleanField(data, 'token', 512) || prev.token || ''
  const telegramRecipients: TelegramRecipient[] = []
  const seenChatIds = new Set<string>()

  if (data.recipients !== undefined && !Array.isArray(data.recipients)) {
    throw new Error('Telegram recipients must be provided as a list.')
  }
  if (Array.isArray(data.recipients)) {
    for (const item of data.recipients) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        throw new Error('Invalid Telegram recipient entry.')
      }
      const rec = item as Record<string, unknown>
      const rawId = typeof rec.chat_id === 'string' ? rec.chat_id : ''
      const rawName = typeof rec.name === 'string' ? rec.name : ''
      if (rawId.length > 20 || /[\x00-\x1f]/.test(rawId)) {
        throw new Error('Invalid Telegram chat ID.')
      }
      if (rawName.length > 60 || /[\x00-\x1f]/.test(rawName)) {
        throw new Error('Invalid Telegram display name.')
      }
      const chatId = rawId.trim()
      const name = rawName.trim()
      if (!chatId && !name) continue
      if (!chatId || !/^-?[1-9][0-9]{0,15}$/.test(chatId) || Math.abs(Number(chatId)) >= 2 ** 52) {
        throw new Error(`Enter a valid numeric Telegram ID (got "${chatId}").`)
      }
      if (!name) {
        throw new Error(`Enter a display name for Telegram ID ${chatId}.`)
      }
      if (!seenChatIds.has(chatId)) {
        seenChatIds.add(chatId)
        telegramRecipients.push({ chat_id: chatId, name })
      }
    }
  } else {
    if (data.chat_ids !== undefined && !Array.isArray(data.chat_ids)) {
      throw new Error('Telegram chat IDs must be provided as a list.')
    }
    const prevById = new Map(getTelegramRecipients(prev).map((r) => [r.chat_id, r.name]))
    const rawChatIds: unknown[] = Array.isArray(data.chat_ids)
      ? data.chat_ids
      : typeof data.chat_id === 'string' && data.chat_id.trim()
        ? [data.chat_id]
        : []
    for (const item of rawChatIds) {
      if (typeof item !== 'string' || item.length > 20 || /[\x00-\x1f]/.test(item)) {
        throw new Error('Invalid Telegram chat ID.')
      }
      const trimmed = item.trim()
      if (!trimmed) continue
      if (!/^-?[1-9][0-9]{0,15}$/.test(trimmed) || Math.abs(Number(trimmed)) >= 2 ** 52) {
        throw new Error(`Enter a valid numeric Telegram ID (got "${trimmed}").`)
      }
      if (!seenChatIds.has(trimmed)) {
        seenChatIds.add(trimmed)
        telegramRecipients.push({ chat_id: trimmed, name: prevById.get(trimmed) || `User ${trimmed}` })
      }
    }
  }

  const chatIds = telegramRecipients.map((r) => r.chat_id)
  if (chatIds.length > MAX_RECIPIENTS) {
    throw new Error(`You can configure up to ${MAX_RECIPIENTS} Telegram recipients.`)
  }
  if (token && !/^[1-9][0-9]{0,19}:[A-Za-z0-9_-]{20,128}$/.test(token)) {
    throw new Error('Enter a valid BotFather token.')
  }
  if (data.enabled && !(chatIds.length > 0 && token)) {
    throw new Error('Enter the bot token and at least one Telegram recipient and click Save first before enabling Telegram.')
  }
  const alertEnabled = typeof data.alert_enabled === 'boolean' ? data.alert_enabled : prev.alert_enabled !== false
  const nextAlertRecipients = Array.isArray(prev.alert_recipients)
    ? resolveSelectedRecipients(chatIds, prev.alert_recipients, false)
    : null
  return {
    enabled: data.enabled,
    alert_enabled: alertEnabled,
    alert_recipients: nextAlertRecipients,
    ...(typeof prev.alert_min_risk === 'number' ? { alert_min_risk: prev.alert_min_risk } : {}),
    alert_sources: Array.isArray(prev.alert_sources) ? [...prev.alert_sources] : null,
    chat_id: chatIds[0] ?? '',
    chat_ids: chatIds,
    recipients: telegramRecipients,
    token,
  }
}

export function validateConnectionToggle(
  channel: AlertChannel,
  enabled: unknown,
  saved: EmailChannelConfig | TelegramChannelConfig,
): EmailChannelConfig | TelegramChannelConfig {
  if (typeof enabled !== 'boolean') {
    throw new Error('Choose whether this connection is enabled.')
  }
  if (enabled && !isChannelConfigured(channel, saved)) {
    throw new Error(
      channel === 'email'
        ? 'Enter the required SMTP details and click Save first before enabling Email.'
        : 'Enter the bot token and at least one Telegram recipient and click Save first before enabling Telegram.',
    )
  }
  return { ...saved, enabled }
}

export function validateAlertToggle(
  channel: AlertChannel,
  alertEnabled: unknown,
  saved: EmailChannelConfig | TelegramChannelConfig,
  alertRecipients?: unknown,
  extra?: { alertMinRisk?: unknown; alertSources?: unknown },
): EmailChannelConfig | TelegramChannelConfig {
  const nextEnabled = alertEnabled === undefined ? saved.alert_enabled !== false : alertEnabled
  if (typeof nextEnabled !== 'boolean') {
    throw new Error('Choose whether alert notifications are enabled.')
  }
  if (nextEnabled && !saved.enabled) {
    throw new Error(
      channel === 'email'
        ? 'Enable the Email connection first before turning on Email notifications.'
        : 'Enable the Telegram connection first before turning on Telegram notifications.',
    )
  }
  const hasRuleMutation =
    alertRecipients !== undefined ||
    extra?.alertMinRisk !== undefined ||
    extra?.alertSources !== undefined
  if (hasRuleMutation && !saved.enabled) {
    throw new Error(
      channel === 'email'
        ? 'Enable the Email connection first before configuring Email notification rules.'
        : 'Enable the Telegram connection first before configuring Telegram notification rules.',
    )
  }
  let nextRecipients = saved.alert_recipients ?? null
  if (alertRecipients !== undefined) {
    const validIds = channel === 'email'
      ? getEmailRecipients(saved as EmailChannelConfig)
      : getTelegramChatIds(saved as TelegramChannelConfig)
    nextRecipients = normalizeRecipientSelection(alertRecipients, validIds, channel === 'email')
  }
  const nextMinRisk =
    extra?.alertMinRisk !== undefined
      ? validateAlertMinRisk(extra.alertMinRisk)
      : saved.alert_min_risk
  const nextSources =
    extra?.alertSources !== undefined
      ? validateAlertSources(extra.alertSources)
      : (Array.isArray(saved.alert_sources) ? [...saved.alert_sources] : null)
  return {
    ...saved,
    alert_enabled: nextEnabled,
    alert_recipients: nextRecipients,
    ...(typeof nextMinRisk === 'number' ? { alert_min_risk: nextMinRisk } : {}),
    alert_sources: nextSources,
  }
}

function registerInteractiveMessage(chatId: string, msg: RenderedTelegramMessage): string {
  const now = Date.now()
  for (const [key, item] of interactiveMessages.entries()) {
    if (now - item.createdMs > INTERACTIVE_TTL_MS) {
      interactiveMessages.delete(key)
    }
  }
  while (interactiveMessages.size >= MAX_INTERACTIVE) {
    const oldest = interactiveMessages.keys().next().value
    if (!oldest) break
    interactiveMessages.delete(oldest)
  }
  const token = randomBytes(9).toString('hex')
  interactiveMessages.set(token, {
    chatId: String(chatId),
    compactHtml: msg.compactHtml,
    expandedHtml: msg.expandedHtml,
    expandButtonLabel: msg.expandButtonLabel,
    collapseButtonLabel: msg.collapseButtonLabel,
    createdMs: now,
  })
  return token
}

function buildInlineKeyboard(action: 'more' | 'less', token: string, label: string) {
  return {
    inline_keyboard: [[{ text: label, callback_data: `tg:${action}:${token}` }]],
  }
}

export interface TelegramCallbackQuery {
  id: string
  data?: string
  message?: {
    message_id: number
    chat?: { id: number | string }
  }
}

export async function handleTelegramCallbackQuery(
  botToken: string,
  callback: TelegramCallbackQuery,
  fetchImpl: typeof fetch = fetch,
): Promise<{ handled: boolean; state?: 'expanded' | 'collapsed' }> {
  const answer = async (text?: string) => {
    try {
      await fetchImpl(`https://api.telegram.org/bot${botToken}/answerCallbackQuery`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ callback_query_id: callback.id, ...(text ? { text } : {}) }),
        signal: AbortSignal.timeout(5000),
      })
    } catch {
      // ignore transient callback acknowledgement errors
    }
  }

  const data = callback.data ?? ''
  const match = /^tg:(more|less):([a-f0-9]{16,24})$/.exec(data)
  if (!match || !callback.message?.chat?.id) {
    await answer()
    return { handled: false }
  }

  const action = match[1] as 'more' | 'less'
  const token = match[2]
  const entry = interactiveMessages.get(token)
  const chatId = String(callback.message.chat.id)

  if (!entry || entry.chatId !== chatId) {
    await answer('Details expired for this message.')
    return { handled: false }
  }

  const expand = action === 'more'
  const nextText = expand ? entry.expandedHtml : entry.compactHtml
  const nextMarkup = expand
    ? buildInlineKeyboard('less', token, entry.collapseButtonLabel)
    : buildInlineKeyboard('more', token, entry.expandButtonLabel)

  try {
    const res = await fetchImpl(`https://api.telegram.org/bot${botToken}/editMessageText`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: callback.message.chat.id,
        message_id: callback.message.message_id,
        text: nextText,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
        reply_markup: nextMarkup,
      }),
      signal: AbortSignal.timeout(6000),
    })
    await answer()
    if (!res.ok) return { handled: false }
    return { handled: true, state: expand ? 'expanded' : 'collapsed' }
  } catch {
    await answer('Could not update message.')
    return { handled: false }
  }
}

export function startTelegramCallbackListener(store: MemoryStore): () => void {
  let stopped = false
  let currentAbort: AbortController | null = null
  let sleepTimer: NodeJS.Timeout | null = null
  let sleepResolve: (() => void) | null = null
  let offset = 0
  let lastToken = ''

  const cancelSleep = () => {
    if (sleepTimer) {
      clearTimeout(sleepTimer)
      sleepTimer = null
    }
    if (sleepResolve) {
      const done = sleepResolve
      sleepResolve = null
      done()
    }
  }

  const sleep = (ms: number): Promise<void> => {
    if (stopped) return Promise.resolve()
    return new Promise((resolve) => {
      sleepResolve = resolve
      sleepTimer = setTimeout(() => {
        sleepTimer = null
        sleepResolve = null
        resolve()
      }, ms)
      sleepTimer.unref?.()
    })
  }

  const loop = async () => {
    while (!stopped) {
      const tg = getNotificationChannels(store).telegram
      if (!tg.enabled || !tg.token || getTelegramChatIds(tg).length === 0) {
        await sleep(2500)
        continue
      }
      if (tg.token !== lastToken) {
        lastToken = tg.token
        offset = 0
      }

      const controller = new AbortController()
      currentAbort = controller
      const timeout = setTimeout(() => controller.abort(), 25_000)
      timeout.unref?.()

      try {
        const params = new URLSearchParams({
          timeout: '20',
          allowed_updates: JSON.stringify(['callback_query']),
        })
        if (offset > 0) params.set('offset', String(offset))

        const res = await fetch(`https://api.telegram.org/bot${tg.token}/getUpdates?${params.toString()}`, {
          method: 'GET',
          signal: controller.signal,
        })
        if (res.ok) {
          const data = (await res.json()) as {
            ok?: boolean
            result?: Array<{ update_id: number; callback_query?: TelegramCallbackQuery }>
          }
          if (data.ok && Array.isArray(data.result)) {
            for (const update of data.result) {
              if (typeof update.update_id === 'number' && update.update_id >= offset) {
                offset = update.update_id + 1
              }
              if (update.callback_query) {
                await handleTelegramCallbackQuery(tg.token, update.callback_query)
              }
            }
          }
        } else {
          await sleep(4000)
        }
      } catch {
        if (!stopped) {
          await sleep(4000)
        }
      } finally {
        clearTimeout(timeout)
        if (currentAbort === controller) currentAbort = null
      }
    }
  }

  void loop()
  return () => {
    stopped = true
    cancelSleep()
    currentAbort?.abort()
  }
}

export function formatSmtpError(err: unknown, cfg: Pick<EmailChannelConfig, 'host' | 'port' | 'tls'>): string {
  const e = (err ?? {}) as { code?: string; responseCode?: number; response?: string; message?: string; command?: string }
  const msg = typeof e.message === 'string' ? e.message : ''
  const resp = typeof e.response === 'string' ? e.response : ''
  const combined = `${e.code ?? ''} ${e.responseCode ?? ''} ${msg} ${resp}`.toLowerCase()
  const hostPort = `${cfg.host}:${cfg.port}`

  if (
    e.code === 'EAUTH' ||
    e.responseCode === 535 ||
    e.responseCode === 534 ||
    combined.includes('invalid login') ||
    combined.includes('authentication failed') ||
    combined.includes('username and password not accepted') ||
    combined.includes('application-specific password')
  ) {
    const isGmail = cfg.host.toLowerCase().includes('gmail')
    return isGmail
      ? 'Email SMTP authentication failed (535). Gmail requires a 16-character App Password (with 2-Step Verification enabled), not your regular Google password.'
      : 'Email SMTP authentication failed. Check the SMTP username and password (or App Password).'
  }

  if (e.code === 'ENOTFOUND' || e.code === 'EAI_AGAIN' || combined.includes('getaddrinfo')) {
    return `Email SMTP server "${cfg.host}" could not be resolved via DNS. Check the SMTP host spelling and server internet connectivity.`
  }

  if (
    combined.includes('wrong version number') ||
    combined.includes('ssl3_get_record') ||
    combined.includes('tls') && combined.includes('mismatch') ||
    (e.code === 'ESOCKET' && combined.includes('ssl'))
  ) {
    const hint = cfg.port === 465 ? 'Port 465 requires TLS (SSL).' : cfg.port === 587 ? 'Port 587 requires STARTTLS.' : 'Verify port and TLS/STARTTLS mode.'
    return `Email TLS handshake failed on ${hostPort}. ${hint}`
  }

  if (e.code === 'ECONNREFUSED') {
    return `Email SMTP server refused the connection on ${hostPort}. Check the SMTP port and outbound firewall rules.`
  }

  if (
    e.code === 'ETIMEDOUT' ||
    e.code === 'EHOSTUNREACH' ||
    e.code === 'ENETUNREACH' ||
    combined.includes('timeout') ||
    combined.includes('greeting never received') ||
    combined.includes('connection closed')
  ) {
    const hint = cfg.port === 465 && cfg.tls !== 'tls'
      ? ' Port 465 requires TLS mode instead of STARTTLS.'
      : cfg.port === 587 && cfg.tls !== 'starttls'
        ? ' Port 587 requires STARTTLS mode instead of TLS.'
        : ' Verify outbound SMTP port access or firewall rules.'
    return `Email SMTP connection timed out on ${hostPort}.${hint}`
  }

  if (
    e.code === 'EENVELOPE' ||
    e.responseCode === 550 ||
    e.responseCode === 553 ||
    e.responseCode === 554 ||
    combined.includes('sender address rejected') ||
    combined.includes('recipient address rejected')
  ) {
    return `Email rejected by SMTP server (${e.responseCode || 'envelope error'}). Verify that the Sender and Recipient email addresses are accepted by ${cfg.host}.`
  }

  if (msg) {
    return `Email SMTP error: ${msg.slice(0, 220)}`
  }
  return `Email SMTP delivery failed on ${hostPort}.`
}

export function formatTelegramError(status?: number, description?: string, err?: unknown): string {
  const desc = (description || '').trim()
  const lower = desc.toLowerCase()

  if (status === 401 || lower.includes('unauthorized')) {
    return 'Telegram bot token is invalid or revoked (401 Unauthorized). Check the BotFather token.'
  }
  if (lower.includes('chat not found')) {
    return 'Telegram chat ID was not found. Make sure the chat ID is correct and the recipient has pressed /start in the bot.'
  }
  if (lower.includes('bot was blocked by the user')) {
    return 'Telegram delivery blocked: the recipient has blocked this bot.'
  }
  if (lower.includes('bot can\'t initiate conversation')) {
    return 'Telegram cannot message this user yet. The recipient must open the bot and press /start first.'
  }
  if (lower.includes('user is deactivated')) {
    return 'Telegram delivery failed: the recipient account is deactivated.'
  }
  if (lower.includes('group chat was upgraded')) {
    return 'Telegram group was upgraded to a supergroup; update the chat ID to the new supergroup ID.'
  }
  if (status === 429 || lower.includes('too many requests')) {
    return `Telegram rate limit reached (429)${desc ? `: ${desc}` : '. Wait briefly and retry.'}`
  }
  if (desc) {
    return `Telegram API error${status ? ` (${status})` : ''}: ${desc}`
  }
  if (status) {
    return `Telegram API rejected the request (HTTP ${status}).`
  }
  const errMsg = err instanceof Error ? err.message : ''
  if (errMsg.toLowerCase().includes('abort') || errMsg.toLowerCase().includes('timeout')) {
    return 'Telegram API request timed out. Check whether the server can reach api.telegram.org.'
  }
  if (errMsg) {
    return `Telegram network error: ${errMsg.slice(0, 200)}`
  }
  return 'Telegram delivery failed. Could not reach api.telegram.org.'
}

export interface SmtpMailAttachment {
  filename: string
  content: Buffer
  contentType: string
  cid?: string
  contentDisposition?: 'inline' | 'attachment'
}

export function buildSmtpAttachments(
  html?: string,
  attachments?: ExportAttachmentFile[],
): SmtpMailAttachment[] | undefined {
  const result: SmtpMailAttachment[] = []
  if (html && html.includes(`cid:${EMAIL_BRAND_ICON_CID}`)) {
    result.push({
      filename: EMAIL_BRAND_ICON_FILENAME,
      content: getEmailBrandIconPng(),
      contentType: 'image/png',
      cid: EMAIL_BRAND_ICON_CID,
      contentDisposition: 'inline',
    })
  }
  if (attachments?.length) {
    for (const file of attachments) {
      result.push({
        filename: file.filename,
        content: file.content,
        contentType: file.mimeType,
      })
    }
  }
  return result.length > 0 ? result : undefined
}

async function sendSmtpEmail(
  cfg: EmailChannelConfig,
  options: { subject: string; text: string; html?: string; attachments?: ExportAttachmentFile[] },
): Promise<ChannelSendResult> {
  const recipients = getEmailRecipients(cfg)
  const cleanPassword = (cfg.password || '').replace(/\s+/g, '')
  if (!cfg.host || !cfg.sender || recipients.length === 0 || !cfg.username || !cleanPassword) {
    return { ok: false, error: 'Email SMTP settings are incomplete. Fill host, username, password, sender, and at least one recipient.' }
  }
  try {
    await assertSafeSmtpResolution(cfg.host)
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'SMTP host is not permitted.',
    }
  }
  const transporter = nodemailer.createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.tls === 'tls',
    requireTLS: cfg.tls === 'starttls',
    auth: { user: cfg.username, pass: cleanPassword },
    tls: { minVersion: 'TLSv1.2' },
    connectionTimeout: 15_000,
    greetingTimeout: 12_000,
    socketTimeout: 20_000,
  })
  try {
    await transporter.sendMail({
      from: cfg.sender,
      to: recipients.join(', '),
      subject: options.subject,
      text: options.text,
      html: options.html,
      attachments: buildSmtpAttachments(options.html, options.attachments),
    })
    return { ok: true }
  } catch (err) {
    return {
      ok: false,
      error: formatSmtpError(err, cfg),
    }
  } finally {
    transporter.close()
  }
}

async function sendTelegramInteractiveToChat(
  token: string,
  chatId: string,
  msg: RenderedTelegramMessage,
  fetchImpl: typeof fetch = fetch,
): Promise<{ ok: boolean; error?: string; token?: string }> {
  const cbToken = registerInteractiveMessage(chatId, msg)
  try {
    const res = await fetchImpl(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: Number(chatId),
        text: msg.compactHtml,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
        reply_markup: buildInlineKeyboard('more', cbToken, msg.expandButtonLabel),
      }),
      signal: AbortSignal.timeout(10_000),
    })
    let payload: { ok?: boolean; description?: string } | null = null
    try {
      payload = (await res.json()) as { ok?: boolean; description?: string }
    } catch {
      payload = null
    }
    if (!res.ok || !payload?.ok) {
      return { ok: false, error: formatTelegramError(res.status, payload?.description) }
    }
    return { ok: true, token: cbToken }
  } catch (err) {
    return { ok: false, error: formatTelegramError(undefined, undefined, err) }
  }
}

async function sendTelegramInteractiveMessage(
  tg: TelegramChannelConfig,
  msg: RenderedTelegramMessage,
  fetchImpl: typeof fetch = fetch,
): Promise<ChannelSendResult> {
  const chatIds = getTelegramChatIds(tg)
  if (!tg.token || chatIds.length === 0) {
    return { ok: false, error: 'Telegram bot token or chat ID is missing.' }
  }
  const results = await Promise.all(
    chatIds.map((chatId) => sendTelegramInteractiveToChat(tg.token, chatId, msg, fetchImpl)),
  )
  if (results.some((r) => r.ok)) return { ok: true }
  return { ok: false, error: results.find((r) => r.error)?.error || 'Telegram delivery failed.' }
}

async function sendTelegramDocumentToChat(
  token: string,
  chatId: string,
  file: ExportAttachmentFile,
  fetchImpl: typeof fetch = fetch,
): Promise<ChannelSendResult> {
  try {
    const form = new FormData()
    form.set('chat_id', String(chatId))
    form.set('document', new Blob([new Uint8Array(file.content)], { type: file.mimeType }), file.filename)
    const res = await fetchImpl(`https://api.telegram.org/bot${token}/sendDocument`, {
      method: 'POST',
      body: form,
      signal: AbortSignal.timeout(15_000),
    })
    let payload: { ok?: boolean; description?: string } | null = null
    try {
      payload = (await res.json()) as { ok?: boolean; description?: string }
    } catch {
      payload = null
    }
    if (!res.ok || !payload?.ok) {
      return { ok: false, error: formatTelegramError(res.status, payload?.description) }
    }
    return { ok: true }
  } catch (err) {
    return { ok: false, error: formatTelegramError(undefined, undefined, err) }
  }
}

export async function sendChannelAlertDetailed(
  channel: AlertChannel,
  settings: EmailChannelConfig | TelegramChannelConfig,
  subject: string,
  text: string,
  payload?: ChannelAlertPayload,
): Promise<ChannelSendResult> {
  if (channel === 'telegram') {
    const tg = settings as TelegramChannelConfig
    if (payload?.telegram) {
      return sendTelegramInteractiveMessage(tg, payload.telegram)
    }
    const chatIds = getTelegramChatIds(tg)
    if (!tg.token || chatIds.length === 0) {
      return { ok: false, error: 'Telegram bot token or chat ID is missing.' }
    }
    const outcomes = await Promise.all(
      chatIds.map(async (chatId): Promise<ChannelSendResult> => {
        try {
          const res = await fetch(`https://api.telegram.org/bot${tg.token}/sendMessage`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              chat_id: Number(chatId),
              text: `<b>${subject.replace(/[<>&]/g, '')}</b>\n\n${text.replace(/[<>&]/g, '')}`,
              parse_mode: 'HTML',
            }),
            signal: AbortSignal.timeout(10_000),
          })
          let body: { ok?: boolean; description?: string } | null = null
          try {
            body = (await res.json()) as { ok?: boolean; description?: string }
          } catch {
            body = null
          }
          if (!res.ok || !body?.ok) {
            return { ok: false, error: formatTelegramError(res.status, body?.description) }
          }
          return { ok: true }
        } catch (err) {
          return { ok: false, error: formatTelegramError(undefined, undefined, err) }
        }
      }),
    )
    if (outcomes.some((o) => o.ok)) return { ok: true }
    return { ok: false, error: outcomes.find((o) => o.error)?.error || 'Telegram delivery failed.' }
  }

  const smtp = settings as EmailChannelConfig
  return sendSmtpEmail(smtp, {
    subject: payload?.subject ?? subject,
    text: payload?.text ?? text,
    html: payload?.html,
  })
}

export async function sendChannelAlert(
  channel: AlertChannel,
  settings: EmailChannelConfig | TelegramChannelConfig,
  subject: string,
  text: string,
  payload?: ChannelAlertPayload,
): Promise<boolean> {
  const res = await sendChannelAlertDetailed(channel, settings, subject, text, payload)
  return res.ok
}

export async function sendChannelTestAlertDetailed(
  channel: AlertChannel,
  settings: EmailChannelConfig | TelegramChannelConfig,
): Promise<ChannelSendResult> {
  const sampleEvent: Omit<StoredEvent, 'id' | 'record_key'> = {
    ts: new Date().toISOString(),
    query: "' OR 1=1 -- /* SQL-Sniffer connection test */",
    prediction: 1,
    confidence: 0.985,
    verdict: 'Suspicious',
    attack_type: 'Connection Test Alert',
    source_ip: '203.0.113.10',
    method: 'POST',
    path: '/api/notifications/test',
    user_agent: 'SQL-Sniffer Console',
    country: 'US',
    region: null,
    city: null,
    lat: null,
    lon: null,
    source: 'console',
    alerted: 0,
    detector: 'default-logistic',
    log_line: null,
    domain: null,
  }
  const email = formatAlertEmail(sampleEvent)
  const telegram = formatAlertTelegram(sampleEvent)
  return sendChannelAlertDetailed(channel, settings, email.subject, email.text, {
    subject: email.subject,
    text: email.text,
    html: email.html,
    telegram,
  })
}

export async function sendChannelTestAlert(
  channel: AlertChannel,
  settings: EmailChannelConfig | TelegramChannelConfig,
): Promise<boolean> {
  const res = await sendChannelTestAlertDetailed(channel, settings)
  return res.ok
}

const SAFE_ATTACHMENT_NAME_RE = /^[A-Za-z0-9._-]{1,120}\.(csv|json|pdf)$/

export interface ValidatedExportSendRequest {
  channels: AlertChannel[]
  files: ExportAttachmentFile[]
  meta: ExportReportMeta
  recipients?: Partial<ExportRecipientSelection>
}

export function validateExportSendPayload(body: unknown): ValidatedExportSendRequest {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new Error('Missing export delivery payload.')
  }
  const obj = body as Record<string, unknown>

  if (!Array.isArray(obj.channels) || obj.channels.length === 0) {
    throw new Error('Select at least one delivery channel (Telegram or Email).')
  }
  const channels = [...new Set(obj.channels)].filter(
    (ch): ch is AlertChannel => ch === 'telegram' || ch === 'email',
  )
  if (channels.length === 0 || channels.length !== new Set(obj.channels).size) {
    throw new Error('Invalid delivery channel specified.')
  }

  if (!Array.isArray(obj.files) || obj.files.length === 0 || obj.files.length > 3) {
    throw new Error('Attach between 1 and 3 export files.')
  }

  const files: ExportAttachmentFile[] = []
  let totalBytes = 0

  for (const item of obj.files) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error('Invalid attachment entry.')
    }
    const rec = item as Record<string, unknown>
    const format = rec.format
    if (format !== 'csv' && format !== 'json' && format !== 'pdf') {
      throw new Error('Unsupported attachment format.')
    }
    const filename = typeof rec.filename === 'string' ? rec.filename.trim() : ''
    if (!filename || filename.includes('..') || !SAFE_ATTACHMENT_NAME_RE.test(filename) || !filename.endsWith('.' + format)) {
      throw new Error('Invalid attachment filename.')
    }
    const b64 = typeof rec.content_base64 === 'string' ? rec.content_base64.trim() : ''
    if (!b64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
      throw new Error('Invalid base64 attachment content.')
    }
    const content = Buffer.from(b64, 'base64')
    if (content.length === 0 || content.length > MAX_ATTACHMENT_BYTES) {
      throw new Error('Attachment size exceeds the 10 MiB per-file limit.')
    }
    totalBytes += content.length
    if (totalBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
      throw new Error('Combined attachments exceed the 18 MiB limit.')
    }
    files.push({
      filename,
      format,
      content,
      mimeType: MIME_BY_FORMAT[format],
    })
  }

  const rawMeta = (obj.meta && typeof obj.meta === 'object' && !Array.isArray(obj.meta)
    ? obj.meta
    : {}) as Record<string, unknown>

  const toSafeInt = (v: unknown) => {
    const n = Number(v)
    return Number.isFinite(n) && n >= 0 ? Math.min(10_000_000, Math.round(n)) : 0
  }

  const cleanFilters: Record<string, string> = {}
  if (rawMeta.appliedFilters && typeof rawMeta.appliedFilters === 'object' && !Array.isArray(rawMeta.appliedFilters)) {
    for (const [k, v] of Object.entries(rawMeta.appliedFilters as Record<string, unknown>)) {
      if (typeof v === 'string' && k.length <= 40 && v.length <= 180) {
        cleanFilters[k.replace(/[\x00-\x1f]/g, '')] = v.replace(/[\x00-\x1f]/g, '')
      }
    }
  }

  const topAttackTypes = Array.isArray(rawMeta.topAttackTypes)
    ? rawMeta.topAttackTypes
        .slice(0, 5)
        .filter((x): x is { type: string; count: number } => !!x && typeof x === 'object' && typeof (x as any).type === 'string')
        .map((x) => ({ type: String(x.type).slice(0, 80), count: toSafeInt(x.count) }))
    : undefined

  const topSourceIps = Array.isArray(rawMeta.topSourceIps)
    ? rawMeta.topSourceIps
        .slice(0, 5)
        .filter((x): x is { ip: string; count: number } => !!x && typeof x === 'object' && typeof (x as any).ip === 'string')
        .map((x) => ({ ip: String(x.ip).slice(0, 64), count: toSafeInt(x.count) }))
    : undefined

  const peakRisk = Number(rawMeta.peakRiskPct)

  const meta: ExportReportMeta = {
    kind: rawMeta.kind === 'backup' ? 'backup' : 'export',
    trigger: rawMeta.trigger === 'scheduled' ? 'scheduled' : 'manual',
    totalRecords: toSafeInt(rawMeta.totalRecords),
    suspiciousCount: toSafeInt(rawMeta.suspiciousCount),
    normalCount: toSafeInt(rawMeta.normalCount),
    alertedCount: toSafeInt(rawMeta.alertedCount),
    ...(Number.isFinite(peakRisk) && peakRisk >= 0 && peakRisk <= 100 ? { peakRiskPct: peakRisk } : {}),
    ...(topAttackTypes?.length ? { topAttackTypes } : {}),
    ...(topSourceIps?.length ? { topSourceIps } : {}),
    ...(Object.keys(cleanFilters).length ? { appliedFilters: cleanFilters } : {}),
    files: files.map((f) => ({ filename: f.filename, format: f.format, sizeBytes: f.content.length })),
    generatedAt: new Date(),
  }

  let recipients: Partial<ExportRecipientSelection> | undefined
  if (obj.recipients && typeof obj.recipients === 'object' && !Array.isArray(obj.recipients)) {
    const rec = obj.recipients as Record<string, unknown>
    recipients = {}
    if (rec.email === null) {
      recipients.email = null
    } else if (Array.isArray(rec.email)) {
      recipients.email = rec.email.filter((v): v is string => typeof v === 'string' && v.trim().length > 0 && v.length <= 254).map((v) => v.trim())
    }
    if (rec.telegram === null) {
      recipients.telegram = null
    } else if (Array.isArray(rec.telegram)) {
      recipients.telegram = rec.telegram.filter((v): v is string => typeof v === 'string' && v.trim().length > 0 && v.length <= 20).map((v) => v.trim())
    }
  }

  return { channels, files, meta, ...(recipients ? { recipients } : {}) }
}

export async function defaultSendExportAttachments(
  channel: AlertChannel,
  settings: EmailChannelConfig | TelegramChannelConfig,
  files: ExportAttachmentFile[],
  meta: ExportReportMeta,
  fetchImpl: typeof fetch = fetch,
): Promise<{ ok: boolean; error?: string }> {
  if (channel === 'telegram') {
    const tg = settings as TelegramChannelConfig
    const chatIds = getTelegramChatIds(tg)
    if (!tg.token || chatIds.length === 0) {
      return { ok: false, error: 'Telegram bot token or chat ID is missing.' }
    }
    const rendered = formatExportTelegram(meta)
    let anySucceeded = false
    let firstError: string | undefined

    for (const chatId of chatIds) {
      const msgRes = await sendTelegramInteractiveToChat(tg.token, chatId, rendered, fetchImpl)
      if (!msgRes.ok) {
        if (!firstError) firstError = msgRes.error
        continue
      }
      let allDocsOk = true
      for (const file of files) {
        const docRes = await sendTelegramDocumentToChat(tg.token, chatId, file, fetchImpl)
        if (!docRes.ok) {
          allDocsOk = false
          if (!firstError) firstError = docRes.error
          break
        }
      }
      if (allDocsOk) anySucceeded = true
    }

    if (anySucceeded) return { ok: true }
    return { ok: false, error: firstError || 'Telegram delivery failed.' }
  }

  const smtp = settings as EmailChannelConfig
  const email = formatExportEmail(meta)
  return sendSmtpEmail(smtp, {
    subject: email.subject,
    text: email.text,
    html: email.html,
    attachments: files,
  })
}

export function scopeChannelSettings(
  channel: AlertChannel,
  cfg: EmailChannelConfig | TelegramChannelConfig,
  selection: string[] | null | undefined,
): { scoped: EmailChannelConfig | TelegramChannelConfig; count: number } {
  if (channel === 'email') {
    const email = cfg as EmailChannelConfig
    const resolved = resolveSelectedRecipients(getEmailRecipients(email), selection, true)
    return {
      scoped: { ...email, recipient: resolved[0] ?? '', recipients: resolved },
      count: resolved.length,
    }
  }
  const tg = cfg as TelegramChannelConfig
  const allRecipients = getTelegramRecipients(tg)
  const resolvedIds = new Set(resolveSelectedRecipients(allRecipients.map((r) => r.chat_id), selection, false))
  const resolvedRecipients = allRecipients.filter((r) => resolvedIds.has(r.chat_id))
  const chatIds = resolvedRecipients.map((r) => r.chat_id)
  return {
    scoped: { ...tg, chat_id: chatIds[0] ?? '', chat_ids: chatIds, recipients: resolvedRecipients },
    count: chatIds.length,
  }
}

export async function sendExportPackage(
  store: MemoryStore,
  channels: AlertChannel[],
  files: ExportAttachmentFile[],
  meta: ExportReportMeta,
  options: { sender?: ExportAttachmentSender; recipients?: Partial<ExportRecipientSelection> } = {},
): Promise<ExportDeliveryResult[]> {
  const configured = getNotificationChannels(store)
  const sender = options.sender ?? defaultSendExportAttachments

  return Promise.all(
    channels.map(async (channel): Promise<ExportDeliveryResult> => {
      const label = CHANNEL_LABELS[channel]
      const cfg = configured[channel]
      if (!cfg.enabled) {
        return {
          channel,
          label,
          status: 'failed',
          error: `${label} is disabled. Enable and save it in External Connections first.`,
        }
      }
      const selection = options.recipients?.[channel]
      const { scoped, count } = scopeChannelSettings(channel, cfg, selection)
      if (count === 0) {
        return {
          channel,
          label,
          status: 'failed',
          error: `Select at least one ${label} recipient before sending.`,
        }
      }
      try {
        const res = await sender(channel, scoped, files, meta)
        if (res.ok) return { channel, label, status: 'sent' }
        return { channel, label, status: 'failed', error: res.error || `${label} delivery failed.` }
      } catch (err) {
        return {
          channel,
          label,
          status: 'failed',
          error: err instanceof Error ? err.message : `${label} delivery failed.`,
        }
      }
    }),
  )
}

function getModelNamesFromStore(store: MemoryStore): Record<string, string> {
  const names: Record<string, string> = {}
  const runs = typeof store.modelRuns === 'function' ? store.modelRuns() : []
  for (const run of runs) {
    names[run.id] = run.name
  }
  return names
}

function pruneDeliveryJobs(now: number): void {
  for (const [id, entry] of deliveryJobs.entries()) {
    if (now - entry.createdMs > JOB_TTL_MS) {
      deliveryJobs.delete(id)
    }
  }
  while (deliveryJobs.size > MAX_JOBS) {
    const oldestKey = deliveryJobs.keys().next().value
    if (!oldestKey) break
    deliveryJobs.delete(oldestKey)
  }
}

function cloneJob(job: AlertDeliveryJob): AlertDeliveryJob {
  return {
    ...job,
    channels: job.channels.map((ch) => ({ ...ch })),
  }
}

export function getAlertDeliveryJob(jobId: string): AlertDeliveryJob | null {
  const entry = deliveryJobs.get(jobId)
  if (!entry) return null
  if (Date.now() - entry.createdMs > JOB_TTL_MS) {
    deliveryJobs.delete(jobId)
    return null
  }
  return cloneJob(entry.job)
}

function getChannelBurstPolicy(channel: AlertChannel): {
  burstLimit: number
  windowMs: number
  cooldownMs: number
} {
  if (channel === 'telegram') {
    const burstLimit = Math.max(1, Number(process.env.ALERT_TELEGRAM_BURST || '15') || 15)
    const windowSec = Math.max(5, Number(process.env.ALERT_TELEGRAM_WINDOW_SECONDS || '30') || 30)
    const cooldownSec = Math.max(5, Number(process.env.ALERT_COOLDOWN_SECONDS || '60') || 60)
    return { burstLimit, windowMs: windowSec * 1000, cooldownMs: cooldownSec * 1000 }
  }
  const burstLimit = Math.max(1, Number(process.env.ALERT_EMAIL_BURST || '10') || 10)
  const windowSec = Math.max(5, Number(process.env.ALERT_EMAIL_WINDOW_SECONDS || '60') || 60)
  const cooldownSec = Math.max(5, Number(process.env.ALERT_EMAIL_COOLDOWN_SECONDS || process.env.ALERT_COOLDOWN_SECONDS || '90') || 90)
  return { burstLimit, windowMs: windowSec * 1000, cooldownMs: cooldownSec * 1000 }
}

function normalizeSendOutcome(result: boolean | ChannelSendResult, channel: AlertChannel): ChannelSendResult {
  if (typeof result === 'boolean') {
    return result ? { ok: true } : { ok: false, error: `${CHANNEL_LABELS[channel]} delivery failed.` }
  }
  return result
}

/**
 * Starts Email and Telegram alert delivery asynchronously in parallel without blocking the caller.
 * Returns the initial delivery job snapshot immediately (or null if no channels are enabled or risk is below threshold).
 */
export function startEventAlertDispatch(
  store: MemoryStore,
  event: Omit<StoredEvent, 'id' | 'record_key'> & { id?: number | string },
  options: { onAnySent?: () => void; sender?: ChannelSender } = {},
): AlertDeliveryJob | null {
  const configured = getNotificationChannels(store)
  const riskPct = Math.max(0, Math.min(100, Number(event.confidence || 0) * 100))
  const eventSourceKey = getEventSourceKey(event)

  const modelNames = getModelNamesFromStore(store)
  const emailRendered = formatAlertEmail(event, modelNames)
  const telegramRendered = formatAlertTelegram(event, modelNames)
  const payload: ChannelAlertPayload = {
    subject: emailRendered.subject,
    text: emailRendered.text,
    html: emailRendered.html,
    telegram: telegramRendered,
  }
  const sender = options.sender ?? sendChannelAlertDetailed
  const now = Date.now()

  const channels: AlertChannelDelivery[] = []
  const toDispatch: Array<{
    entry: AlertChannelDelivery
    settings: EmailChannelConfig | TelegramChannelConfig
    sendCooldownNotice?: { burstLimit: number; windowMs: number; cooldownMs: number }
  }> = []

  for (const channel of ['email', 'telegram'] as const) {
    const settings = configured[channel]
    if (!isChannelAlertActive(settings)) continue
    const minRisk = getChannelAlertMinRisk(settings, configured)
    if (riskPct + 1e-9 < minRisk) continue
    if (Array.isArray(settings.alert_sources) && !settings.alert_sources.includes(eventSourceKey)) continue
    const { scoped, count } = scopeChannelSettings(channel, settings, settings.alert_recipients)
    if (count === 0) continue

    const policy = getChannelBurstPolicy(channel)
    let state = channelRates.get(channel)
    if (!state) {
      state = { timestamps: [], cooldownUntil: 0 }
      channelRates.set(channel, state)
    }

    if (state.cooldownUntil > now) {
      const remainingSec = Math.max(1, Math.ceil((state.cooldownUntil - now) / 1000))
      channels.push({
        channel,
        label: CHANNEL_LABELS[channel],
        status: 'cooldown',
        error: `${CHANNEL_LABELS[channel]} alerts paused for ${remainingSec}s due to high volume.`,
      })
      continue
    }

    state.timestamps = state.timestamps.filter((ts) => now - ts < policy.windowMs)

    let triggerNotice = false
    if (state.timestamps.length >= policy.burstLimit) {
      state.cooldownUntil = now + policy.cooldownMs
      state.timestamps = []
      triggerNotice = true
      channels.push({
        channel,
        label: CHANNEL_LABELS[channel],
        status: 'cooldown',
        error: `${CHANNEL_LABELS[channel]} burst limit reached (${policy.burstLimit}/${Math.round(policy.windowMs / 1000)}s). Cooldown active for ${Math.round(policy.cooldownMs / 1000)}s.`,
      })
      // Send one final Cooldown Warning message to alert recipients
      const noticeMeta = {
        channelLabel: CHANNEL_LABELS[channel],
        burstCount: policy.burstLimit,
        windowSeconds: Math.round(policy.windowMs / 1000),
        cooldownSeconds: Math.round(policy.cooldownMs / 1000),
        lastSourceIp: event.source_ip || null,
        lastDomain: event.domain || null,
        triggeredAt: new Date(now),
      }
      const noticeEmail = formatCooldownNoticeEmail(noticeMeta)
      const noticeTelegram = formatCooldownNoticeTelegram(noticeMeta)
      const noticePayload: ChannelAlertPayload = {
        subject: noticeEmail.subject,
        text: noticeEmail.text,
        html: noticeEmail.html,
        telegram: noticeTelegram,
      }
      void defaultScheduler
        .run(TaskPriority.CRITICAL, `${CHANNEL_LABELS[channel]} cooldown alert`, () =>
          sender(channel, scoped, noticePayload.subject, noticePayload.text, noticePayload),
        )
        .catch(() => {
          // Best-effort cooldown warning; ignore failures
        })
      continue
    }

    state.timestamps.push(now)
    if (!triggerNotice) {
      const entry: AlertChannelDelivery = {
        channel,
        label: CHANNEL_LABELS[channel],
        status: 'sending',
      }
      channels.push(entry)
      toDispatch.push({ entry, settings: scoped })
    }
  }

  if (channels.length === 0) return null

  const job: AlertDeliveryJob = {
    id: randomUUID().replace(/-/g, ''),
    event_id: event.id,
    created_at: new Date(now).toISOString(),
    done: toDispatch.length === 0,
    channels,
  }

  pruneDeliveryJobs(now)
  deliveryJobs.set(job.id, { job, createdMs: now })

  let alertedNotified = false
  for (const { entry, settings } of toDispatch) {
    void defaultScheduler
      .run(TaskPriority.CRITICAL, `${entry.label} security alert`, () =>
        sender(entry.channel, settings, payload.subject, payload.text, payload),
      )
      .then((raw) => {
        const outcome = normalizeSendOutcome(raw, entry.channel)
        if (outcome.ok) {
          entry.status = 'sent'
          if (!alertedNotified) {
            alertedNotified = true
            options.onAnySent?.()
          }
        } else {
          entry.status = 'failed'
          entry.error = outcome.error || `${entry.label} delivery failed.`
        }
      })
      .catch((err) => {
        entry.status = 'failed'
        entry.error = err instanceof Error ? err.message : `${entry.label} delivery failed.`
      })
      .finally(() => {
        job.done = job.channels.every((ch) => ch.status !== 'sending')
      })
  }

  return cloneJob(job)
}
