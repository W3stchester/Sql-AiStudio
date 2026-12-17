import type { StoredEvent } from './store.ts'

export interface ExportAttachmentSummary {
  filename: string
  format: 'csv' | 'json' | 'pdf' | 'zip' | 'db'
  sizeBytes: number
}

export interface ExportReportMeta {
  title?: string
  kind: 'export' | 'backup'
  trigger?: 'manual' | 'scheduled'
  totalRecords: number
  suspiciousCount: number
  normalCount: number
  alertedCount: number
  peakRiskPct?: number
  topAttackTypes?: Array<{ type: string; count: number }>
  topSourceIps?: Array<{ ip: string; count: number }>
  appliedFilters?: Record<string, string>
  scheduleSummary?: string
  files: ExportAttachmentSummary[]
  generatedAt?: Date
}

export interface RenderedEmail {
  subject: string
  text: string
  html: string
}

export interface RenderedTelegramMessage {
  compactHtml: string
  expandedHtml: string
  expandButtonLabel: string
  collapseButtonLabel: string
}

export const EMAIL_BRAND_ICON_CID = 'sql-sniffer-shield@sql-sniffer'
export const EMAIL_BRAND_ICON_FILENAME = 'sql-sniffer-shield.png'

// 84x84 (3x retina for 28x28 display) PNG of the SQL-Sniffer blue gradient rounded shield mark
const EMAIL_BRAND_ICON_PNG_BASE64 =
  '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'

let cachedEmailBrandIconPng: Buffer | null = null

export function getEmailBrandIconPng(): Buffer {
  if (!cachedEmailBrandIconPng) {
    cachedEmailBrandIconPng = Buffer.from(EMAIL_BRAND_ICON_PNG_BASE64, 'base64')
  }
  return cachedEmailBrandIconPng
}

const BUILTIN_MODEL_NAMES: Record<string, string> = {
  'default-logistic': 'Default Logistic Regression',
  'default-svm': 'Default Linear SVM',
  'default-forest': 'Default Random Forest',
  'default-bayes': 'Default Complement Naive Bayes',
}

const tehranFormatter = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'Asia/Tehran',
  year: 'numeric',
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
  calendar: 'gregory',
})

export function formatTehranTimestamp(input: string | Date): string {
  const date = input instanceof Date ? input : new Date(input)
  if (Number.isNaN(date.getTime())) return typeof input === 'string' ? input : 'Unknown'
  return tehranFormatter.format(date)
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

export function escapeTelegramHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function severityMeta(riskPct: number): { label: string; emoji: string; bg: string; fg: string; border: string } {
  if (riskPct >= 90) {
    return { label: 'CRITICAL', emoji: '🔴', bg: '#3b0d19', fg: '#fda4af', border: '#9f1239' }
  }
  if (riskPct >= 70) {
    return { label: 'HIGH', emoji: '🟠', bg: '#3b2009', fg: '#fcd34d', border: '#b45309' }
  }
  if (riskPct >= 50) {
    return { label: 'MODERATE', emoji: '🟡', bg: '#172554', fg: '#93c5fd', border: '#1d4ed8' }
  }
  return { label: 'LOW', emoji: '🟢', bg: '#062c22', fg: '#6ee7b7', border: '#047857' }
}

export function resolveModelLabel(detector?: string | null, modelNames?: Record<string, string>): string {
  const id = detector?.trim()
  if (!id) return BUILTIN_MODEL_NAMES['default-logistic']
  if (modelNames && Object.hasOwn(modelNames, id) && modelNames[id]) return modelNames[id]
  if (Object.hasOwn(BUILTIN_MODEL_NAMES, id)) return BUILTIN_MODEL_NAMES[id]
  return id
}

function sanitizeHeaderValue(value: string, maxLen = 220): string {
  return value.replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLen)
}

function truncateText(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text
  return text.slice(0, maxLen - 1) + '…'
}

function wrapEnterpriseEmailHtml(options: {
  preheader: string
  categoryLabel: string
  badgeText: string
  badgeBg: string
  badgeFg: string
  badgeBorder: string
  heading: string
  subheading: string
  bodyHtml: string
  footerNote: string
}): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtml(options.heading)}</title>
</head>
<body style="margin:0;padding:0;background-color:#0b0e14;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#e2e8f0;-webkit-font-smoothing:antialiased;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">${escapeHtml(options.preheader)}</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#0b0e14;padding:28px 14px;">
    <tr>
      <td align="center">
        <table role="presentation" width="620" cellspacing="0" cellpadding="0" border="0" style="width:100%;max-width:620px;background-color:#111622;border:1px solid #1e293b;border-radius:14px;overflow:hidden;">
          <!-- Brand Header -->
          <tr>
            <td style="padding:20px 26px;background:linear-gradient(135deg,#0f172a 0%,#141d2e 100%);border-bottom:1px solid #1e293b;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
                <tr>
                  <td style="vertical-align:middle;">
                    <img src="cid:${EMAIL_BRAND_ICON_CID}" width="28" height="28" alt="SQL-Sniffer" style="display:inline-block;width:28px;height:28px;border-radius:8px;vertical-align:middle;margin-right:10px;border:0;outline:none;text-decoration:none;" />
                    <span style="font-size:16px;font-weight:700;color:#f8fafc;letter-spacing:-0.02em;vertical-align:middle;">SQL<span style="color:#60a5fa;">-Sniffer</span></span>
                    <span style="font-size:12px;color:#64748b;margin-left:10px;vertical-align:middle;">${escapeHtml(options.categoryLabel)}</span>
                  </td>
                  <td align="right" style="vertical-align:middle;">
                    <span style="display:inline-block;padding:4px 10px;border-radius:6px;background-color:${options.badgeBg};border:1px solid ${options.badgeBorder};color:${options.badgeFg};font-size:11px;font-weight:700;letter-spacing:0.04em;">${escapeHtml(options.badgeText)}</span>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- Hero Title -->
          <tr>
            <td style="padding:24px 26px 14px 26px;">
              <h1 style="margin:0 0 6px 0;font-size:20px;line-height:1.3;font-weight:700;color:#f8fafc;letter-spacing:-0.02em;">${escapeHtml(options.heading)}</h1>
              <p style="margin:0;font-size:13.5px;line-height:1.55;color:#94a3b8;">${escapeHtml(options.subheading)}</p>
            </td>
          </tr>
          <!-- Body Content -->
          <tr>
            <td style="padding:8px 26px 24px 26px;">
              ${options.bodyHtml}
            </td>
          </tr>
          <!-- Footer -->
          <tr>
            <td style="padding:16px 26px;background-color:#0d111a;border-top:1px solid #1e293b;">
              <p style="margin:0;font-size:11.5px;line-height:1.5;color:#64748b;">
                ${escapeHtml(options.footerNote)}
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`
}

function renderKeyValueRows(rows: Array<[string, string, boolean?]>): string {
  const trs = rows
    .map(([label, value, mono], idx) => {
      const borderTop = idx === 0 ? '' : 'border-top:1px solid #1e293b;'
      const font = mono
        ? "font-family:'JetBrains Mono',SFMono-Regular,Consolas,monospace;font-size:12.5px;"
        : 'font-size:13px;'
      return `<tr>
        <td style="padding:9px 14px;${borderTop}width:36%;color:#94a3b8;font-size:12.5px;font-weight:500;vertical-align:top;">${escapeHtml(label)}</td>
        <td style="padding:9px 14px;${borderTop}color:#f1f5f9;${font}word-break:break-word;vertical-align:top;">${escapeHtml(value)}</td>
      </tr>`
    })
    .join('')
  return `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;border-collapse:separate;overflow:hidden;">${trs}</table>`
}

export function resolveEventOrigin(
  event: Pick<StoredEvent, 'source' | 'log_source' | 'log_path'>,
): string {
  if (event.source === 'monitor' || event.source === 'access_log' || Boolean(event.log_path)) {
    if (event.log_source?.trim()) return `Log Monitor - ${event.log_source.trim()}`
    if (event.log_path?.trim()) return `Log Monitor - ${event.log_path.trim()}`
    return 'Server Log Monitor'
  }
  if (event.source === 'console') return 'Console Test'
  if (event.log_source?.trim()) return event.log_source.trim()
  return 'Query Scan'
}

export function formatAlertEmail(
  event: Omit<StoredEvent, 'id' | 'record_key'> & { id?: number | string },
  modelNames?: Record<string, string>,
): RenderedEmail {
  const riskPct = Math.max(0, Math.min(100, Number(event.confidence || 0) * 100))
  const sev = severityMeta(riskPct)
  const attackType = event.attack_type?.trim() || 'Suspicious SQL Pattern'
  const endpoint = [event.method?.trim(), event.path?.trim()].filter(Boolean).join(' ') || 'Direct query scan'
  const location = [event.city, event.region, event.country].filter(Boolean).join(', ') || 'Unknown'
  const tehranTime = formatTehranTimestamp(event.ts || new Date())
  const modelName = resolveModelLabel(event.detector, modelNames)
  const originLabel = resolveEventOrigin(event)
  const domain = event.domain?.trim() || null
  const payload = truncateText(event.query || '', 1500)

  const subject = sanitizeHeaderValue(
    `[SQL-Sniffer - ${sev.label} ${riskPct.toFixed(1)}%] ${attackType} on ${domain ? `${domain} ` : ''}${endpoint}`,
  )

  const kpiStrip = `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-bottom:16px;">
    <tr>
      <td width="33%" style="padding:12px 14px;background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;">
        <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:0.04em;">Risk Score</div>
        <div style="margin-top:4px;font-size:20px;font-weight:700;color:${sev.fg};font-family:'JetBrains Mono',Consolas,monospace;">${riskPct.toFixed(1)}%</div>
      </td>
      <td width="10" style="width:10px;">&nbsp;</td>
      <td width="33%" style="padding:12px 14px;background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;">
        <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:0.04em;">Source IP</div>
        <div style="margin-top:4px;font-size:14px;font-weight:600;color:#f8fafc;font-family:'JetBrains Mono',Consolas,monospace;">${escapeHtml(event.source_ip || 'Unknown')}</div>
      </td>
      <td width="10" style="width:10px;">&nbsp;</td>
      <td width="33%" style="padding:12px 14px;background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;">
        <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:0.04em;">Attack Type</div>
        <div style="margin-top:4px;font-size:13px;font-weight:600;color:#f8fafc;">${escapeHtml(attackType)}</div>
      </td>
    </tr>
  </table>`

  const detailsTable = renderKeyValueRows([
    ['Origin / Source', originLabel, false],
    ...(domain ? ([['Domain / Site', domain, true]] as Array<[string, string, boolean]>) : []),
    ['Endpoint', endpoint, true],
    ['Detector Model', modelName, false],
    ['Estimated Location', location, false],
    ['Recorded (Tehran)', `${tehranTime} - Asia/Tehran`, false],
    ['Recorded (UTC)', event.ts || 'Unknown', true],
    ...(event.log_path ? ([['Log File Path', event.log_path, true]] as Array<[string, string, boolean]>) : []),
    ...(event.user_agent ? ([['User-Agent', truncateText(event.user_agent, 180), true]] as Array<[string, string, boolean]>) : []),
  ])

  const payloadBlock = `<div style="margin-top:16px;">
    <div style="font-size:11.5px;font-weight:600;color:#94a3b8;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">Captured Payload</div>
    <div style="padding:12px 14px;background-color:#080b11;border:1px solid #1e293b;border-left:3px solid ${sev.border};border-radius:8px;font-family:'JetBrains Mono',SFMono-Regular,Consolas,monospace;font-size:12.5px;line-height:1.55;color:#e2e8f0;white-space:pre-wrap;word-break:break-all;">${escapeHtml(payload)}</div>
  </div>`

  const html = wrapEnterpriseEmailHtml({
    preheader: `${sev.label} (${riskPct.toFixed(1)}%) ${attackType} from ${event.source_ip || 'Unknown'} on ${endpoint}`,
    categoryLabel: 'Security Alert',
    badgeText: `${sev.label} - ${riskPct.toFixed(1)}%`,
    badgeBg: sev.bg,
    badgeFg: sev.fg,
    badgeBorder: sev.border,
    heading: 'Suspicious SQL Injection Detected',
    subheading: `${attackType} detected on ${domain ? `${domain} ` : ''}${endpoint} (${originLabel}) by ${modelName}.`,
    bodyHtml: kpiStrip + detailsTable + payloadBlock,
    footerNote: 'SQL-Sniffer Intrusion Detection Console - Automated real-time security notification. Inspect full context in the dashboard Event Log.',
  })

  const text = [
    `SQL-SNIFFER SECURITY ALERT [${sev.label} - ${riskPct.toFixed(1)}%]`,
    `Attack type: ${attackType}`,
    `Origin / Source: ${originLabel}`,
    ...(domain ? [`Domain / Site: ${domain}`] : []),
    `Endpoint: ${endpoint}`,
    `Source IP: ${event.source_ip || 'Unknown'}`,
    `Location: ${location}`,
    `Detector model: ${modelName}`,
    `Recorded (Tehran): ${tehranTime}`,
    `Recorded (UTC): ${event.ts || 'Unknown'}`,
    ...(event.log_path ? [`Log File Path: ${event.log_path}`] : []),
    ...(event.user_agent ? [`User-Agent: ${event.user_agent}`] : []),
    '',
    'Captured Payload:',
    payload,
  ].join('\n')

  return { subject, text, html }
}

export function formatAlertTelegram(
  event: Omit<StoredEvent, 'id' | 'record_key'> & { id?: number | string },
  modelNames?: Record<string, string>,
): RenderedTelegramMessage {
  const riskPct = Math.max(0, Math.min(100, Number(event.confidence || 0) * 100))
  const sev = severityMeta(riskPct)
  const attackType = event.attack_type?.trim() || 'Suspicious SQL Pattern'
  const endpoint = [event.method?.trim(), event.path?.trim()].filter(Boolean).join(' ') || 'Direct scan'
  const sourceIp = event.source_ip || 'Unknown'
  const countrySuffix = event.country ? ` (${event.country})` : ''
  const location = [event.city, event.region, event.country].filter(Boolean).join(', ') || 'Unknown'
  const tehranTime = formatTehranTimestamp(event.ts || new Date())
  const modelName = resolveModelLabel(event.detector, modelNames)
  const originLabel = resolveEventOrigin(event)
  const domain = event.domain?.trim() || null
  const payload = truncateText(event.query || '', 1200)

  const compactHtml = [
    `🛡 <b>SQL-Sniffer - Security Alert</b>`,
    `${sev.emoji} <b>${sev.label}</b> - Risk <code>${riskPct.toFixed(1)}%</code>`,
    '',
    `<b>Attack:</b> ${escapeTelegramHtml(attackType)}`,
    `<b>Origin:</b> ${escapeTelegramHtml(originLabel)}`,
    ...(domain ? [`<b>Domain:</b> <code>${escapeTelegramHtml(domain)}</code>`] : []),
    `<b>Source IP:</b> <code>${escapeTelegramHtml(sourceIp)}</code>${escapeTelegramHtml(countrySuffix)}`,
    `<b>Endpoint:</b> <code>${escapeTelegramHtml(endpoint)}</code>`,
    `<b>Time:</b> ${escapeTelegramHtml(tehranTime)} - Tehran`,
  ].join('\n')

  const expandedLines = [
    `🛡 <b>SQL-Sniffer - Security Alert (Details)</b>`,
    `${sev.emoji} <b>${sev.label}</b> - Risk <code>${riskPct.toFixed(2)}%</code>`,
    '',
    `<b>Attack type:</b> ${escapeTelegramHtml(attackType)}`,
    `<b>Verdict:</b> ${escapeTelegramHtml(event.verdict || 'Suspicious')}`,
    `<b>Origin / Source:</b> ${escapeTelegramHtml(originLabel)}`,
    ...(domain ? [`<b>Domain / Site:</b> <code>${escapeTelegramHtml(domain)}</code>`] : []),
    `<b>Detector model:</b> ${escapeTelegramHtml(modelName)}`,
    `<b>Source IP:</b> <code>${escapeTelegramHtml(sourceIp)}</code>`,
    `<b>Location:</b> ${escapeTelegramHtml(location)}`,
    `<b>Endpoint:</b> <code>${escapeTelegramHtml(endpoint)}</code>`,
    ...(event.log_path ? [`<b>Log Path:</b> <code>${escapeTelegramHtml(event.log_path)}</code>`] : []),
    ...(event.user_agent ? [`<b>User-Agent:</b> <code>${escapeTelegramHtml(truncateText(event.user_agent, 140))}</code>`] : []),
    `<b>Recorded (Tehran):</b> ${escapeTelegramHtml(tehranTime)}`,
    `<b>Recorded (UTC):</b> <code>${escapeTelegramHtml(event.ts || 'Unknown')}</code>`,
    '',
    `<b>Captured Payload:</b>`,
    `<pre>${escapeTelegramHtml(payload)}</pre>`,
  ]

  return {
    compactHtml,
    expandedHtml: expandedLines.join('\n'),
    expandButtonLabel: '🔍 Show details',
    collapseButtonLabel: '▲ Hide details',
  }
}

export interface CooldownNoticeMeta {
  channelLabel: string
  burstCount: number
  windowSeconds: number
  cooldownSeconds: number
  lastSourceIp?: string | null
  lastDomain?: string | null
  triggeredAt?: Date
}

export function formatCooldownNoticeEmail(meta: CooldownNoticeMeta): RenderedEmail {
  const triggeredAt = meta.triggeredAt ?? new Date()
  const tehranTime = formatTehranTimestamp(triggeredAt)
  const subject = sanitizeHeaderValue(
    `[SQL-Sniffer - Cooldown Active] ${meta.channelLabel} alerts paused for ${meta.cooldownSeconds}s due to high attack volume`,
  )

  const detailsTable = renderKeyValueRows([
    ['Channel', meta.channelLabel, false],
    ['Trigger Threshold', `${meta.burstCount} alerts within ${meta.windowSeconds}s`, true],
    ['Cooldown Duration', `${meta.cooldownSeconds} seconds`, true],
    ...(meta.lastSourceIp ? ([['Latest Source IP', meta.lastSourceIp, true]] as Array<[string, string, boolean]>) : []),
    ...(meta.lastDomain ? ([['Latest Domain', meta.lastDomain, true]] as Array<[string, string, boolean]>) : []),
    ['Activated (Tehran)', `${tehranTime} - Asia/Tehran`, false],
  ])

  const html = wrapEnterpriseEmailHtml({
    preheader: `${meta.channelLabel} notifications paused for ${meta.cooldownSeconds}s after ${meta.burstCount} alerts in ${meta.windowSeconds}s.`,
    categoryLabel: 'Alert Protection',
    badgeText: `COOLDOWN - ${meta.cooldownSeconds}s`,
    badgeBg: '#3b2009',
    badgeFg: '#fcd34d',
    badgeBorder: '#b45309',
    heading: `${meta.channelLabel} Alert Cooldown Activated`,
    subheading: `High SQL injection alert volume (${meta.burstCount} alerts in ${meta.windowSeconds}s) triggered temporary alert throttling for ${meta.cooldownSeconds} seconds to protect delivery limits. All incoming events continue to be recorded in the SQL-Sniffer dashboard.`,
    bodyHtml: detailsTable,
    footerNote: 'SQL-Sniffer Intrusion Detection Console - Alerts will resume automatically once the cooldown window ends.',
  })

  const text = [
    `SQL-SNIFFER - ${meta.channelLabel.toUpperCase()} ALERT COOLDOWN ACTIVATED`,
    `High alert volume (${meta.burstCount} alerts in ${meta.windowSeconds}s) triggered a ${meta.cooldownSeconds}s cooldown to prevent delivery throttling.`,
    ...(meta.lastSourceIp ? [`Latest Source IP: ${meta.lastSourceIp}`] : []),
    ...(meta.lastDomain ? [`Latest Domain: ${meta.lastDomain}`] : []),
    `Activated (Tehran): ${tehranTime}`,
    'Detection and event logging continue normally in the dashboard; notifications will resume automatically after cooldown.',
  ].join('\n')

  return { subject, text, html }
}

export function formatCooldownNoticeTelegram(meta: CooldownNoticeMeta): RenderedTelegramMessage {
  const triggeredAt = meta.triggeredAt ?? new Date()
  const tehranTime = formatTehranTimestamp(triggeredAt)

  const compactHtml = [
    `⚠️ <b>SQL-Sniffer - Alert Cooldown Activated</b>`,
    '',
    `High SQLi alert volume (<code>${meta.burstCount}</code> alerts in <code>${meta.windowSeconds}s</code>) reached the safe burst limit.`,
    `<b>${escapeTelegramHtml(meta.channelLabel)} alerts are temporarily paused for <code>${meta.cooldownSeconds}s</code></b> to avoid provider throttling.`,
    `Monitoring continues normally on the dashboard.`,
  ].join('\n')

  const expandedHtml = [
    `⚠️ <b>SQL-Sniffer - Alert Cooldown Activated (Details)</b>`,
    '',
    `<b>Channel:</b> ${escapeTelegramHtml(meta.channelLabel)}`,
    `<b>Burst threshold:</b> <code>${meta.burstCount}</code> alerts / <code>${meta.windowSeconds}s</code>`,
    `<b>Cooldown duration:</b> <code>${meta.cooldownSeconds}s</code>`,
    ...(meta.lastSourceIp ? [`<b>Latest Source IP:</b> <code>${escapeTelegramHtml(meta.lastSourceIp)}</code>`] : []),
    ...(meta.lastDomain ? [`<b>Latest Domain:</b> <code>${escapeTelegramHtml(meta.lastDomain)}</code>`] : []),
    `<b>Activated (Tehran):</b> ${escapeTelegramHtml(tehranTime)}`,
    '',
    `All suspicious requests remain logged in the SQL-Sniffer Event Log. Real-time notifications resume automatically when cooldown expires.`,
  ].join('\n')

  return {
    compactHtml,
    expandedHtml,
    expandButtonLabel: '🔍 Show details',
    collapseButtonLabel: '▲ Hide details',
  }
}

export function formatExportEmail(meta: ExportReportMeta): RenderedEmail {
  const generatedAt = meta.generatedAt ?? new Date()
  const tehranTime = formatTehranTimestamp(generatedAt)
  const isBackup = meta.kind === 'backup'
  const formatsLabel = meta.files.map((f) => f.format.toUpperCase()).join(', ') || 'None'
  const attackRate = meta.totalRecords > 0 ? (meta.suspiciousCount / meta.totalRecords) * 100 : 0

  const title =
    meta.title ||
    (isBackup
      ? meta.trigger === 'scheduled'
        ? 'Scheduled Records Backup'
        : 'Manual Records Backup'
      : 'Security Detection Records Export')

  const subject = sanitizeHeaderValue(
    isBackup
      ? `SQL-Sniffer - ${title} (${meta.totalRecords.toLocaleString()} records - ${formatsLabel})`
      : `SQL-Sniffer - Event Records Export (${meta.totalRecords.toLocaleString()} records - ${formatsLabel})`,
  )

  const kpiStrip = `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-bottom:16px;">
    <tr>
      <td width="24%" style="padding:11px 12px;background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;">
        <div style="font-size:10.5px;color:#94a3b8;text-transform:uppercase;">Total</div>
        <div style="margin-top:4px;font-size:19px;font-weight:700;color:#38bdf8;font-family:'JetBrains Mono',Consolas,monospace;">${meta.totalRecords.toLocaleString()}</div>
      </td>
      <td width="8" style="width:8px;">&nbsp;</td>
      <td width="24%" style="padding:11px 12px;background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;">
        <div style="font-size:10.5px;color:#94a3b8;text-transform:uppercase;">Suspicious</div>
        <div style="margin-top:4px;font-size:19px;font-weight:700;color:#fb7185;font-family:'JetBrains Mono',Consolas,monospace;">${meta.suspiciousCount.toLocaleString()}</div>
      </td>
      <td width="8" style="width:8px;">&nbsp;</td>
      <td width="24%" style="padding:11px 12px;background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;">
        <div style="font-size:10.5px;color:#94a3b8;text-transform:uppercase;">Normal</div>
        <div style="margin-top:4px;font-size:19px;font-weight:700;color:#34d399;font-family:'JetBrains Mono',Consolas,monospace;">${meta.normalCount.toLocaleString()}</div>
      </td>
      <td width="8" style="width:8px;">&nbsp;</td>
      <td width="24%" style="padding:11px 12px;background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;">
        <div style="font-size:10.5px;color:#94a3b8;text-transform:uppercase;">Alerted</div>
        <div style="margin-top:4px;font-size:19px;font-weight:700;color:#fbbf24;font-family:'JetBrains Mono',Consolas,monospace;">${meta.alertedCount.toLocaleString()}</div>
      </td>
    </tr>
  </table>`

  const metaRows: Array<[string, string, boolean?]> = [
    ['Generated (Tehran)', `${tehranTime} - Asia/Tehran`, false],
    ['Attack Rate', `${attackRate.toFixed(1)}%${meta.peakRiskPct !== undefined ? ` (Peak risk ${meta.peakRiskPct.toFixed(1)}%)` : ''}`, true],
    ['Attached Formats', formatsLabel, true],
  ]
  if (meta.scheduleSummary) {
    metaRows.push(['Backup Schedule', meta.scheduleSummary, false])
  }
  if (meta.appliedFilters && Object.keys(meta.appliedFilters).length > 0) {
    const filterDesc = Object.entries(meta.appliedFilters)
      .map(([k, v]) => `${k}: ${v}`)
      .join(' - ')
    metaRows.push(['Applied Filters', filterDesc, false])
  }
  if (meta.topAttackTypes?.length) {
    metaRows.push([
      'Top Attack Types',
      meta.topAttackTypes
        .slice(0, 4)
        .map((a) => `${a.type} (${a.count})`)
        .join(', '),
      false,
    ])
  }
  if (meta.topSourceIps?.length) {
    metaRows.push([
      'Top Flagged IPs',
      meta.topSourceIps
        .slice(0, 4)
        .map((i) => `${i.ip} (${i.count})`)
        .join(', '),
      true,
    ])
  }

  const filesHtml = meta.files.length
    ? `<div style="margin-top:16px;">
        <div style="font-size:11.5px;font-weight:600;color:#94a3b8;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">Attached Files (${meta.files.length})</div>
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#0d121d;border:1px solid #1e293b;border-radius:10px;border-collapse:separate;overflow:hidden;">
          ${meta.files
            .map(
              (f, idx) => `<tr>
                <td style="padding:9px 14px;${idx ? 'border-top:1px solid #1e293b;' : ''}font-family:'JetBrains Mono',Consolas,monospace;font-size:12.5px;color:#f1f5f9;">${escapeHtml(f.filename)}</td>
                <td align="right" style="padding:9px 14px;${idx ? 'border-top:1px solid #1e293b;' : ''}font-size:11.5px;color:#93c5fd;font-weight:600;white-space:nowrap;">${escapeHtml(f.format.toUpperCase())} - ${escapeHtml(formatBytes(f.sizeBytes))}</td>
              </tr>`,
            )
            .join('')}
        </table>
      </div>`
    : ''

  const html = wrapEnterpriseEmailHtml({
    preheader: `${meta.totalRecords.toLocaleString()} records (${meta.suspiciousCount} suspicious, ${meta.normalCount} normal) attached as ${formatsLabel}.`,
    categoryLabel: isBackup ? 'Backup Service' : 'Records Export',
    badgeText: `${meta.totalRecords.toLocaleString()} RECORDS`,
    badgeBg: '#172554',
    badgeFg: '#93c5fd',
    badgeBorder: '#1d4ed8',
    heading: title,
    subheading: `Attached ${meta.files.length} file${meta.files.length === 1 ? '' : 's'} covering ${meta.totalRecords.toLocaleString()} detection event${meta.totalRecords === 1 ? '' : 's'}.`,
    bodyHtml: kpiStrip + renderKeyValueRows(metaRows) + filesHtml,
    footerNote: isBackup
      ? 'SQL-Sniffer Scheduled Backup Service - Automated archival delivery.'
      : 'SQL-Sniffer Intrusion Detection Console - Requested event export delivery.',
  })

  const text = [
    `SQL-SNIFFER - ${title.toUpperCase()}`,
    `Generated (Tehran): ${tehranTime}`,
    `Records: ${meta.totalRecords} total (${meta.suspiciousCount} suspicious, ${meta.normalCount} normal, ${meta.alertedCount} alerted)`,
    `Formats: ${formatsLabel}`,
    ...(meta.scheduleSummary ? [`Schedule: ${meta.scheduleSummary}`] : []),
    ...(meta.appliedFilters && Object.keys(meta.appliedFilters).length
      ? [`Filters: ${Object.entries(meta.appliedFilters).map(([k, v]) => `${k}=${v}`).join(', ')}`]
      : []),
    '',
    'Attachments:',
    ...meta.files.map((f) => `- ${f.filename} (${f.format.toUpperCase()}, ${formatBytes(f.sizeBytes)})`),
  ].join('\n')

  return { subject, text, html }
}

export function formatExportTelegram(meta: ExportReportMeta): RenderedTelegramMessage {
  const generatedAt = meta.generatedAt ?? new Date()
  const tehranTime = formatTehranTimestamp(generatedAt)
  const isBackup = meta.kind === 'backup'
  const formatsLabel = meta.files.map((f) => f.format.toUpperCase()).join(', ') || 'None'
  const attackRate = meta.totalRecords > 0 ? (meta.suspiciousCount / meta.totalRecords) * 100 : 0
  const heading = isBackup
    ? meta.trigger === 'scheduled'
      ? '🗄 <b>SQL-Sniffer - Scheduled Backup</b>'
      : '🗄 <b>SQL-Sniffer - Manual Backup</b>'
    : '📦 <b>SQL-Sniffer - Records Export</b>'

  const compactHtml = [
    heading,
    `<b>Records:</b> <code>${meta.totalRecords.toLocaleString()}</code> total - 🔴 <code>${meta.suspiciousCount.toLocaleString()}</code> suspicious - 🟢 <code>${meta.normalCount.toLocaleString()}</code> normal`,
    `<b>Formats:</b> <code>${escapeTelegramHtml(formatsLabel)}</code>`,
    `<b>Time:</b> ${escapeTelegramHtml(tehranTime)} - Tehran`,
  ].join('\n')

  const expandedLines = [
    `${heading} <i>(Details)</i>`,
    `<b>Total records:</b> <code>${meta.totalRecords.toLocaleString()}</code>`,
    `<b>Breakdown:</b> 🔴 <code>${meta.suspiciousCount.toLocaleString()}</code> suspicious (${attackRate.toFixed(1)}%) - 🟢 <code>${meta.normalCount.toLocaleString()}</code> normal - 🔔 <code>${meta.alertedCount.toLocaleString()}</code> alerted`,
    ...(meta.peakRiskPct !== undefined ? [`<b>Peak risk score:</b> <code>${meta.peakRiskPct.toFixed(1)}%</code>`] : []),
    ...(meta.scheduleSummary ? [`<b>Schedule:</b> ${escapeTelegramHtml(meta.scheduleSummary)}`] : []),
    ...(meta.appliedFilters && Object.keys(meta.appliedFilters).length
      ? [
          `<b>Filters:</b> ${escapeTelegramHtml(
            Object.entries(meta.appliedFilters)
              .map(([k, v]) => `${k}: ${v}`)
              .join(' - '),
          )}`,
        ]
      : []),
    ...(meta.topAttackTypes?.length
      ? [
          `<b>Top attacks:</b> ${escapeTelegramHtml(
            meta.topAttackTypes
              .slice(0, 4)
              .map((a) => `${a.type} (${a.count})`)
              .join(', '),
          )}`,
        ]
      : []),
    ...(meta.topSourceIps?.length
      ? [
          `<b>Top IPs:</b> ${meta.topSourceIps
            .slice(0, 4)
            .map((i) => `<code>${escapeTelegramHtml(i.ip)}</code> (${i.count})`)
            .join(', ')}`,
        ]
      : []),
    `<b>Generated (Tehran):</b> ${escapeTelegramHtml(tehranTime)}`,
    ...(meta.files.length
      ? [
          '',
          `<b>Attached files (${meta.files.length}):</b>`,
          ...meta.files.map(
            (f) => `• <code>${escapeTelegramHtml(f.filename)}</code> (${escapeTelegramHtml(f.format.toUpperCase())}, ${escapeTelegramHtml(formatBytes(f.sizeBytes))})`,
          ),
        ]
      : []),
  ]

  return {
    compactHtml,
    expandedHtml: expandedLines.join('\n'),
    expandButtonLabel: '🔍 Show details',
    collapseButtonLabel: '▲ Hide details',
  }
}
