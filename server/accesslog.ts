import { appendFileSync, mkdirSync } from 'node:fs'
import { isIP } from 'node:net'
import { dirname } from 'node:path'

export const INLINE_SCAN_REFERER = 'sql-sniffer:inline-scan'

const INLINE_SCAN_RE = /"\s+\d{3}\s+\d+\s+"(?:sql-sniffer:inline-scan|sqlinsight:inline-scan)"\s+"/
const LOG_REQUEST_RE = /^(?:([A-Za-z0-9._-]+(?::\d{1,5})?)\s+)?([\dA-Fa-f:.]+) \S+ \S+ \[[^\]]+\] "([A-Z]{1,12}) (\S+) HTTP\/[^"]+"/
const LOG_REFERER_RE = /"\s+\d{3}\s+(?:\d+|-)\s+"([^"]*)"\s+"/
const LOG_TIMESTAMP_RE = /\[([^\]]+)\]/

export function normalizeDomain(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null
  let value = raw.trim().toLowerCase()
  if (!value || value === '-' || value === '_' || value === '*') return null
  if (/^https?:\/\//i.test(value)) {
    try {
      value = new URL(value).hostname.toLowerCase()
    } catch {
      return null
    }
  } else {
    value = value.replace(/:\d{1,5}$/, '')
  }
  value = value.replace(/\.+$/, '')
  if (!value || value.length > 253) return null
  if (value === 'localhost' || value.endsWith('.localhost') || isIP(value)) return null
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(value)) {
    return null
  }
  return value
}

const MONTHS: Record<string, string> = {
  Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06',
  Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12',
}

const CONTROL_CHARS_RE = /[\r\n\t\x00-\x1f\x7f]+/g

function sanitizeLogToken(value: string, maxLen: number, replaceQuotesWith = "'"): string {
  return String(value ?? '')
    .replace(CONTROL_CHARS_RE, ' ')
    .replace(/"/g, replaceQuotesWith)
    .trim()
    .slice(0, maxLen)
}

export function formatAccessLog(
  ip: string,
  method: string,
  path: string,
  status = 200,
  size = 512,
  userAgent = '-',
  referer = '-',
  now = new Date(),
): string {
  const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
  const dd = String(now.getUTCDate()).padStart(2, '0')
  const mon = monthNames[now.getUTCMonth()]
  const yyyy = now.getUTCFullYear()
  const hh = String(now.getUTCHours()).padStart(2, '0')
  const mm = String(now.getUTCMinutes()).padStart(2, '0')
  const ss = String(now.getUTCSeconds()).padStart(2, '0')
  const ts = `${dd}/${mon}/${yyyy}:${hh}:${mm}:${ss} +0000`

  const cleanIpRaw = sanitizeLogToken(ip, 64)
  const cleanIp = isIP(cleanIpRaw) ? cleanIpRaw : '-'
  const cleanMethodRaw = sanitizeLogToken(method, 12).toUpperCase()
  const cleanMethod = /^[A-Z]{1,12}$/.test(cleanMethodRaw) ? cleanMethodRaw : 'GET'
  const cleanPath =
    sanitizeLogToken(path, 2048, '%22').replace(/\s+/g, '%20') || '/'
  const cleanReferer = sanitizeLogToken(referer, 256) || '-'
  const cleanUa = sanitizeLogToken(userAgent, 512) || '-'
  const cleanStatus = Number.isFinite(status) ? Math.max(100, Math.min(599, Math.trunc(status))) : 200
  const cleanSize = Number.isFinite(size) ? Math.max(0, Math.trunc(size)) : 0

  return `${cleanIp} - - [${ts}] "${cleanMethod} ${cleanPath} HTTP/1.1" ${cleanStatus} ${cleanSize} "${cleanReferer}" "${cleanUa}"\n`
}

export function writeAccessLog(
  logPath: string,
  ip: string,
  method: string,
  path: string,
  userAgent = '-',
  referer = INLINE_SCAN_REFERER,
): string {
  const line = formatAccessLog(ip, method, path, 200, 512, userAgent, referer)
  try {
    mkdirSync(dirname(logPath), { recursive: true })
    appendFileSync(logPath, line, 'utf8')
  } catch {
    // Ephemeral / read-only container directory: keep formatted line for event details.
  }
  return line
}

export function isInlineScan(line: string): boolean {
  return INLINE_SCAN_RE.test(line)
}

export function parseRequestLine(
  line: string,
): { method: string; target: string; ip: string; domain: string | null } | null {
  const match = LOG_REQUEST_RE.exec(line)
  if (!match) return null
  const [, vhostPrefix, ip, method, target] = match
  if (!isIP(ip)) return null

  let domain = normalizeDomain(vhostPrefix)
  if (!domain && /^https?:\/\//i.test(target)) {
    domain = normalizeDomain(target)
  }
  if (!domain) {
    const refMatch = LOG_REFERER_RE.exec(line)
    const referer = refMatch?.[1]?.trim()
    if (referer && referer !== '-' && referer !== INLINE_SCAN_REFERER) {
      domain = normalizeDomain(referer)
    }
  }

  return { method, target, ip, domain }
}

export function extractTimestamp(line: string): string | null {
  const match = LOG_TIMESTAMP_RE.exec(line)
  if (!match) return null
  const parsed = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$/.exec(match[1])
  if (!parsed) return null
  const [, dd, mon, yyyy, hh, mm, ss, tz] = parsed
  const monthNum = MONTHS[mon]
  if (!monthNum) return null
  const tzIso = `${tz.slice(0, 3)}:${tz.slice(3)}`
  const dt = new Date(`${yyyy}-${monthNum}-${dd}T${hh}:${mm}:${ss}${tzIso}`)
  if (Number.isNaN(dt.getTime())) return null
  return dt.toISOString().replace(/\.\d{3}Z$/, 'Z')
}

export function extractUserAgent(line: string): string | null {
  const parts = line.split('"')
  return parts.length >= 6 ? parts[parts.length - 2] : null
}
