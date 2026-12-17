import { createHash } from 'node:crypto'
import { accessSync, constants as fsConstants, existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { basename, delimiter, isAbsolute, join, resolve } from 'node:path'
import { normalizeDomain } from './accesslog.ts'

export type WebServerKind = 'nginx' | 'apache' | 'httpd' | 'openresty' | 'caddy' | 'lighttpd' | 'haproxy' | 'local' | 'custom'
export type LogSourceOrigin = 'discovered' | 'configured' | 'env' | 'custom'

export interface DiscoveredLogSource {
  id: string
  label: string
  server: WebServerKind
  server_label: string
  path: string
  origin: LogSourceOrigin
  exists: boolean
  readable: boolean
  domain?: string | null
}

export interface DetectedWebServer {
  id: WebServerKind
  name: string
  installed: boolean
  log_count: number
  readable_count: number
}

export interface CustomLogSourceEntry {
  id: string
  label: string
  path: string
}

export interface LogDiscoveryResult {
  detected_servers: DetectedWebServer[]
  sources: DiscoveredLogSource[]
  scanned_at: string
}

export interface LogDiscoveryOptions {
  baseDir: string
  defaultLogPath: string
  envSources?: string
  customSources?: CustomLogSourceEntry[]
  /** Override filesystem roots for deterministic unit tests */
  fsRoots?: {
    etcDir?: string
    varLogDir?: string
    binDirs?: string[]
  }
}

const SERVER_META: Record<WebServerKind, string> = {
  nginx: 'Nginx',
  apache: 'Apache2',
  httpd: 'Apache httpd',
  openresty: 'OpenResty',
  caddy: 'Caddy',
  lighttpd: 'Lighttpd',
  haproxy: 'HAProxy',
  local: 'Local App',
  custom: 'Custom',
}

const BLOCKED_PATH_PREFIXES = ['/proc', '/sys', '/dev', '/root']
const BLOCKED_PATH_PATTERNS = [
  /^\/etc\/(?:shadow|gshadow|passwd|sudoers|ssh\/|ssl\/private)/i,
  /\/\.ssh\//i,
  /\.(?:pem|key|p12|pfx|env)$/i,
]

export function makeSourceId(prefix: string, filePath: string): string {
  const hash = createHash('sha256').update(filePath).digest('hex').slice(0, 10)
  return `${prefix}-${hash}`
}

export function isReadableRegularFile(filePath: string): { exists: boolean; readable: boolean } {
  try {
    const st = statSync(filePath)
    if (!st.isFile()) return { exists: true, readable: false }
    try {
      accessSync(filePath, fsConstants.R_OK)
      return { exists: true, readable: true }
    } catch {
      return { exists: true, readable: false }
    }
  } catch {
    return { exists: false, readable: false }
  }
}

export function inferServerFromPath(filePath: string, fallback: WebServerKind = 'custom'): WebServerKind {
  const lower = filePath.toLowerCase()
  if (lower.includes('openresty')) return 'openresty'
  if (lower.includes('nginx')) return 'nginx'
  if (lower.includes('apache2') || lower.includes('apache')) return 'apache'
  if (lower.includes('httpd')) return 'httpd'
  if (lower.includes('caddy')) return 'caddy'
  if (lower.includes('lighttpd')) return 'lighttpd'
  if (lower.includes('haproxy')) return 'haproxy'
  return fallback
}

function checkBlockedPath(target: string): void {
  for (const prefix of BLOCKED_PATH_PREFIXES) {
    if (target === prefix || target.startsWith(prefix + '/')) {
      throw new Error('This system path cannot be monitored.')
    }
  }
  for (const pattern of BLOCKED_PATH_PATTERNS) {
    if (pattern.test(target)) {
      throw new Error('Sensitive system or secret files cannot be monitored.')
    }
  }
}

/**
 * Validates that a log path — and its symlink target if the file already exists —
 * does not point to blocked system directories or sensitive secret files.
 */
export function assertSafeLogPath(candidate: string): string {
  const normalized = resolve(candidate)
  checkBlockedPath(normalized)
  if (existsSync(normalized)) {
    let realTarget: string
    try {
      realTarget = realpathSync(normalized)
    } catch {
      throw new Error('Log path could not be resolved safely.')
    }
    checkBlockedPath(realTarget)
  }
  return normalized
}

export function validateCustomLogPath(rawPath: unknown, rawLabel?: unknown): { path: string; label: string } {
  if (typeof rawPath !== 'string') {
    throw new Error('Enter an absolute log file path.')
  }
  const trimmed = rawPath.trim()
  if (!trimmed || trimmed.length > 512 || /[\x00-\x1f]/.test(trimmed)) {
    throw new Error('Log path contains invalid characters.')
  }
  if (!isAbsolute(trimmed)) {
    throw new Error('Enter an absolute file path starting with /.')
  }
  const normalized = assertSafeLogPath(trimmed)

  let label = ''
  if (typeof rawLabel === 'string' && rawLabel.trim()) {
    const cleanLabel = rawLabel.trim()
    if (cleanLabel.length > 64 || /[\x00-\x1f]/.test(cleanLabel)) {
      throw new Error('Log label must be 1–64 printable characters.')
    }
    label = cleanLabel
  } else {
    const server = inferServerFromPath(normalized, 'custom')
    label = `${SERVER_META[server]} (${basename(normalized)})`
  }

  return { path: normalized, label }
}

function listConfigFiles(dir: string, maxDepth = 2, maxFiles = 60): string[] {
  const out: string[] = []
  const walk = (current: string, depth: number) => {
    if (depth > maxDepth || out.length >= maxFiles) return
    let entries
    try {
      entries = readdirSync(current, { withFileTypes: true })
    } catch {
      return
    }
    for (const entry of entries) {
      if (out.length >= maxFiles) break
      const full = join(current, entry.name)
      if (entry.isDirectory()) {
        walk(full, depth + 1)
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        out.push(full)
      }
    }
  }
  walk(dir, 0)
  return out
}

function safeReadSmallText(filePath: string): string {
  try {
    const st = statSync(filePath)
    if (!st.isFile() || st.size > 512 * 1024) return ''
    return readFileSync(filePath, 'utf8')
  } catch {
    return ''
  }
}

export interface ExtractedLogEntry {
  path: string
  domain: string | null
}

function firstValidDomain(tokens: string[]): string | null {
  for (const tok of tokens) {
    const clean = tok.replace(/^['";]+|['";]+$/g, '').replace(/^\*\./, '')
    const normalized = normalizeDomain(clean)
    if (normalized) return normalized
  }
  return null
}

export function extractNginxAccessLogsWithDomains(configText: string): ExtractedLogEntry[] {
  const found: ExtractedLogEntry[] = []
  const lines = configText.split(/\r?\n/)
  let currentDomain: string | null = null
  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, '').trim()
    if (!line) continue
    if (/^server\s*\{/i.test(line)) {
      currentDomain = null
      continue
    }
    const snMatch = /^server_name\s+([^;]+)/i.exec(line)
    if (snMatch) {
      const dom = firstValidDomain(snMatch[1].split(/\s+/))
      if (dom) currentDomain = dom
      continue
    }
    const match = /^access_log\s+([^\s;]+)/i.exec(line)
    if (!match) continue
    const target = match[1].replace(/^['"]|['"]$/g, '')
    if (!target || target === 'off' || target.startsWith('syslog:') || target.includes('$') || !target.startsWith('/')) {
      continue
    }
    if (target.startsWith('/dev/')) continue
    found.push({ path: resolve(target), domain: currentDomain })
  }
  return found
}

export function extractNginxAccessLogs(configText: string): string[] {
  return extractNginxAccessLogsWithDomains(configText).map((e) => e.path)
}

export function extractApacheAccessLogsWithDomains(configText: string, apacheLogDir = '/var/log/apache2'): ExtractedLogEntry[] {
  const found: ExtractedLogEntry[] = []
  const lines = configText.split(/\r?\n/)
  let currentDomain: string | null = null
  for (const rawLine of lines) {
    const line = rawLine.replace(/^\s*#.*$/, '').trim()
    if (!line) continue
    if (/^<VirtualHost\b/i.test(line)) {
      currentDomain = null
      continue
    }
    if (/^<\/VirtualHost>/i.test(line)) {
      currentDomain = null
      continue
    }
    const snMatch = /^Server(?:Name|Alias)\s+(.+)$/i.exec(line)
    if (snMatch) {
      const dom = firstValidDomain(snMatch[1].split(/\s+/))
      if (dom && !currentDomain) currentDomain = dom
      continue
    }
    const match = /^CustomLog\s+(?:"([^"]+)"|'([^']+)'|([^\s]+))/i.exec(line)
    if (!match) continue
    const rawTarget = (match[1] ?? match[2] ?? match[3] ?? '').trim()
    if (!rawTarget || rawTarget.startsWith('|')) continue
    const expanded = rawTarget.replace(/\$\{APACHE_LOG_DIR\}/g, apacheLogDir)
    if (!expanded.startsWith('/') || expanded.includes('$') || expanded.startsWith('/dev/')) continue
    found.push({ path: resolve(expanded), domain: currentDomain })
  }
  return found
}

export function extractApacheAccessLogs(configText: string, apacheLogDir = '/var/log/apache2'): string[] {
  return extractApacheAccessLogsWithDomains(configText, apacheLogDir).map((e) => e.path)
}

export function extractCaddyAccessLogsWithDomains(configText: string): ExtractedLogEntry[] {
  const found: ExtractedLogEntry[] = []
  const lines = configText.split(/\r?\n/)
  let braceDepth = 0
  let currentDomain: string | null = null
  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, '').trim()
    if (!line) continue
    if (braceDepth === 0 && line.includes('{')) {
      const header = line.slice(0, line.indexOf('{')).trim()
      currentDomain = firstValidDomain(header.split(/[,\s]+/))
    }
    const match = /\boutput\s+file\s+(?:"([^"]+)"|([^\s{}]+))/i.exec(line)
    if (match) {
      const target = (match[1] ?? match[2] ?? '').trim()
      if (target.startsWith('/') && !target.startsWith('/dev/')) {
        found.push({ path: resolve(target), domain: currentDomain })
      }
    }
    for (const ch of line) {
      if (ch === '{') braceDepth++
      else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1)
    }
    if (braceDepth === 0) currentDomain = null
  }
  return found
}

export function extractCaddyAccessLogs(configText: string): string[] {
  return extractCaddyAccessLogsWithDomains(configText).map((e) => e.path)
}

export function extractLighttpdAccessLogs(configText: string): string[] {
  const found: string[] = []
  const lines = configText.split(/\r?\n/)
  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, '').trim()
    const match = /accesslog\.filename\s*=\s*"([^"]+)"/i.exec(line)
    if (!match) continue
    const target = match[1].trim()
    if (!target.startsWith('/') || target.startsWith('/dev/')) continue
    found.push(resolve(target))
  }
  return found
}

function hasBinary(names: string[], binDirs: string[]): boolean {
  for (const dir of binDirs) {
    for (const bin of names) {
      if (existsSync(join(dir, bin))) return true
    }
  }
  return false
}

function listMatchingLogFiles(dir: string, filterFn: (name: string) => boolean): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((entry) => (entry.isFile() || entry.isSymbolicLink()) && filterFn(entry.name))
      .map((entry) => resolve(dir, entry.name))
  } catch {
    return []
  }
}

export function discoverLogSources(options: LogDiscoveryOptions): LogDiscoveryResult {
  const etcDir = options.fsRoots?.etcDir ?? '/etc'
  const varLogDir = options.fsRoots?.varLogDir ?? '/var/log'
  const binDirs = options.fsRoots?.binDirs ?? ['/usr/sbin', '/usr/bin', '/sbin', '/bin', '/usr/local/sbin', '/usr/local/bin']

  const byPath = new Map<string, DiscoveredLogSource>()
  const serverInstalled = new Map<WebServerKind, boolean>()

  const register = (
    filePath: string,
    server: WebServerKind,
    origin: LogSourceOrigin,
    customLabel?: string,
    customId?: string,
    domain?: string | null,
  ) => {
    let normalized: string
    try {
      normalized = assertSafeLogPath(filePath)
    } catch {
      return
    }
    const cleanDomain = normalizeDomain(domain)
    const existing = byPath.get(normalized)
    if (existing) {
      if (!existing.domain && cleanDomain) existing.domain = cleanDomain
      return
    }
    const { exists, readable } = isReadableRegularFile(normalized)
    const serverLabel = SERVER_META[server]
    const label = customLabel || `${serverLabel} (${basename(normalized)})`
    const id = customId || makeSourceId(origin === 'configured' ? 'configured' : server, normalized)
    byPath.set(normalized, {
      id,
      label,
      server,
      server_label: serverLabel,
      path: normalized,
      origin,
      exists,
      readable,
      ...(cleanDomain ? { domain: cleanDomain } : {}),
    })
  }

  // 1. Primary configured access log (always shown first)
  register(
    options.defaultLogPath,
    inferServerFromPath(options.defaultLogPath, 'local'),
    'configured',
    `Primary access log (${basename(options.defaultLogPath)})`,
    'configured',
  )

  // Local ./logs/*.log files inside project directory
  const localLogsDir = resolve(options.baseDir, 'logs')
  for (const file of listMatchingLogFiles(localLogsDir, (n) => /\.log$/i.test(n))) {
    register(file, inferServerFromPath(file, 'local'), 'discovered')
  }

  // 2. Nginx
  const nginxEtc = join(etcDir, 'nginx')
  const nginxLogDir = join(varLogDir, 'nginx')
  const nginxInstalled = hasBinary(['nginx'], binDirs) || existsSync(nginxEtc) || existsSync(nginxLogDir)
  serverInstalled.set('nginx', nginxInstalled)
  if (nginxInstalled) {
    for (const cfg of listConfigFiles(nginxEtc, 2)) {
      for (const entry of extractNginxAccessLogsWithDomains(safeReadSmallText(cfg))) {
        register(entry.path, 'nginx', 'discovered', undefined, undefined, entry.domain)
      }
    }
    for (const f of listMatchingLogFiles(nginxLogDir, (n) => /access.*\.log$/i.test(n) && !n.endsWith('.gz'))) {
      register(f, 'nginx', 'discovered')
    }
    const defaultNginx = resolve(nginxLogDir, 'access.log')
    if (!byPath.has(defaultNginx)) {
      register(defaultNginx, 'nginx', 'discovered', 'Nginx (access.log)', 'nginx')
    }
  }

  // 3. Apache2 (Ubuntu/Debian)
  const apacheEtc = join(etcDir, 'apache2')
  const apacheLogDir = join(varLogDir, 'apache2')
  const apacheInstalled = hasBinary(['apache2'], binDirs) || existsSync(apacheEtc) || existsSync(apacheLogDir)
  serverInstalled.set('apache', apacheInstalled)
  if (apacheInstalled) {
    for (const cfg of listConfigFiles(apacheEtc, 2)) {
      for (const entry of extractApacheAccessLogsWithDomains(safeReadSmallText(cfg), apacheLogDir)) {
        register(entry.path, 'apache', 'discovered', undefined, undefined, entry.domain)
      }
    }
    for (const f of listMatchingLogFiles(apacheLogDir, (n) => /access.*\.log$/i.test(n) && !n.endsWith('.gz'))) {
      register(f, 'apache', 'discovered')
    }
    const defaultApache = resolve(apacheLogDir, 'access.log')
    if (!byPath.has(defaultApache)) {
      register(defaultApache, 'apache', 'discovered', 'Apache2 (access.log)', 'apache')
    }
  }

  // 4. Apache httpd (RHEL/CentOS/Fedora)
  const httpdEtc = join(etcDir, 'httpd')
  const httpdLogDir = join(varLogDir, 'httpd')
  const httpdInstalled = hasBinary(['httpd'], binDirs) || existsSync(httpdEtc) || existsSync(httpdLogDir)
  serverInstalled.set('httpd', httpdInstalled)
  if (httpdInstalled) {
    for (const cfg of listConfigFiles(httpdEtc, 2)) {
      for (const entry of extractApacheAccessLogsWithDomains(safeReadSmallText(cfg), httpdLogDir)) {
        register(entry.path, 'httpd', 'discovered', undefined, undefined, entry.domain)
      }
    }
    for (const f of listMatchingLogFiles(httpdLogDir, (n) => /access.*log/i.test(n) && !n.endsWith('.gz'))) {
      register(f, 'httpd', 'discovered')
    }
    const defaultHttpd = resolve(httpdLogDir, 'access_log')
    if (!byPath.has(defaultHttpd)) {
      register(defaultHttpd, 'httpd', 'discovered', 'Apache httpd (access_log)', 'httpd')
    }
  }

  // 5. OpenResty
  const openrestyLogDir = join(varLogDir, 'openresty')
  const openrestyInstalled = hasBinary(['openresty'], binDirs) || existsSync(openrestyLogDir)
  serverInstalled.set('openresty', openrestyInstalled)
  if (openrestyInstalled) {
    for (const f of listMatchingLogFiles(openrestyLogDir, (n) => /access.*\.log$/i.test(n) && !n.endsWith('.gz'))) {
      register(f, 'openresty', 'discovered')
    }
  }

  // 6. Caddy
  const caddyEtc = join(etcDir, 'caddy')
  const caddyLogDir = join(varLogDir, 'caddy')
  const caddyInstalled = hasBinary(['caddy'], binDirs) || existsSync(caddyEtc) || existsSync(caddyLogDir)
  serverInstalled.set('caddy', caddyInstalled)
  if (caddyInstalled) {
    const caddyfile = join(caddyEtc, 'Caddyfile')
    if (existsSync(caddyfile)) {
      for (const entry of extractCaddyAccessLogsWithDomains(safeReadSmallText(caddyfile))) {
        register(entry.path, 'caddy', 'discovered', undefined, undefined, entry.domain)
      }
    }
    for (const f of listMatchingLogFiles(caddyLogDir, (n) => /\.log$/i.test(n) && !n.endsWith('.gz'))) {
      register(f, 'caddy', 'discovered')
    }
  }

  // 7. Lighttpd
  const lighttpdEtc = join(etcDir, 'lighttpd')
  const lighttpdLogDir = join(varLogDir, 'lighttpd')
  const lighttpdInstalled = hasBinary(['lighttpd'], binDirs) || existsSync(lighttpdEtc) || existsSync(lighttpdLogDir)
  serverInstalled.set('lighttpd', lighttpdInstalled)
  if (lighttpdInstalled) {
    for (const cfg of listConfigFiles(lighttpdEtc, 2)) {
      for (const lp of extractLighttpdAccessLogs(safeReadSmallText(cfg))) {
        register(lp, 'lighttpd', 'discovered')
      }
    }
    for (const f of listMatchingLogFiles(lighttpdLogDir, (n) => /access.*\.log$/i.test(n) && !n.endsWith('.gz'))) {
      register(f, 'lighttpd', 'discovered')
    }
  }

  // 8. HAProxy
  const haproxyLogDir = join(varLogDir, 'haproxy')
  const haproxyInstalled =
    hasBinary(['haproxy'], binDirs) || existsSync(join(etcDir, 'haproxy')) || existsSync(haproxyLogDir) || existsSync(join(varLogDir, 'haproxy.log'))
  serverInstalled.set('haproxy', haproxyInstalled)
  if (haproxyInstalled) {
    if (existsSync(join(varLogDir, 'haproxy.log'))) {
      register(join(varLogDir, 'haproxy.log'), 'haproxy', 'discovered')
    }
    for (const f of listMatchingLogFiles(haproxyLogDir, (n) => /\.log$/i.test(n) && !n.endsWith('.gz'))) {
      register(f, 'haproxy', 'discovered')
    }
  }

  // 9. Environment SQL_SNIFFER_LOG_SOURCES
  const envRaw = options.envSources ?? process.env.SQL_SNIFFER_LOG_SOURCES ?? ''
  envRaw
    .split(delimiter)
    .map((p) => p.trim())
    .filter(Boolean)
    .forEach((p, idx) => {
      const resolved = resolve(p)
      register(resolved, inferServerFromPath(resolved, 'custom'), 'env', undefined, `env-${idx}`)
    })

  // 10. Custom operator-added sources
  for (const item of options.customSources ?? []) {
    register(item.path, inferServerFromPath(item.path, 'custom'), 'custom', item.label, item.id)
  }

  const sources = Array.from(byPath.values())

  const serverKinds: WebServerKind[] = ['nginx', 'apache', 'httpd', 'caddy', 'openresty', 'lighttpd', 'haproxy']
  const detected_servers: DetectedWebServer[] = serverKinds
    .filter((kind) => serverInstalled.get(kind))
    .map((kind) => {
      const matching = sources.filter((s) => s.server === kind)
      return {
        id: kind,
        name: SERVER_META[kind],
        installed: true,
        log_count: matching.length,
        readable_count: matching.filter((s) => s.readable).length,
      }
    })

  return {
    detected_servers,
    sources,
    scanned_at: new Date().toISOString(),
  }
}
