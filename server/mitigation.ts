import { isIP } from 'node:net'
import type { MemoryStore } from './store.ts'

export const BLOCKLIST_SETTING_KEY = 'mitigation_blocked_ips'
export const DEFAULT_BLOCK_TTL_MINUTES = 60
export const MAX_BLOCK_TTL_MINUTES = 10_080 // 7 days
export const MAX_BLOCKLIST_ENTRIES = 200

export interface BlockedIpEntry {
  ip: string
  reason: string
  created_at: string
  expires_at: string
  ttl_minutes: number
  blocked_hits: number
  created_by: string
}

export interface WafRuleBundle {
  generated_at: string
  active_blocks: number
  nginx: string
  modsecurity: string
  prevention_note: string
}

export function normalizeAndValidateIp(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 64) return null
  // Strip IPv4-mapped IPv6 prefix for canonical matching
  const normalized = trimmed.toLowerCase().startsWith('::ffff:') ? trimmed.slice(7) : trimmed
  return isIP(normalized) ? normalized : null
}

function sanitizeReason(raw: unknown): string {
  if (typeof raw !== 'string') return 'Manual temporary block after suspicious SQLi activity'
  const cleaned = raw.replace(/[\r\n\t\0]+/g, ' ').trim().slice(0, 180)
  return cleaned || 'Manual temporary block after suspicious SQLi activity'
}

export function sanitizeTtlMinutes(raw: unknown): number {
  const num = typeof raw === 'number' ? raw : Number(raw)
  if (!Number.isFinite(num)) return DEFAULT_BLOCK_TTL_MINUTES
  return Math.max(1, Math.min(MAX_BLOCK_TTL_MINUTES, Math.round(num)))
}

export function loadActiveBlocks(store: MemoryStore, nowMs = Date.now()): BlockedIpEntry[] {
  const stored = store.getSetting<unknown>(BLOCKLIST_SETTING_KEY, [])
  if (!Array.isArray(stored)) return []
  const active: BlockedIpEntry[] = []
  let pruned = false

  for (const item of stored) {
    if (!item || typeof item !== 'object') {
      pruned = true
      continue
    }
    const rec = item as Partial<BlockedIpEntry>
    const ip = normalizeAndValidateIp(rec.ip)
    const expMs = typeof rec.expires_at === 'string' ? Date.parse(rec.expires_at) : NaN
    if (!ip || !Number.isFinite(expMs) || expMs <= nowMs) {
      pruned = true
      continue
    }
    active.push({
      ip,
      reason: sanitizeReason(rec.reason),
      created_at: typeof rec.created_at === 'string' ? rec.created_at : new Date(nowMs).toISOString(),
      expires_at: new Date(expMs).toISOString(),
      ttl_minutes: sanitizeTtlMinutes(rec.ttl_minutes ?? DEFAULT_BLOCK_TTL_MINUTES),
      blocked_hits: typeof rec.blocked_hits === 'number' && Number.isFinite(rec.blocked_hits) ? Math.max(0, Math.floor(rec.blocked_hits)) : 0,
      created_by: typeof rec.created_by === 'string' ? rec.created_by.slice(0, 64) : 'admin',
    })
  }

  if (pruned) {
    store.setSetting(BLOCKLIST_SETTING_KEY, active)
  }
  return active.sort((a, b) => b.created_at.localeCompare(a.created_at))
}

export function addOrUpdateBlock(
  store: MemoryStore,
  input: { ip: unknown; reason?: unknown; ttl_minutes?: unknown; created_by?: string },
  nowMs = Date.now(),
): BlockedIpEntry {
  const ip = normalizeAndValidateIp(input.ip)
  if (!ip) {
    throw new Error('Provide a valid IPv4 or IPv6 address.')
  }
  const ttlMinutes = sanitizeTtlMinutes(input.ttl_minutes)
  const reason = sanitizeReason(input.reason)
  const active = loadActiveBlocks(store, nowMs).filter((entry) => entry.ip !== ip)

  const entry: BlockedIpEntry = {
    ip,
    reason,
    created_at: new Date(nowMs).toISOString(),
    expires_at: new Date(nowMs + ttlMinutes * 60_000).toISOString(),
    ttl_minutes: ttlMinutes,
    blocked_hits: 0,
    created_by: (input.created_by || 'admin').replace(/[\r\n\0]+/g, '').slice(0, 64),
  }

  const next = [entry, ...active].slice(0, MAX_BLOCKLIST_ENTRIES)
  store.setSetting(BLOCKLIST_SETTING_KEY, next)
  return entry
}

export function removeBlock(store: MemoryStore, rawIp: unknown, nowMs = Date.now()): boolean {
  const ip = normalizeAndValidateIp(rawIp)
  if (!ip) return false
  const active = loadActiveBlocks(store, nowMs)
  const next = active.filter((entry) => entry.ip !== ip)
  if (next.length === active.length) return false
  store.setSetting(BLOCKLIST_SETTING_KEY, next)
  return true
}

export function checkIpBlocked(store: MemoryStore, rawIp: unknown, recordHit = false, nowMs = Date.now()): BlockedIpEntry | null {
  const ip = normalizeAndValidateIp(rawIp)
  if (!ip) return null
  const active = loadActiveBlocks(store, nowMs)
  const match = active.find((entry) => entry.ip === ip)
  if (!match) return null
  if (recordHit) {
    match.blocked_hits += 1
    store.setSetting(BLOCKLIST_SETTING_KEY, active)
  }
  return match
}

function escapeComment(text: string): string {
  return text.replace(/[\r\n`$;{}]+/g, ' ').trim().slice(0, 140)
}

export function generateWafRules(store: MemoryStore, nowMs = Date.now()): WafRuleBundle {
  const blocks = loadActiveBlocks(store, nowMs)
  const generatedAt = new Date(nowMs).toISOString()

  const nginxLines = [
    `# SQL-Sniffer generated Nginx rules (${generatedAt})`,
    '# Defense-in-depth only. Always use parameterized queries in application code.',
    '',
    '# 1) Temporary IP deny list',
    ...(blocks.length > 0
      ? blocks.map((b) => `deny ${b.ip}; # expires ${b.expires_at} | ${escapeComment(b.reason)}`)
      : ['# (No active IP blocks right now)']),
    '',
    '# 2) Optional SQLi signature filter (server/location context)',
    'if ($query_string ~* "(union(\\s+all)?\\s+select|sleep\\s*\\(|benchmark\\s*\\(|information_schema|waitfor\\s+delay|xp_cmdshell|;\\s*(drop|alter|delete)\\b)") {',
    '    return 403;',
    '}',
    'if ($query_string ~* "(\\%27|\\x27|\\\'|%22)\\s*(or|and)\\s*([0-9]+\\s*=\\s*[0-9]+|\\\'[^\\\']*\\\'\\s*=\\s*\\\'[^\\\']*\\\')") {',
    '    return 403;',
    '}',
  ]

  const modsecLines = [
    `# SQL-Sniffer generated ModSecurity SecRules (${generatedAt})`,
    '# Include inside your Apache/Nginx ModSecurity config (SecRuleEngine On).',
    '',
    '# 1) Active temporary IP block rules',
    ...(blocks.length > 0
      ? blocks.map(
          (b, idx) =>
            `SecRule REMOTE_ADDR "@ipMatch ${b.ip}" "id:${940001 + idx},phase:1,deny,status:403,log,msg:'SQL-Sniffer temporary block: ${escapeComment(b.reason).replace(/'/g, '')}'"`,
        )
      : ['# (No active IP blocks right now)']),
    '',
    '# 2) Generic SQLi pattern guard (complement to OWASP CRS 942xxx)',
    'SecRule ARGS|ARGS_NAMES|REQUEST_URI "@rx (?i)(union(?:\\s+|/\\*.*?\\*/)+(?:all\\s+)?select|sleep\\s*\\(|benchmark\\s*\\(|information_schema|waitfor\\s+delay|;\\s*(?:drop|alter|delete)\\b)" "id:940900,phase:2,deny,status:403,t:none,t:urlDecodeUni,log,msg:\'SQL-Sniffer SQLi rule match\'"',
  ]

  return {
    generated_at: generatedAt,
    active_blocks: blocks.length,
    nginx: nginxLines.join('\n'),
    modsecurity: modsecLines.join('\n'),
    prevention_note:
      'IP blocking and WAF rules provide perimeter defense-in-depth (IDS/IPS). True root-cause prevention of SQL injection requires parameterized queries (prepared statements) for every database call.',
  }
}
