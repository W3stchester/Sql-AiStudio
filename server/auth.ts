import { createHash, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { SessionStore } from './sessionStore.ts'

export const SESSION_COOKIE_NAME = 'sqlsniffer_session'
export const SESSION_TTL_MS = 24 * 60 * 60 * 1000
export const SESSION_MAX_AGE_SEC = 24 * 60 * 60
const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/

export class AuthError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = 'AuthError'
    this.status = status
  }
}

export interface AuthUserRecord {
  id: string
  username: string
  passwordHash: string
  passwordVersion: number
  createdAt: string
  updatedAt: string
}

export interface AuthBackupState {
  version: 1
  users: AuthUserRecord[]
  superadminUserId: string | null
  superadminTokenHash: string | null
  tokenVersion: number
  updatedAt: string
}

type AuthStateFile = AuthBackupState

export interface PublicUser {
  id: string
  username: string
  role: 'superadmin' | 'viewer'
  isSuperadmin: boolean
  createdAt: string
  updatedAt: string
}

function nowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')
}

export function hashSecret(plain: string): string {
  const N = 16384
  const r = 8
  const p = 1
  const salt = randomBytes(16).toString('hex')
  const derived = scryptSync(plain, salt, 64, { N, r, p }).toString('hex')
  return `scrypt$${N}$${r}$${p}$${salt}$${derived}`
}

export function verifySecret(plain: string, encoded: string | null | undefined): boolean {
  if (!encoded || typeof encoded !== 'string') return false
  const parts = encoded.split('$')
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false
  const N = Number.parseInt(parts[1], 10)
  const r = Number.parseInt(parts[2], 10)
  const p = Number.parseInt(parts[3], 10)
  const salt = parts[4]
  const expectedHex = parts[5]
  if (!Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p) || !salt || !expectedHex) return false
  try {
    const expected = Buffer.from(expectedHex, 'hex')
    const actual = scryptSync(plain, salt, expected.length, { N, r, p })
    if (actual.length !== expected.length) return false
    return timingSafeEqual(actual, expected)
  } catch {
    return false
  }
}

export function generateSuperadminToken(): string {
  return `sqsa_${randomBytes(32).toString('base64url')}`
}

export function generateStrongPassword(length = 16): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*'
  const bytes = randomBytes(length * 2)
  let out = ''
  for (let i = 0; i < bytes.length && out.length < length; i++) {
    out += alphabet[bytes[i] % alphabet.length]
  }
  return out
}

export function validateUsername(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new AuthError(400, 'Username must be a string.')
  }
  const trimmed = raw.trim()
  if (!USERNAME_RE.test(trimmed)) {
    throw new AuthError(400, 'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.')
  }
  return trimmed
}

export function validatePassword(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new AuthError(400, 'Password must be a string.')
  }
  if (raw.includes('\x00')) {
    throw new AuthError(400, 'Password cannot contain null characters.')
  }
  if (!raw.trim()) {
    throw new AuthError(400, 'Password cannot be blank or whitespace only.')
  }
  if (raw.length < 8) {
    throw new AuthError(400, 'Password must be at least 8 characters long.')
  }
  if (raw.length > 128) {
    throw new AuthError(400, 'Password must be 128 characters or fewer.')
  }
  return raw
}

function hashSessionToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex')
}

export function buildSessionCookie(token: string, maxAgeSeconds = SESSION_MAX_AGE_SEC): string {
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=None; Secure; Partitioned; Max-Age=${maxAgeSeconds}`
}

export function clearSessionCookie(): string {
  return `${SESSION_COOKIE_NAME}=; HttpOnly; Path=/; SameSite=None; Secure; Partitioned; Max-Age=0`
}

export function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {}
  if (!cookieHeader) return result
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const key = part.slice(0, idx).trim()
    const val = part.slice(idx + 1).trim()
    if (!key) continue
    try {
      result[key] = decodeURIComponent(val)
    } catch {
      result[key] = val
    }
  }
  return result
}

export function extractSessionToken(headers: { authorization?: string; cookie?: string }): {
  token: string | null
  transport: 'bearer' | 'cookie' | null
} {
  const authHeader = headers.authorization?.trim() || ''
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim()
    if (token.length >= 16 && token.length <= 256) {
      return { token, transport: 'bearer' }
    }
  }
  const cookies = parseCookieHeader(headers.cookie)
  const cookieToken = cookies[SESSION_COOKIE_NAME]
  if (cookieToken && cookieToken.length >= 16 && cookieToken.length <= 256) {
    return { token: cookieToken, transport: 'cookie' }
  }
  return { token: null, transport: null }
}

function emptyState(): AuthStateFile {
  return {
    version: 1,
    users: [],
    superadminUserId: null,
    superadminTokenHash: null,
    tokenVersion: 1,
    updatedAt: nowIso(),
  }
}

export class AuthManager {
  readonly filePath: string
  private state: AuthStateFile
  private loadedMtimeMs = -1
  private sessions?: SessionStore

  constructor(filePath: string, sessions?: SessionStore) {
    this.sessions = sessions
    this.filePath = resolve(filePath)
    this.state = emptyState()
    this.reloadIfChanged(true)
  }

  private reloadIfChanged(force = false): void {
    try {
      if (!existsSync(this.filePath)) {
        if (force || this.loadedMtimeMs !== -1) {
          this.state = emptyState()
          this.loadedMtimeMs = -1
        }
        return
      }
      const st = statSync(this.filePath)
      if (!force && st.mtimeMs === this.loadedMtimeMs) return
      const raw = readFileSync(this.filePath, 'utf8')
      const parsed = JSON.parse(raw) as Partial<AuthStateFile>
      const users = Array.isArray(parsed.users)
        ? parsed.users
            .filter(
              (u): u is AuthUserRecord =>
                !!u &&
                typeof u === 'object' &&
                typeof u.id === 'string' &&
                typeof u.username === 'string' &&
                typeof u.passwordHash === 'string',
            )
            .map((u) => ({
              id: u.id,
              username: u.username,
              passwordHash: u.passwordHash,
              passwordVersion: typeof u.passwordVersion === 'number' && Number.isFinite(u.passwordVersion) ? u.passwordVersion : 1,
              createdAt: typeof u.createdAt === 'string' ? u.createdAt : nowIso(),
              updatedAt: typeof u.updatedAt === 'string' ? u.updatedAt : nowIso(),
            }))
        : []
      const superadminUserId =
        typeof parsed.superadminUserId === 'string' && users.some((u) => u.id === parsed.superadminUserId)
          ? parsed.superadminUserId
          : null
      this.state = {
        version: 1,
        users,
        superadminUserId,
        superadminTokenHash: typeof parsed.superadminTokenHash === 'string' ? parsed.superadminTokenHash : null,
        tokenVersion: typeof parsed.tokenVersion === 'number' && Number.isFinite(parsed.tokenVersion) ? parsed.tokenVersion : 1,
        updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : nowIso(),
      }
      this.loadedMtimeMs = st.mtimeMs
    } catch {
      // Preserve last valid state on transient read error
    }
  }

  private saveState(): void {
    this.state.updatedAt = nowIso()
    const dir = dirname(this.filePath)
    mkdirSync(dir, { recursive: true })
    const tmp = `${this.filePath}.${randomUUID()}.tmp`
    writeFileSync(tmp, JSON.stringify(this.state, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 })
    try {
      chmodSync(tmp, 0o600)
    } catch {
      // ignore on platforms without POSIX chmod
    }
    renameSync(tmp, this.filePath)
    try {
      this.loadedMtimeMs = statSync(this.filePath).mtimeMs
    } catch {
      this.loadedMtimeMs = Date.now()
    }
  }

  private toPublicUser(record: AuthUserRecord): PublicUser {
    const isSuperadmin = this.state.superadminUserId === record.id
    return {
      id: record.id,
      username: record.username,
      role: isSuperadmin ? 'superadmin' : 'viewer',
      isSuperadmin,
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
    }
  }

  private findByUsername(username: string): AuthUserRecord | undefined {
    const lower = username.toLowerCase()
    return this.state.users.find((u) => u.username.toLowerCase() === lower)
  }

  isInitialized(): boolean {
    this.reloadIfChanged()
    return this.state.users.length > 0 && Boolean(this.state.superadminTokenHash)
  }

  hasSuperadmin(): boolean {
    this.reloadIfChanged()
    return Boolean(this.state.superadminUserId && this.state.users.some((u) => u.id === this.state.superadminUserId))
  }

  bootstrap(usernameRaw: unknown, passwordRaw: unknown): { user: PublicUser; superadminToken: string } {
    this.reloadIfChanged()
    if (this.isInitialized()) {
      throw new AuthError(409, 'Initial setup has already been completed.')
    }
    const username = validateUsername(usernameRaw)
    const password = validatePassword(passwordRaw)
    const ts = nowIso()
    const user: AuthUserRecord = {
      id: randomUUID(),
      username,
      passwordHash: hashSecret(password),
      passwordVersion: 1,
      createdAt: ts,
      updatedAt: ts,
    }
    const superadminToken = generateSuperadminToken()
    this.state = {
      version: 1,
      users: [user],
      superadminUserId: null,
      superadminTokenHash: hashSecret(superadminToken),
      tokenVersion: 1,
      updatedAt: ts,
    }
    this.saveState()
    return { user: this.toPublicUser(user), superadminToken }
  }

  authenticate(usernameRaw: unknown, passwordRaw: unknown): PublicUser {
    this.reloadIfChanged()
    if (!this.isInitialized()) {
      throw new AuthError(403, 'Initial setup is required before signing in.')
    }
    const username = typeof usernameRaw === 'string' ? usernameRaw.trim() : ''
    const password = typeof passwordRaw === 'string' ? passwordRaw : ''
    if (!username || !password || username.length > 128 || password.length > 256) {
      throw new AuthError(401, 'Invalid username or password.')
    }
    const user = this.findByUsername(username)
    // Constant-time-style mitigation: always perform scrypt even for unknown usernames
    const dummyHash = 'scrypt$16384$8$1$00000000000000000000000000000000$' + '0'.repeat(128)
    const ok = verifySecret(password, user ? user.passwordHash : dummyHash)
    if (!user || !ok) {
      throw new AuthError(401, 'Invalid username or password.')
    }
    return this.toPublicUser(user)
  }

  createSession(userId: string): { token: string; expiresAt: number } {
    this.reloadIfChanged()
    const user = this.state.users.find((u) => u.id === userId)
    if (!user) {
      throw new AuthError(404, 'User not found.')
    }
    const now = Date.now()
    const token = randomBytes(32).toString('base64url')
    const expiresAt = now + SESSION_TTL_MS
    const sessions = this.sessions ??= new SessionStore()
    sessions.insert(hashSessionToken(token), {
      userId: user.id,
      passwordVersion: user.passwordVersion,
      expiresAt,
    }, now)
    return { token, expiresAt }
  }

  resolveSession(rawToken: string | null): PublicUser | null {
    if (!rawToken || !this.sessions) return null
    this.reloadIfChanged()
    const key = hashSessionToken(rawToken)
    const entry = this.sessions.get(key)
    if (!entry) return null
    const now = Date.now()
    if (entry.expiresAt <= now) {
      this.sessions.delete(key)
      return null
    }
    const user = this.state.users.find((u) => u.id === entry.userId)
    if (!user || user.passwordVersion !== entry.passwordVersion) {
      this.sessions.delete(key)
      return null
    }
    return this.toPublicUser(user)
  }

  revokeSession(rawToken: string | null): void {
    if (!rawToken) return
    this.sessions?.delete(hashSessionToken(rawToken))
  }

  revokeUserSessions(userId: string): void {
    this.sessions?.deleteForUser(userId)
  }

  claimSuperadmin(userId: string, rawToken: unknown): PublicUser {
    this.reloadIfChanged()
    const user = this.state.users.find((u) => u.id === userId)
    if (!user) {
      throw new AuthError(401, 'Session user not found.')
    }
    const token = typeof rawToken === 'string' ? rawToken.trim() : ''
    if (!token || token.length > 256 || !verifySecret(token, this.state.superadminTokenHash)) {
      throw new AuthError(403, 'Invalid Superadmin token.')
    }
    if (this.state.superadminUserId && this.state.superadminUserId !== user.id) {
      throw new AuthError(
        409,
        'Another account already holds Superadmin access. Ask them to step down or rotate the Superadmin token via CLI.',
      )
    }
    this.state.superadminUserId = user.id
    this.saveState()
    return this.toPublicUser(user)
  }

  relinquishSuperadmin(userId: string): PublicUser {
    this.reloadIfChanged()
    const user = this.state.users.find((u) => u.id === userId)
    if (!user) {
      throw new AuthError(404, 'User not found.')
    }
    if (this.state.superadminUserId !== user.id) {
      throw new AuthError(403, 'Only the active Superadmin can step down.')
    }
    this.state.superadminUserId = null
    this.saveState()
    return this.toPublicUser(user)
  }

  rotateSuperadminToken(): { superadminToken: string; previousSuperadminDemoted: boolean } {
    this.reloadIfChanged()
    if (!this.isInitialized()) {
      throw new AuthError(409, 'Authentication has not been initialized yet.')
    }
    const previousSuperadminDemoted = Boolean(this.state.superadminUserId)
    const superadminToken = generateSuperadminToken()
    this.state.superadminUserId = null
    this.state.superadminTokenHash = hashSecret(superadminToken)
    this.state.tokenVersion += 1
    this.saveState()
    return { superadminToken, previousSuperadminDemoted }
  }

  listUsers(): PublicUser[] {
    this.reloadIfChanged()
    return this.state.users.map((u) => this.toPublicUser(u))
  }

  createUser(usernameRaw: unknown, passwordRaw: unknown): PublicUser {
    this.reloadIfChanged()
    if (!this.isInitialized()) {
      throw new AuthError(409, 'Complete initial setup before creating additional users.')
    }
    const username = validateUsername(usernameRaw)
    const password = validatePassword(passwordRaw)
    if (this.state.users.length >= 200) {
      throw new AuthError(400, 'Maximum user limit (200) reached.')
    }
    if (this.findByUsername(username)) {
      throw new AuthError(409, `Username "${username}" already exists.`)
    }
    const ts = nowIso()
    const record: AuthUserRecord = {
      id: randomUUID(),
      username,
      passwordHash: hashSecret(password),
      passwordVersion: 1,
      createdAt: ts,
      updatedAt: ts,
    }
    this.state.users.push(record)
    this.saveState()
    return this.toPublicUser(record)
  }

  changeOwnPassword(userId: string, currentPasswordRaw: unknown, newPasswordRaw: unknown): PublicUser {
    this.reloadIfChanged()
    const user = this.state.users.find((u) => u.id === userId)
    if (!user) {
      throw new AuthError(404, 'User not found.')
    }
    const currentPassword = typeof currentPasswordRaw === 'string' ? currentPasswordRaw : ''
    if (!verifySecret(currentPassword, user.passwordHash)) {
      throw new AuthError(403, 'Current password is incorrect.')
    }
    const nextPassword = validatePassword(newPasswordRaw)
    user.passwordHash = hashSecret(nextPassword)
    user.passwordVersion += 1
    user.updatedAt = nowIso()
    this.saveState()
    this.revokeUserSessions(user.id)
    return this.toPublicUser(user)
  }

  resetUserPassword(targetIdOrUsername: string, newPasswordRaw: unknown, byUsername = false): PublicUser {
    this.reloadIfChanged()
    const user = byUsername
      ? this.findByUsername(targetIdOrUsername)
      : this.state.users.find((u) => u.id === targetIdOrUsername)
    if (!user) {
      throw new AuthError(404, 'User not found.')
    }
    const nextPassword = validatePassword(newPasswordRaw)
    user.passwordHash = hashSecret(nextPassword)
    user.passwordVersion += 1
    user.updatedAt = nowIso()
    this.saveState()
    this.revokeUserSessions(user.id)
    return this.toPublicUser(user)
  }

  deleteUser(targetIdOrUsername: string, byUsername = false): { deletedUsername: string } {
    this.reloadIfChanged()
    const idx = byUsername
      ? this.state.users.findIndex((u) => u.username.toLowerCase() === targetIdOrUsername.toLowerCase())
      : this.state.users.findIndex((u) => u.id === targetIdOrUsername)
    if (idx === -1) {
      throw new AuthError(404, 'User not found.')
    }
    const user = this.state.users[idx]
    if (this.state.superadminUserId === user.id) {
      throw new AuthError(409, 'Cannot delete the active Superadmin account. Step down or rotate the Superadmin token first.')
    }
    if (this.state.users.length <= 1) {
      throw new AuthError(409, 'Cannot delete the last remaining account.')
    }
    this.state.users.splice(idx, 1)
    this.saveState()
    this.revokeUserSessions(user.id)
    return { deletedUsername: user.username }
  }

  exportBackupState(): AuthBackupState {
    this.reloadIfChanged()
    return structuredClone(this.state)
  }

  countNonSuperadminUsers(): number {
    this.reloadIfChanged()
    const preservedId = this.state.superadminUserId ?? this.state.users[0]?.id ?? null
    return this.state.users.filter((u) => u.id !== preservedId).length
  }

  clearNonSuperadminUsers(): { removed: number; preservedUsername: string | null } {
    this.reloadIfChanged()
    if (this.state.users.length <= 1) {
      return { removed: 0, preservedUsername: this.state.users[0]?.username ?? null }
    }
    const preservedId = this.state.superadminUserId ?? this.state.users[0].id
    const preserved = this.state.users.find((u) => u.id === preservedId) ?? this.state.users[0]
    const toRemove = this.state.users.filter((u) => u.id !== preserved.id)
    if (toRemove.length === 0) {
      return { removed: 0, preservedUsername: preserved.username }
    }
    this.state.users = [preserved]
    this.saveState()
    for (const u of toRemove) {
      this.revokeUserSessions(u.id)
    }
    return { removed: toRemove.length, preservedUsername: preserved.username }
  }

  applyBackupState(next: AuthBackupState): void {
    if (!next || typeof next !== 'object' || !Array.isArray(next.users)) {
      throw new AuthError(400, 'Invalid accounts backup payload.')
    }
    this.reloadIfChanged()
    const seenIds = new Set<string>()
    const seenUsernames = new Set<string>()
    const sanitizedUsers: AuthUserRecord[] = []
    for (const u of next.users) {
      if (
        !u ||
        typeof u !== 'object' ||
        typeof u.id !== 'string' ||
        !u.id.trim() ||
        typeof u.username !== 'string' ||
        typeof u.passwordHash !== 'string' ||
        !u.passwordHash.startsWith('scrypt$')
      ) {
        continue
      }
      const lower = u.username.trim().toLowerCase()
      if (!lower || seenIds.has(u.id) || seenUsernames.has(lower)) continue
      seenIds.add(u.id)
      seenUsernames.add(lower)
      sanitizedUsers.push({
        id: u.id,
        username: u.username.trim(),
        passwordHash: u.passwordHash,
        passwordVersion: typeof u.passwordVersion === 'number' && Number.isFinite(u.passwordVersion) ? u.passwordVersion : 1,
        createdAt: typeof u.createdAt === 'string' ? u.createdAt : nowIso(),
        updatedAt: typeof u.updatedAt === 'string' ? u.updatedAt : nowIso(),
      })
    }
    const superadminUserId =
      typeof next.superadminUserId === 'string' && sanitizedUsers.some((u) => u.id === next.superadminUserId)
        ? next.superadminUserId
        : null
    const superadminTokenHash =
      typeof next.superadminTokenHash === 'string' && next.superadminTokenHash.startsWith('scrypt$')
        ? next.superadminTokenHash
        : this.state.superadminTokenHash

    const previousUsers = new Map(this.state.users.map((user) => [user.id, user]))
    for (const user of sanitizedUsers) {
      const previous = previousUsers.get(user.id)
      if (previous?.passwordHash !== user.passwordHash || previous.passwordVersion !== user.passwordVersion) {
        this.revokeUserSessions(user.id)
      }
    }
    for (const user of previousUsers.values()) {
      if (!seenIds.has(user.id)) this.revokeUserSessions(user.id)
    }

    this.state = {
      version: 1,
      users: sanitizedUsers,
      superadminUserId,
      superadminTokenHash,
      tokenVersion: typeof next.tokenVersion === 'number' && Number.isFinite(next.tokenVersion) ? next.tokenVersion : this.state.tokenVersion,
      updatedAt: nowIso(),
    }
    this.saveState()
  }
}

export class SlidingWindowRateLimiter {
  private buckets = new Map<string, number[]>()
  private readonly maxKeys: number

  constructor(maxKeys = 10_000) {
    this.maxKeys = maxKeys
  }

  private prune(now: number, windowMs: number): void {
    if (this.buckets.size < this.maxKeys) return
    for (const [k, timestamps] of this.buckets.entries()) {
      const fresh = timestamps.filter((t) => now - t < windowMs)
      if (fresh.length === 0) this.buckets.delete(k)
      else this.buckets.set(k, fresh)
    }
    while (this.buckets.size >= this.maxKeys) {
      const oldest = this.buckets.keys().next().value
      if (!oldest) break
      this.buckets.delete(oldest)
    }
  }

  check(key: string, limit: number, windowMs: number): { allowed: boolean; retryAfterSec: number; remaining: number } {
    const now = Date.now()
    const existing = (this.buckets.get(key) ?? []).filter((t) => now - t < windowMs)
    if (existing.length > 0) this.buckets.set(key, existing)
    else this.buckets.delete(key)

    if (existing.length >= limit) {
      const oldest = existing[0]
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000))
      return { allowed: false, retryAfterSec, remaining: 0 }
    }
    return { allowed: true, retryAfterSec: 0, remaining: Math.max(0, limit - existing.length) }
  }

  record(key: string, windowMs: number): void {
    const now = Date.now()
    this.prune(now, windowMs)
    const existing = (this.buckets.get(key) ?? []).filter((t) => now - t < windowMs)
    existing.push(now)
    this.buckets.set(key, existing)
  }

  consume(key: string, limit: number, windowMs: number): { allowed: boolean; retryAfterSec: number; remaining: number } {
    const status = this.check(key, limit, windowMs)
    if (!status.allowed) return status
    this.record(key, windowMs)
    return { allowed: true, retryAfterSec: 0, remaining: Math.max(0, status.remaining - 1) }
  }

  reset(key: string): void {
    this.buckets.delete(key)
  }
}
