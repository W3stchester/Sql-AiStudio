import { randomUUID, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, openSync, readFileSync, readSync, closeSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { isIP } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import express, { type Express, type NextFunction, type Request, type Response } from 'express'
import multer from 'multer'
import { extractTimestamp, extractUserAgent, INLINE_SCAN_REFERER, isInlineScan, normalizeDomain, parseRequestLine, writeAccessLog } from './accesslog.ts'
import {
  AuthError,
  AuthManager,
  buildSessionCookie,
  clearSessionCookie,
  extractSessionToken,
  SlidingWindowRateLimiter,
  type PublicUser,
} from './auth.ts'
import { BatchJobError, BatchJobManager, MAX_BATCH_CHUNK_BYTES } from './batchJobs.ts'
import { executeBatchScanAsync, MAX_BATCH_FILE_BYTES, parseBatchCsv } from './batchScan.ts'
import { geolocate } from './geoip.ts'
import {
  ALGORITHMS,
  DEFAULT_MODEL_ID,
  detectionResult,
  fingerprint,
  loadDefaultArtifacts,
  loadMetricsJson,
  MAX_QUERY,
  nowIso,
  validateModel,
  type DatasetRow,
  type PortableModel,
} from './ml.ts'
import { runIsolatedE2eLab } from './labDemo.ts'
import {
  addOrUpdateBlock,
  checkIpBlocked,
  generateWafRules,
  loadActiveBlocks,
  removeBlock,
} from './mitigation.ts'
import { PythonMlBridge } from './pythonMl.ts'
import {
  assertSafeLogPath,
  discoverLogSources,
  isReadableRegularFile,
  makeSourceId,
  validateCustomLogPath,
  type CustomLogSourceEntry,
  type DiscoveredLogSource,
} from './logDiscovery.ts'
import {
  alertsEnabled,
  getAlertDeliveryJob,
  getAlertMinRisk,
  getChannelAlertMinRisk,
  getEmailRecipients,
  getNotificationChannels,
  getTelegramChatIds,
  getTelegramRecipients,
  isChannelConfigured,
  normalizeRecipientSelection,
  resolveSelectedRecipients,
  sendChannelTestAlertDetailed,
  sendExportPackage,
  startEventAlertDispatch,
  startTelegramCallbackListener,
  validateAlertMinRisk,
  validateAlertToggle,
  validateChannelUpdate,
  validateConnectionToggle,
  validateExportSendPayload,
  type EmailChannelConfig,
  type TelegramChannelConfig,
} from './notifications.ts'
import {
  deleteBackupRun,
  executeBackup,
  getBackupConfig,
  resolveSafeBackupFilePath,
  serializeBackupStatus,
  startBackupScheduler,
  validateBackupConfigUpdate,
} from './backups.ts'
import {
  applyBackupRestore,
  buildManualBackup,
  executeSelectiveClear,
  inspectBackupRestore,
  parseBackupPayload,
  previewSelectiveClear,
  type ManualBackupBundle,
  type ManualBackupRequest,
  type RestoreApplyPlan,
  type SelectiveClearRequest,
} from './backupRestore.ts'
import { defaultScheduler, TaskPriority } from './priorityScheduler.ts'
import {
  eventTimestamp,
  getEventSourceKey,
  isQueryScanEvent,
  MemoryStore,
  type StoredEvent,
  type TelemetrySourceOption,
} from './store.ts'
import { streamCsvFile, TrainingJobManager } from './trainingJobs.ts'

const VERSION = '2.0.0'
const DEFAULT_UA = 'SQL-Sniffer-Client'
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024 // 2 GiB streaming ceiling
const CUSTOM_LOG_SOURCES_KEY = 'custom_log_sources'
const TELEMETRY_SCOPE_KEY = 'telemetry_source_scope'

export interface AppOptions {
  baseDir?: string
  backupBaseDir?: string
  store?: MemoryStore
  authFilePath?: string
  dbPath?: string | null
}

interface RequestAuthContext {
  user: PublicUser | null
  token: string | null
  transport: 'bearer' | 'cookie' | null
  envAdmin: boolean
  isAuthenticated: boolean
  isSuperadmin: boolean
}

function safeCompare(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.length !== bufB.length) return false
  return timingSafeEqual(bufA, bufB)
}

function isSameOriginRequest(req: Request): boolean {
  if (req.get('sec-fetch-site') === 'cross-site') return false
  const origin = req.get('origin')
  if (!origin) return true
  const host = (req.get('x-forwarded-host') || req.get('host') || '').split(',')[0].trim()
  try {
    return new URL(origin).host === host
  } catch {
    return false
  }
}

function hasEnvAdminToken(req: Request): boolean {
  const token = process.env.SQL_SNIFFER_ADMIN_TOKEN || ''
  if (!token) return false
  return safeCompare(token, req.get('x-sniffer-admin') || '')
}

function logTokenAllowed(req: Request): boolean {
  if (!isSameOriginRequest(req)) return false
  const token = process.env.SQL_SNIFFER_LOG_TOKEN || ''
  if (token) {
    return safeCompare(token, req.get('x-log-token') || '')
  }
  return true
}

function sanitizeHeaderField(raw: unknown, fallback: string, maxLen: number): string {
  if (typeof raw !== 'string') return fallback
  const clean = raw.replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim().slice(0, maxLen)
  return clean || fallback
}

function getClientIp(req: Request): string {
  const ip = req.ip || req.socket.remoteAddress || '127.0.0.1'
  return ip.replace(/^::ffff:/i, '')
}

function logAuthFailureForFail2ban(
  event: 'LOGIN_FAILED' | 'SUPERADMIN_TOKEN_FAILED',
  ip: string,
  username: unknown,
): void {
  const shouldEmit =
    process.env.NODE_ENV === 'production' ||
    Boolean(process.env.INVOCATION_ID) ||
    Boolean(process.env.JOURNAL_STREAM) ||
    process.env.SQL_SNIFFER_FAIL2BAN_LOG === '1'
  if (!shouldEmit) return
  const cleanIp = ip.trim()
  if (!cleanIp || isIP(cleanIp) === 0) return
  const safeUser =
    typeof username === 'string'
      ? username.replace(/[^A-Za-z0-9._@-]/g, '').slice(0, 64) || 'unknown'
      : 'unknown'
  console.log(`[sqlsniffer-auth] ${event} ip=${cleanIp} user=${safeUser}`)
}

function parseStrictIntParam(raw: unknown): number | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!/^-?\d+$/.test(trimmed)) return null
  const value = Number.parseInt(trimmed, 10)
  return Number.isSafeInteger(value) ? value : null
}

export function createApiApp(options: AppOptions = {}): { app: Express; store: MemoryStore; auth: AuthManager; stopMonitors: () => void } {
  const baseDir = options.baseDir ?? process.cwd()
  const configuredAuthPath = options.authFilePath ?? process.env.SQL_SNIFFER_AUTH_PATH ?? resolve(baseDir, 'data', 'auth.json')
  const authPath = isAbsolute(configuredAuthPath) ? configuredAuthPath : resolve(baseDir, configuredAuthPath)
  const resolvedDbPath =
    options.dbPath !== undefined
      ? options.dbPath
      : process.env.SQL_SNIFFER_DB_PATH ??
        (options.authFilePath ? resolve(dirname(authPath), 'sqlsniffer.db') : resolve(baseDir, 'data', 'sqlsniffer.db'))
  const backupBaseDir = options.backupBaseDir ?? (options.authFilePath ? dirname(authPath) : baseDir)
  const ownsStore = !options.store
  const store = options.store ?? new MemoryStore({ dbPath: resolvedDbPath })
  const auth = new AuthManager(authPath, store.createSessionStore())
  const rateLimiter = new SlidingWindowRateLimiter()
  const app = express()

  const getTelemetryScope = (): string[] | null => {
    const raw = store.getSetting<unknown>(TELEMETRY_SCOPE_KEY, null)
    if (!Array.isArray(raw)) return null
    const cleaned = [...new Set(raw.filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map((v) => v.trim()))]
    return cleaned.length > 0 ? cleaned : null
  }

  const trustProxyEnabled = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true'
  app.disable('x-powered-by')
  app.set('trust proxy', trustProxyEnabled ? 1 : false)
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin')
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    const isProd = process.env.NODE_ENV === 'production'
    const csp = isProd
      ? "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob:; font-src 'self' data: https://fonts.gstatic.com; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"
      : "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob:; font-src 'self' data: https://fonts.gstatic.com; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'"
    res.setHeader('Content-Security-Policy', csp)
    const forwardedProto = (req.get('x-forwarded-proto') || '').split(',')[0].trim().toLowerCase()
    if (req.secure || forwardedProto === 'https') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    }
    next()
  })

  const resolveRequestAuth = (req: Request): RequestAuthContext => {
    const { token, transport } = extractSessionToken({
      authorization: req.get('authorization'),
      cookie: req.get('cookie'),
    })
    const user = auth.resolveSession(token)
    const envAdmin = hasEnvAdminToken(req)
    return {
      user,
      token,
      transport,
      envAdmin,
      isAuthenticated: Boolean(user || envAdmin),
      isSuperadmin: Boolean(user?.isSuperadmin || envAdmin),
    }
  }

  const requireAuth = (req: Request, res: Response, next: NextFunction): void => {
    if (!isSameOriginRequest(req)) {
      res.status(403).json({ error: 'Cross-site requests are not permitted.' })
      return
    }
    const ctx = resolveRequestAuth(req)
    if (!ctx.isAuthenticated) {
      res.status(401).json({ error: 'Authentication required. Please sign in.' })
      return
    }
    res.locals.auth = ctx
    next()
  }

  const requireAdmin = (req: Request, res: Response, next: NextFunction): void => {
    if (!isSameOriginRequest(req)) {
      res.status(403).json({ error: 'Cross-site requests are not permitted.' })
      return
    }
    const ctx = resolveRequestAuth(req)
    if (!ctx.isAuthenticated) {
      const envTokenConfigured = Boolean(process.env.SQL_SNIFFER_ADMIN_TOKEN)
      res.status(envTokenConfigured ? 403 : 401).json({
        error: envTokenConfigured
          ? 'Superadmin session or valid server administrator token is required.'
          : 'Authentication required. Please sign in.',
      })
      return
    }
    if (!ctx.isSuperadmin) {
      res.status(403).json({ error: 'Superadmin privileges are required for this action.' })
      return
    }
    res.locals.auth = ctx
    next()
  }

  const handleAuthError = (res: Response, err: unknown, fallback = 'Authentication request failed.'): void => {
    if (err instanceof AuthError) {
      res.status(err.status).json({ error: err.message })
      return
    }
    res.status(400).json({ error: err instanceof Error ? err.message : fallback })
  }

  const configuredLogEnv = process.env.ACCESS_LOG_PATH || resolve(baseDir, 'logs', 'access.log')
  const defaultLogPath = isAbsolute(configuredLogEnv) ? configuredLogEnv : resolve(baseDir, configuredLogEnv)
  try {
    mkdirSync(resolve(baseDir, 'logs'), { recursive: true })
    if (!existsSync(defaultLogPath)) {
      writeFileSync(defaultLogPath, '', 'utf8')
    }
  } catch {
    // Ignore if filesystem is read-only.
  }

  const uploadDir = join(tmpdir(), 'sql-sniffer-uploads')
  try {
    mkdirSync(uploadDir, { recursive: true })
  } catch {
    // Ignore if tmpdir already exists
  }

  const upload = multer({
    storage: multer.diskStorage({
      destination: (_req, _file, cb) => {
        try {
          mkdirSync(uploadDir, { recursive: true })
        } catch {
          // ignore
        }
        cb(null, uploadDir)
      },
      filename: (_req, _file, cb) => {
        cb(null, `dataset-${randomUUID().replace(/-/g, '')}.csv`)
      },
    }),
    limits: { fileSize: MAX_UPLOAD_BYTES },
  })

  const batchUpload = multer({
    storage: multer.diskStorage({
      destination: (_req, _file, cb) => {
        try {
          mkdirSync(uploadDir, { recursive: true })
        } catch {
          // ignore
        }
        cb(null, uploadDir)
      },
      filename: (_req, _file, cb) => {
        cb(null, `batch-${randomUUID().replace(/-/g, '')}.csv`)
      },
    }),
    limits: { fileSize: MAX_BATCH_FILE_BYTES },
  })

  const pythonMl = new PythonMlBridge(baseDir)

  const batchJobs = new BatchJobManager({
    rootDir: join(tmpdir(), `sql-sniffer-batch-${randomUUID().slice(0, 8)}`),
    pythonBridge: pythonMl,
  })

  const resolveBatchOwnerId = (ctx: RequestAuthContext): string => {
    if (ctx.user?.id) return ctx.user.id
    if (ctx.envAdmin) return '__env_admin__'
    return '__anonymous__'
  }

  const resolveBatchDetectorModel = (rawModelId: string, body: Record<string, unknown>): {
    modelId: string
    modelName: string
    portable: PortableModel | null
  } => {
    const modelId = rawModelId.trim() || store.activeModel()
    if (modelId.length > 64 || /[\r\n\x00-\x1f\x7f]/.test(modelId)) {
      throw new BatchJobError(400, 'Invalid model selection.')
    }
    const defaults = loadDefaultArtifacts(baseDir)
    if (modelId === DEFAULT_MODEL_ID) {
      return { modelId, modelName: 'Default Logistic Regression', portable: null }
    }
    if (modelId in defaults) {
      return { modelId, modelName: defaults[modelId].name || modelId, portable: defaults[modelId].model }
    }
    if (typeof body.trained_model === 'string' && body.trained_model.trim()) {
      let parsedModel: unknown
      try {
        parsedModel = JSON.parse(body.trained_model)
      } catch {
        throw new BatchJobError(400, 'Uploaded browser model payload is not valid JSON.')
      }
      const portable = validateModel(parsedModel)
      const modelName = sanitizeHeaderField(body.model_name, modelId, 80)
      return { modelId, modelName, portable }
    }
    if (body.trained_model && typeof body.trained_model === 'object') {
      const portable = validateModel(body.trained_model)
      const modelName = sanitizeHeaderField(body.model_name, modelId, 80)
      return { modelId, modelName, portable }
    }
    if (store.hasModelRun(modelId)) {
      const runData = store.modelRun(modelId)
      const meta = store.modelRuns().find((r) => r.id === modelId)
      return { modelId, modelName: meta?.name || modelId, portable: runData.model }
    }
    throw new BatchJobError(404, 'Selected detector model was not found.')
  }

  const handleBatchJobError = (res: Response, err: unknown, fallback = 'Batch scan operation failed.'): void => {
    if (err instanceof BatchJobError) {
      res.status(err.status).json({ error: err.message })
      return
    }
    res.status(400).json({ error: err instanceof Error ? err.message : fallback })
  }

  const safeUnlinkTemp = (filePath?: string) => {
    if (!filePath) return
    try {
      if (existsSync(filePath)) unlinkSync(filePath)
    } catch {
      // ignore cleanup error
    }
  }

  const selectModel = (
    modelIdInput: unknown,
    supplied: unknown,
    useServerStorage: boolean,
  ): { modelId: string; portable: PortableModel | null } => {
    const resolvedId = useServerStorage ? store.activeModel() : modelIdInput || DEFAULT_MODEL_ID
    if (typeof resolvedId !== 'string' || resolvedId.length > 64) {
      throw new Error('Invalid model selection.')
    }
    if (resolvedId === DEFAULT_MODEL_ID) {
      return { modelId: resolvedId, portable: null }
    }
    const defaults = loadDefaultArtifacts(baseDir)
    if (resolvedId in defaults) {
      return { modelId: resolvedId, portable: defaults[resolvedId].model }
    }
    if (useServerStorage) {
      return { modelId: resolvedId, portable: store.modelRun(resolvedId).model }
    }
    if (supplied == null) {
      throw new Error('The selected model is missing.')
    }
    return { modelId: resolvedId, portable: validateModel(supplied) }
  }

  const runDetection = async (query: string, modelIdInput?: unknown, supplied?: unknown, useServerStorage = true) => {
    const { modelId, portable } = selectModel(modelIdInput, supplied, useServerStorage)
    if (!portable) {
      return pythonMl.detectDefault(query, baseDir)
    }
    const probs = await pythonMl.scoreQueries(portable, [query])
    return detectionResult(query, probs[0] ?? 0, modelId)
  }

  // ---- Authentication, Session & Single-Superadmin RBAC API ----
  app.use('/api/auth', (_req: Request, res: Response, next: NextFunction) => {
    res.set('Cache-Control', 'no-store')
    next()
  })

  app.get('/api/auth/status', (req: Request, res: Response) => {
    const ctx = resolveRequestAuth(req)
    res.json({
      initialized: auth.isInitialized(),
      authenticated: Boolean(ctx.user),
      user: ctx.user,
      has_superadmin: auth.hasSuperadmin(),
    })
  })

  app.post('/api/auth/bootstrap', express.json({ limit: '8kb' }), (req: Request, res: Response) => {
    if (!isSameOriginRequest(req)) {
      res.status(403).json({ error: 'Cross-site requests are not permitted.' })
      return
    }
    const ip = getClientIp(req)
    const ipLimit = rateLimiter.consume(`bootstrap:${ip}`, 5, 15 * 60 * 1000)
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSec))
      res.status(429).json({ error: 'Too many setup attempts. Please wait and try again.' })
      return
    }
    try {
      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>
      const { user, superadminToken } = auth.bootstrap(body.username, body.password)
      const session = auth.createSession(user.id)
      res.setHeader('Set-Cookie', buildSessionCookie(session.token))
      res.status(201).json({
        user,
        token: session.token,
        superadmin_token: superadminToken,
        has_superadmin: false,
      })
    } catch (err) {
      handleAuthError(res, err, 'Could not complete initial setup.')
    }
  })

  app.post('/api/auth/login', express.json({ limit: '8kb' }), (req: Request, res: Response) => {
    if (!isSameOriginRequest(req)) {
      res.status(403).json({ error: 'Cross-site requests are not permitted.' })
      return
    }
    const ip = getClientIp(req)
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>
    const usernameKey = typeof body.username === 'string' ? body.username.trim().toLowerCase().slice(0, 64) : ''
    const ipCheck = rateLimiter.check(`login-ip:${ip}`, 25, 15 * 60 * 1000)
    const pairCheck = rateLimiter.check(`login-pair:${ip}:${usernameKey}`, 10, 15 * 60 * 1000)
    if (!ipCheck.allowed || !pairCheck.allowed) {
      logAuthFailureForFail2ban('LOGIN_FAILED', ip, body.username)
      const retry = Math.max(ipCheck.retryAfterSec, pairCheck.retryAfterSec)
      res.setHeader('Retry-After', String(retry))
      res.status(429).json({ error: 'Too many failed sign-in attempts. Try again later.' })
      return
    }
    try {
      const user = auth.authenticate(body.username, body.password)
      rateLimiter.reset(`login-pair:${ip}:${usernameKey}`)
      const session = auth.createSession(user.id)
      res.setHeader('Set-Cookie', buildSessionCookie(session.token))
      res.json({
        user,
        token: session.token,
        has_superadmin: auth.hasSuperadmin(),
      })
    } catch (err) {
      logAuthFailureForFail2ban('LOGIN_FAILED', ip, body.username)
      rateLimiter.record(`login-ip:${ip}`, 15 * 60 * 1000)
      if (usernameKey) rateLimiter.record(`login-pair:${ip}:${usernameKey}`, 15 * 60 * 1000)
      handleAuthError(res, err, 'Invalid username or password.')
    }
  })

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    if (!isSameOriginRequest(req)) {
      res.status(403).json({ error: 'Cross-site requests are not permitted.' })
      return
    }
    const ctx = resolveRequestAuth(req)
    // Security: stop any incomplete browser uploads for this user on sign-out,
    // while keeping already-uploaded server-side scanning & training jobs running.
    if (ctx.user?.id) {
      batchJobs.abortUploadingJobsForUser(ctx.user.id)
    }
    auth.revokeSession(ctx.token)
    res.setHeader('Set-Cookie', clearSessionCookie())
    res.json({ ok: true })
  })

  app.post('/api/auth/superadmin/claim', requireAuth, express.json({ limit: '4kb' }), (req: Request, res: Response) => {
    const ctx = res.locals.auth as RequestAuthContext
    if (!ctx.user) {
      res.status(401).json({ error: 'Sign in with a user account to claim Superadmin access.' })
      return
    }
    const ip = getClientIp(req)
    const limitKey = `claim:${ip}:${ctx.user.id}`
    const check = rateLimiter.check(limitKey, 5, 15 * 60 * 1000)
    if (!check.allowed) {
      logAuthFailureForFail2ban('SUPERADMIN_TOKEN_FAILED', ip, ctx.user.username)
      res.setHeader('Retry-After', String(check.retryAfterSec))
      res.status(429).json({ error: 'Too many invalid Superadmin token attempts. Please wait before trying again.' })
      return
    }
    try {
      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>
      const user = auth.claimSuperadmin(ctx.user.id, body.token)
      rateLimiter.reset(limitKey)
      res.json({ user, has_superadmin: true })
    } catch (err) {
      if (err instanceof AuthError && err.status === 403) {
        logAuthFailureForFail2ban('SUPERADMIN_TOKEN_FAILED', ip, ctx.user.username)
        rateLimiter.record(limitKey, 15 * 60 * 1000)
      }
      handleAuthError(res, err, 'Could not verify Superadmin token.')
    }
  })

  app.post('/api/auth/superadmin/step-down', requireAdmin, (_req: Request, res: Response) => {
    const ctx = res.locals.auth as RequestAuthContext
    if (!ctx.user) {
      res.status(400).json({ error: 'Only an interactive Superadmin session can step down.' })
      return
    }
    try {
      const user = auth.relinquishSuperadmin(ctx.user.id)
      res.json({ user, has_superadmin: false })
    } catch (err) {
      handleAuthError(res, err, 'Could not relinquish Superadmin role.')
    }
  })

  app.post('/api/auth/superadmin/rotate', requireAdmin, (_req: Request, res: Response) => {
    const ctx = res.locals.auth as RequestAuthContext
    try {
      const { superadminToken, previousSuperadminDemoted } = auth.rotateSuperadminToken()
      const updatedUser = ctx.token ? auth.resolveSession(ctx.token) : null
      res.json({
        superadmin_token: superadminToken,
        previous_superadmin_demoted: previousSuperadminDemoted,
        user: updatedUser,
        has_superadmin: false,
      })
    } catch (err) {
      handleAuthError(res, err, 'Could not rotate Superadmin token.')
    }
  })

  app.post('/api/auth/change-password', requireAuth, express.json({ limit: '8kb' }), (req: Request, res: Response) => {
    const ctx = res.locals.auth as RequestAuthContext
    if (!ctx.user) {
      res.status(401).json({ error: 'Sign in with a user account first.' })
      return
    }
    try {
      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>
      const user = auth.changeOwnPassword(ctx.user.id, body.current_password, body.new_password)
      const session = auth.createSession(user.id)
      res.setHeader('Set-Cookie', buildSessionCookie(session.token))
      res.json({ user, token: session.token })
    } catch (err) {
      handleAuthError(res, err, 'Could not change password.')
    }
  })

  app.get('/api/auth/users', requireAdmin, (_req: Request, res: Response) => {
    res.json({ users: auth.listUsers(), has_superadmin: auth.hasSuperadmin() })
  })

  app.post('/api/auth/users', requireAdmin, express.json({ limit: '8kb' }), (req: Request, res: Response) => {
    try {
      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>
      const user = auth.createUser(body.username, body.password)
      res.status(201).json({ user, users: auth.listUsers() })
    } catch (err) {
      handleAuthError(res, err, 'Could not create user.')
    }
  })

  app.put('/api/auth/users/:id/password', requireAdmin, express.json({ limit: '8kb' }), (req: Request, res: Response) => {
    try {
      const id = String(req.params.id ?? '')
      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>
      const user = auth.resetUserPassword(id, body.password, false)
      res.json({ user })
    } catch (err) {
      handleAuthError(res, err, 'Could not reset password.')
    }
  })

  app.delete('/api/auth/users/:id', requireAdmin, (req: Request, res: Response) => {
    try {
      const id = String(req.params.id ?? '')
      const { deletedUsername } = auth.deleteUser(id, false)
      res.json({ deleted: true, username: deletedUsername, users: auth.listUsers() })
    } catch (err) {
      handleAuthError(res, err, 'Could not delete user.')
    }
  })

  // ---- Health & Model Metadata ----
  app.get('/api/health', async (_req: Request, res: Response) => {
    const defaults = loadDefaultArtifacts(baseDir)
    const activeId = store.activeModel()
    let activeName = 'Default Logistic Regression'
    let activeAlgorithm = 'logistic'
    let activeKind: 'built-in' | 'custom' = 'built-in'
    if (activeId !== DEFAULT_MODEL_ID) {
      if (activeId in defaults) {
        activeName = defaults[activeId].name || activeId
        activeAlgorithm = defaults[activeId].algorithm || 'logistic'
      } else {
        const customMeta = store.modelRuns().find((r) => r.id === activeId)
        if (customMeta) {
          activeName = customMeta.name
          activeAlgorithm = customMeta.algorithm
          activeKind = 'custom'
        }
      }
    }
    const mlInfo = await pythonMl.info()
    res.json({
      status: 'ok',
      version: VERSION,
      model_loaded: Object.keys(defaults).length > 0,
      ml_engine: mlInfo.engine,
      ml_backend: mlInfo.backend,
      python_version: mlInfo.python_version,
      active_model_id: activeId,
      active_model_name: activeName,
      active_model_algorithm: activeAlgorithm,
      active_model_kind: activeKind,
      custom_models_count: store.modelRuns().length,
      events_count: store.allEvents().length,
      alerts_enabled: alertsEnabled(store),
      event_storage: 'server',
      db_engine: store.isPersistent() ? 'sqlite' : 'memory',
      persistent_storage: true,
      auth_initialized: auth.isInitialized(),
    })
  })

  app.get('/api/model', requireAuth, (_req: Request, res: Response) => {
    const metrics = loadMetricsJson(baseDir)
    if (metrics) {
      res.json(metrics)
      return
    }
    res.status(404).json({ error: 'metrics not found' })
  })

  // ---- Scanning & Events ----
  app.post('/api/scan', requireAuth, express.json({ limit: '4mb' }), async (req: Request, res: Response) => {
    const ip = getClientIp(req)
    const scanLimit = rateLimiter.consume(`scan:${ip}`, 120, 60 * 1000)
    if (!scanLimit.allowed) {
      res.setHeader('Retry-After', String(scanLimit.retryAfterSec))
      res.status(429).json({ error: 'Too many scan requests. Please slow down.' })
      return
    }
    const ctx = res.locals.auth as RequestAuthContext
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({ error: 'Invalid request body.' })
      return
    }
    const body = req.body as Record<string, unknown>
    if (typeof body.query !== 'string') {
      res.status(400).json({ error: "Query must be a non-empty string." })
      return
    }
    const query = body.query.trim()
    if (!query) {
      res.status(400).json({ error: "missing 'query'" })
      return
    }
    if (query.length > MAX_QUERY) {
      res.status(400).json({ error: `Query exceeds maximum length of ${MAX_QUERY} characters.` })
      return
    }

    const rawIp = typeof body.source_ip === 'string' ? body.source_ip.trim() : ''
    const sourceIp = rawIp && isIP(rawIp) ? rawIp : getClientIp(req)
    const source = sanitizeHeaderField(body.source, 'scanner', 64)
    const rawMethod = sanitizeHeaderField(body.method, 'GET', 12).toUpperCase()
    const method = /^[A-Z]{1,12}$/.test(rawMethod) ? rawMethod : 'GET'
    const userAgent = sanitizeHeaderField(body.user_agent ?? req.get('user-agent'), DEFAULT_UA, 512)
    const rawPath = sanitizeHeaderField(body.path, '/search', 2048)
    const reqPath = rawPath.startsWith('/') ? rawPath.replace(/\s+/g, '%20') : '/search'
    const readOnlyViewer = !ctx.isSuperadmin
    const browser = readOnlyViewer || body.storage === 'browser'
    const useServerModel = readOnlyViewer ? true : !browser

    let result
    try {
      result = await defaultScheduler.run(TaskPriority.CRITICAL, 'Query Scan', () =>
        runDetection(query, readOnlyViewer ? undefined : body.model_id, readOnlyViewer ? undefined : body.trained_model, useServerModel),
      )
    } catch {
      res.status(400).json({ error: 'The selected detector could not be loaded.' })
      return
    }

    const geo = geolocate(sourceIp, req.headers)
    const explicitDomain = normalizeDomain(typeof body.domain === 'string' ? body.domain : null)
    const headerHost = (req.get('x-forwarded-host') || req.get('host') || '').split(',')[0].trim()
    const resolvedDomain = explicitDomain || normalizeDomain(headerHost)
    const logLine = browser
      ? ''
      : writeAccessLog(defaultLogPath, sourceIp, method, `${reqPath}?q=${encodeURIComponent(query)}`, userAgent, INLINE_SCAN_REFERER)

    const blockedSource = checkIpBlocked(store, sourceIp, false)
    let explainability = null
    try {
      explainability = await pythonMl.explainQuery(query, 8)
    } catch {
      explainability = null
    }

    const baseEvent: Omit<StoredEvent, 'id' | 'record_key'> = {
      ...result,
      ts: eventTimestamp(),
      source_ip: sourceIp,
      method,
      path: reqPath,
      user_agent: userAgent,
      source,
      log_source: source === 'scanner' ? 'Query Scan' : null,
      domain: resolvedDomain,
      log_line: logLine.trim(),
      ...geo,
      alerted: 0,
    }
    const extraMeta = {
      attack_type_method: result.attack_type_method || 'post-detection-rule-tagging',
      normalized_query: explainability?.normalized_query ?? result.normalized_query,
      normalization_changed: explainability?.normalization_changed ?? result.normalization_changed,
      ...(explainability ? { explainability } : {}),
      ...(blockedSource ? { source_ip_blocked: true } : {}),
    }

    if (browser) {
      const id = randomUUID().replace(/-/g, '')
      const alertDelivery =
        !readOnlyViewer && result.prediction === 1 ? startEventAlertDispatch(store, { ...baseEvent, id }) : null
      res.json({
        ...baseEvent,
        ...extraMeta,
        id,
        record_key: id,
        ...(readOnlyViewer ? { read_only: true } : {}),
        ...(alertDelivery ? { alert_delivery: alertDelivery } : {}),
      })
      return
    }

    const saved = store.insertEvent(baseEvent)
    const alertDelivery =
      result.prediction === 1
        ? startEventAlertDispatch(store, saved, {
            onAnySent: () => store.markEventAlerted(saved.id),
          })
        : null
    res.json({
      ...saved,
      ...extraMeta,
      ...(alertDelivery ? { alert_delivery: alertDelivery } : {}),
    })
  })

  app.post('/api/scan/batch', requireAuth, batchUpload.single('dataset'), async (req: Request, res: Response) => {
    const tempPath = req.file?.path
    try {
      const ip = getClientIp(req)
      const limit = rateLimiter.consume(`batch-scan:${ip}`, 30, 60 * 1000)
      if (!limit.allowed) {
        res.setHeader('Retry-After', String(limit.retryAfterSec))
        res.status(429).json({ error: 'Too many batch scan requests. Please wait and try again.' })
        return
      }
      if (!tempPath || !existsSync(tempPath)) {
        res.status(400).json({ error: 'Upload a CSV file containing queries to scan.' })
        return
      }

      const rawModelId = typeof req.body?.model_id === 'string' && req.body.model_id.trim()
        ? req.body.model_id.trim()
        : store.activeModel()
      if (rawModelId.length > 64 || /[\r\n\x00-\x1f\x7f]/.test(rawModelId)) {
        res.status(400).json({ error: 'Invalid model selection.' })
        return
      }

      const defaults = loadDefaultArtifacts(baseDir)
      let portable: PortableModel | null = null
      let modelName = 'Default Logistic Regression'

      if (rawModelId === DEFAULT_MODEL_ID) {
        portable = null
        modelName = 'Default Logistic Regression'
      } else if (rawModelId in defaults) {
        portable = defaults[rawModelId].model
        modelName = defaults[rawModelId].name || rawModelId
      } else if (typeof req.body?.trained_model === 'string' && req.body.trained_model.trim()) {
        let parsedModel: unknown
        try {
          parsedModel = JSON.parse(req.body.trained_model)
        } catch {
          res.status(400).json({ error: 'Uploaded browser model payload is not valid JSON.' })
          return
        }
        portable = validateModel(parsedModel)
        const suppliedName = sanitizeHeaderField(req.body?.model_name, rawModelId, 80)
        modelName = suppliedName
      } else if (store.hasModelRun(rawModelId)) {
        const runData = store.modelRun(rawModelId)
        portable = runData.model
        const meta = store.modelRuns().find((r) => r.id === rawModelId)
        modelName = meta?.name || rawModelId
      } else {
        res.status(404).json({ error: 'Selected detector model was not found.' })
        return
      }

      const csvContent = readFileSync(tempPath, 'utf8')
      const parsedCsv = parseBatchCsv(csvContent)
      const fileName = basename(req.file?.originalname || 'batch.csv')

      const response = await defaultScheduler.run(TaskPriority.BACKGROUND, 'Batch Scan', () =>
        executeBatchScanAsync({
          parsed: parsedCsv,
          modelId: rawModelId,
          modelName,
          portable,
          baseDir,
          fileName,
          pythonBridge: pythonMl,
        }),
      )
      res.json(response)
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Batch scan failed.' })
    } finally {
      safeUnlinkTemp(tempPath)
    }
  })

  // ---- Streaming Parallel Batch CSV Scan Jobs (supports up to 1 GiB / unlimited rows) ----
  app.use('/api/scan/batch/jobs', (_req, res, next) => {
    res.set('Cache-Control', 'no-store')
    next()
  })

  app.get('/api/scan/batch/jobs/active', requireAuth, (_req: Request, res: Response) => {
    const ctx = res.locals.auth as RequestAuthContext
    const ownerId = resolveBatchOwnerId(ctx)
    res.json({ job: batchJobs.getActiveJobForUser(ownerId) })
  })

  app.post('/api/scan/batch/jobs', requireAuth, express.json({ limit: '16mb' }), (req: Request, res: Response) => {
    try {
      const ctx = res.locals.auth as RequestAuthContext
      const ownerId = resolveBatchOwnerId(ctx)
      const ip = getClientIp(req)
      const limit = rateLimiter.consume(`batch-job-init:${ip}`, 30, 60 * 1000)
      if (!limit.allowed) {
        res.setHeader('Retry-After', String(limit.retryAfterSec))
        res.status(429).json({ error: 'Too many batch scan requests. Please wait and try again.' })
        return
      }
      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>
      const fileName = typeof body.file_name === 'string' && body.file_name.trim() ? body.file_name.trim() : 'batch.csv'
      const totalBytes = typeof body.total_bytes === 'number' ? body.total_bytes : Number(body.total_bytes)
      const rawModelId = typeof body.model_id === 'string' ? body.model_id : store.activeModel()
      const resolved = resolveBatchDetectorModel(rawModelId, body)

      const job = batchJobs.createJob({
        ownerId,
        fileName,
        totalBytes,
        modelId: resolved.modelId,
        modelName: resolved.modelName,
        portable: resolved.portable,
        baseDir,
      })
      res.status(201).json({ job })
    } catch (err) {
      handleBatchJobError(res, err, 'Could not start batch scan.')
    }
  })

  app.post(
    '/api/scan/batch/jobs/:id/chunk',
    requireAuth,
    express.raw({ type: 'application/octet-stream', limit: MAX_BATCH_CHUNK_BYTES }),
    async (req: Request, res: Response) => {
      try {
        const ctx = res.locals.auth as RequestAuthContext
        const ownerId = resolveBatchOwnerId(ctx)
        const jobId = String(req.params.id ?? '')
        const rawOffset = req.get('x-chunk-offset') ?? '0'
        if (!/^\d+$/.test(rawOffset.trim())) {
          throw new BatchJobError(400, 'Invalid chunk offset header.')
        }
        const offset = Number.parseInt(rawOffset.trim(), 10)
        const chunk = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0)
        const job = await batchJobs.appendChunk(jobId, ownerId, chunk, offset)
        res.status(202).json({ job })
      } catch (err) {
        handleBatchJobError(res, err, 'Failed to process uploaded CSV chunk.')
      }
    },
  )

  app.post('/api/scan/batch/jobs/:id/finish-upload', requireAuth, async (req: Request, res: Response) => {
    try {
      const ctx = res.locals.auth as RequestAuthContext
      const ownerId = resolveBatchOwnerId(ctx)
      const jobId = String(req.params.id ?? '')
      const job = await batchJobs.finishUpload(jobId, ownerId)
      res.json({ job })
    } catch (err) {
      handleBatchJobError(res, err, 'Failed to finalize batch CSV upload.')
    }
  })

  app.get('/api/scan/batch/jobs/:id', requireAuth, (req: Request, res: Response) => {
    try {
      const ctx = res.locals.auth as RequestAuthContext
      const ownerId = resolveBatchOwnerId(ctx)
      const jobId = String(req.params.id ?? '')
      const includePreview = req.query.preview !== '0'
      const job = batchJobs.getJob(jobId, ownerId, includePreview)
      res.json({ job })
    } catch (err) {
      handleBatchJobError(res, err, 'Batch scan job not found.')
    }
  })

  app.post('/api/scan/batch/jobs/:id/cancel', requireAuth, async (req: Request, res: Response) => {
    try {
      const ctx = res.locals.auth as RequestAuthContext
      const ownerId = resolveBatchOwnerId(ctx)
      const jobId = String(req.params.id ?? '')
      const job = await batchJobs.cancelJob(jobId, ownerId)
      res.json({ job })
    } catch (err) {
      handleBatchJobError(res, err, 'Could not cancel batch scan.')
    }
  })

  app.delete('/api/scan/batch/jobs/:id', requireAuth, async (req: Request, res: Response) => {
    try {
      const ctx = res.locals.auth as RequestAuthContext
      const ownerId = resolveBatchOwnerId(ctx)
      const jobId = String(req.params.id ?? '')
      const deleted = await batchJobs.deleteJob(jobId, ownerId)
      res.json({ deleted })
    } catch (err) {
      handleBatchJobError(res, err, 'Could not discard batch scan.')
    }
  })

  app.get('/api/scan/batch/jobs/:id/export', requireAuth, async (req: Request, res: Response) => {
    try {
      const ctx = res.locals.auth as RequestAuthContext
      const ownerId = resolveBatchOwnerId(ctx)
      const jobId = String(req.params.id ?? '')
      const rawFormat = String(req.query.format ?? 'csv').toLowerCase()
      if (rawFormat !== 'csv' && rawFormat !== 'json') {
        throw new BatchJobError(400, 'Export format must be csv or json.')
      }
      await batchJobs.streamExport(jobId, ownerId, rawFormat, res)
    } catch (err) {
      if (!res.headersSent) {
        handleBatchJobError(res, err, 'Could not export batch scan results.')
      } else {
        res.end()
      }
    }
  })

  app.get('/api/jobs/active-summary', requireAuth, (_req: Request, res: Response) => {
    res.set('Cache-Control', 'no-store')
    const ctx = res.locals.auth as RequestAuthContext
    const ownerId = resolveBatchOwnerId(ctx)
    const batchSummary = batchJobs.getActiveSummaryForUser(ownerId)
    const activeTraining = ctx.isSuperadmin
      ? [
          ...trainingJobs.listJobs('server'),
          ...trainingJobs.listJobs('browser'),
        ].filter((j) => j.status === 'running' || j.status === 'queued')
      : []
    res.json({
      batch: batchSummary,
      training: {
        active: activeTraining.length > 0,
        count: activeTraining.length,
        jobs: activeTraining.map((j) => ({
          id: j.id,
          name: j.name,
          status: j.status,
          stage: j.stage,
          progress: j.progress,
        })),
      },
    })
  })

  app.get('/api/alerts/:jobId', requireAdmin, (req: Request, res: Response) => {
    res.set('Cache-Control', 'no-store')
    const jobId = String(req.params.jobId ?? '')
    if (!/^[a-f0-9]{32}$/.test(jobId)) {
      res.status(400).json({ error: 'Invalid notification job ID.' })
      return
    }
    const job = getAlertDeliveryJob(jobId)
    if (!job) {
      res.status(404).json({ error: 'Notification status not found.' })
      return
    }
    res.json(job)
  })

  app.post('/api/reset', requireAdmin, (_req: Request, res: Response) => {
    const cleared = store.clearEvents()
    res.json({ status: 'ok', cleared })
  })

  app.get('/api/events', requireAuth, (req: Request, res: Response) => {
    let limit = 50
    if (req.query.limit !== undefined && req.query.limit !== '') {
      const parsed = parseStrictIntParam(req.query.limit)
      if (parsed === null || parsed < 1 || parsed > 500) {
        res.status(400).json({ error: 'Query parameter "limit" must be an integer between 1 and 500.' })
        return
      }
      limit = parsed
    }

    let offset = 0
    if (req.query.offset !== undefined && req.query.offset !== '') {
      const parsed = parseStrictIntParam(req.query.offset)
      if (parsed === null || parsed < 0 || parsed > 1_000_000) {
        res.status(400).json({ error: 'Query parameter "offset" must be a non-negative integer.' })
        return
      }
      offset = parsed
    }

    let beforeId: number | undefined
    if (req.query.before_id !== undefined && req.query.before_id !== '') {
      const parsed = parseStrictIntParam(req.query.before_id)
      if (parsed === null || parsed < 0) {
        res.status(400).json({ error: 'Query parameter "before_id" must be a non-negative integer.' })
        return
      }
      beforeId = parsed
    }

    const verdict = typeof req.query.verdict === 'string' ? req.query.verdict.trim() : undefined
    if (verdict && !['all', 'suspicious', 'normal', '0', '1'].includes(verdict.toLowerCase())) {
      res.status(400).json({ error: 'Query parameter "verdict" must be suspicious, normal, or all.' })
      return
    }

    const alerted = typeof req.query.alerted === 'string' ? req.query.alerted.trim() : undefined
    if (alerted && !['all', '0', '1', 'true', 'false'].includes(alerted.toLowerCase())) {
      res.status(400).json({ error: 'Query parameter "alerted" must be 0, 1, true, false, or all.' })
      return
    }

    const from = typeof req.query.from === 'string' ? req.query.from.trim() : undefined
    if (from && (from.length > 64 || Number.isNaN(Date.parse(from)))) {
      res.status(400).json({ error: 'Query parameter "from" must be a valid ISO timestamp.' })
      return
    }

    const until = typeof req.query.until === 'string' ? req.query.until.trim() : undefined
    if (until && (until.length > 64 || Number.isNaN(Date.parse(until)))) {
      res.status(400).json({ error: 'Query parameter "until" must be a valid ISO timestamp.' })
      return
    }

    const search = typeof req.query.search === 'string' ? req.query.search : undefined
    if (search && search.length > 500) {
      res.status(400).json({ error: 'Search filter is too long (max 500 characters).' })
      return
    }

    const attackType = typeof req.query.attack_type === 'string' ? req.query.attack_type : undefined
    if (attackType && attackType.length > 120) {
      res.status(400).json({ error: 'Attack type filter is too long (max 120 characters).' })
      return
    }

    let requestedSources: string[] | undefined
    if (req.query.source !== undefined) {
      const rawList = Array.isArray(req.query.source) ? req.query.source : [req.query.source]
      const parsedSources: string[] = []
      for (const item of rawList) {
        if (typeof item !== 'string') {
          res.status(400).json({ error: 'Query parameter "source" must be a string.' })
          return
        }
        const clean = item.trim()
        if (!clean || clean === 'all') continue
        if (clean.length > 512 || /[\x00-\x1f\x7f]/.test(clean)) {
          res.status(400).json({ error: 'Query parameter "source" contains an invalid identifier.' })
          return
        }
        if (!parsedSources.includes(clean)) parsedSources.push(clean)
      }
      if (parsedSources.length > 100) {
        res.status(400).json({ error: 'Too many source filters requested (max 100).' })
        return
      }
      if (parsedSources.length > 0) requestedSources = parsedSources
    }

    let minRisk: number | undefined
    if (req.query.min_risk !== undefined && req.query.min_risk !== '') {
      const rawMinRisk = typeof req.query.min_risk === 'string' ? req.query.min_risk.trim() : ''
      if (!/^\d+(?:\.\d+)?$/.test(rawMinRisk)) {
        res.status(400).json({ error: 'Query parameter "min_risk" must be a number between 0 and 100.' })
        return
      }
      const parsedMinRisk = Number(rawMinRisk)
      if (!Number.isFinite(parsedMinRisk) || parsedMinRisk < 0 || parsedMinRisk > 100) {
        res.status(400).json({ error: 'Query parameter "min_risk" must be a number between 0 and 100.' })
        return
      }
      minRisk = parsedMinRisk
    }

    const configuredScope = getTelemetryScope()
    const effectiveSources =
      configuredScope === null
        ? requestedSources
        : requestedSources
          ? requestedSources.filter((src) => configuredScope.includes(src))
          : configuredScope

    const page = store.eventPage(limit, offset, {
      verdict: verdict && verdict.toLowerCase() !== 'all' ? verdict : undefined,
      attack_type: attackType,
      search,
      from,
      until,
      alerted: alerted && alerted.toLowerCase() !== 'all' ? alerted : undefined,
      before_id: beforeId,
      sources: effectiveSources,
      min_risk: minRisk,
    })
    res.json(page)
  })

  app.delete('/api/events/:id', requireAdmin, (req: Request, res: Response) => {
    const id = parseStrictIntParam(req.params.id)
    if (id === null || id < 1) {
      res.status(400).json({ error: 'Event ID must be a positive integer.' })
      return
    }
    const existing = store.getEventById(id)
    if (!existing) {
      res.status(404).json({ error: 'Event not found.' })
      return
    }
    if (!isQueryScanEvent(existing)) {
      res.status(403).json({
        error: 'Events ingested from log sources cannot be deleted individually. Use Clear History to clear log events.',
      })
      return
    }
    store.deleteEventById(id)
    res.json({ deleted: true, id })
  })

  app.get('/api/stats', requireAuth, (_req: Request, res: Response) => {
    const data: Record<string, unknown> = store.getStats(new Date(), getTelemetryScope())
    const metrics = loadMetricsJson(baseDir)
    if (metrics) {
      const headline = (metrics.headline && typeof metrics.headline === 'object' ? metrics.headline : {}) as Record<string, unknown>
      data.model = {
        ...headline,
        generalisation: metrics.experiment_2_unseen ?? {},
      }
    }
    res.json(data)
  })

  // ---- Model Lab API ----
  const trainingJobs = new TrainingJobManager({ baseDir })

  app.use('/api/model-lab', (_req, res, next) => {
    res.set('Cache-Control', 'no-store')
    next()
  })

  app.get('/api/model-lab', requireAuth, (_req: Request, res: Response) => {
    const ctx = res.locals.auth as RequestAuthContext
    const baseline = loadMetricsJson(baseDir)
    const builtIn: Record<string, unknown>[] = []
    if (baseline) {
      const exp1 = baseline.experiment_1 as Record<string, unknown> | undefined
      const exp1Cm = exp1?.confusion_matrix as { tp: number; tn: number; fp: number; fn: number } | undefined
      builtIn.push({
        id: DEFAULT_MODEL_ID,
        name: 'Default Logistic Regression',
        algorithm: 'logistic',
        description: 'Original detector with word and character features.',
        benchmark: {
          ...(baseline.headline as Record<string, unknown>),
          ...(typeof exp1?.samples === 'number' ? { rows: exp1.samples } : {}),
          ...(exp1Cm ? { confusion: exp1Cm } : {}),
        },
        benchmark_label: 'Original held-out benchmark',
      })
    }
    for (const item of Object.values(loadDefaultArtifacts(baseDir))) {
      const { model: _omit, ...rest } = item
      builtIn.push(rest)
    }

    res.json({
      defaults: builtIn,
      active: store.activeModel(),
      algorithms: Object.entries(ALGORITHMS).map(([id, info]) => ({ id, ...info })),
      runs: store.modelRuns(),
      jobs: ctx.isSuperadmin ? trainingJobs.listJobs('server') : [],
      mode: 'server',
      limits: { mib: null, rows: null },
    })
  })

  app.get('/api/model-lab/jobs', requireAdmin, (_req: Request, res: Response) => {
    res.json({ jobs: trainingJobs.listJobs('server') })
  })

  app.delete('/api/model-lab/jobs/:id', requireAdmin, (req: Request, res: Response) => {
    const id = String(req.params.id ?? '')
    const deleted = trainingJobs.deleteJob(id)
    if (!deleted) {
      res.status(404).json({ error: 'Training job not found.' })
      return
    }
    res.json({ deleted: true })
  })

  app.delete('/api/model-lab/runs/:id', requireAdmin, (req: Request, res: Response) => {
    const id = String(req.params.id ?? '')
    const deleted = store.deleteModelRun(id)
    if (!deleted) {
      res.status(404).json({ error: 'Custom model not found.' })
      return
    }
    res.json({ deleted: true, active: store.activeModel() })
  })

  app.post('/api/model-lab/train', requireAdmin, upload.single('dataset'), (req: Request, res: Response) => {
    try {
      const name = String(req.body?.name ?? '').trim()
      if (name.length < 1 || name.length > 80 || /[\r\n\x00-\x1f\x7f]/.test(name)) {
        throw new Error('Enter a printable training name of 1–80 characters.')
      }
      if (!req.file?.path) {
        throw new Error('Select a training CSV file.')
      }
      const algorithm = String(req.body?.algorithm ?? '')
      if (!(algorithm in ALGORITHMS)) {
        throw new Error('Choose a supported detector algorithm.')
      }
      const rawPercent = String(req.body?.percent ?? '100').trim()
      const rawSeed = String(req.body?.seed ?? '42').trim()
      if (!/^\d+$/.test(rawPercent) || !/^-?\d+$/.test(rawSeed)) {
        throw new Error('Training percentage and random seed must be whole integers.')
      }
      const percent = Number.parseInt(rawPercent, 10)
      const strategy = String(req.body?.strategy ?? 'random')
      const seed = Number.parseInt(rawSeed, 10)
      if (!Number.isSafeInteger(percent) || percent < 1 || percent > 100) {
        throw new Error('Choose a training percentage between 1 and 100.')
      }
      if (!Number.isSafeInteger(seed) || seed < -2_147_483_648 || seed > 2_147_483_647) {
        throw new Error('Random seed must be a 32-bit integer.')
      }
      if (strategy !== 'random' && strategy !== 'first' && strategy !== 'last') {
        throw new Error('Choose a valid split strategy.')
      }

      const job = trainingJobs.startJob(store, {
        mode: 'server',
        name,
        algorithm,
        file: basename(req.file.originalname || 'dataset.csv'),
        tempPath: req.file.path,
        percent,
        strategy,
        seed,
      })
      res.status(202).json({ job })
    } catch (err) {
      safeUnlinkTemp(req.file?.path)
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid training request.' })
    }
  })

  app.post('/api/model-lab/test', requireAdmin, upload.single('dataset'), async (req: Request, res: Response) => {
    const tempPath = req.file?.path
    try {
      const runId = String(req.body?.id ?? '')
      const source = String(req.body?.source ?? '')
      const record = store.modelRun(runId)

      let rows: DatasetRow[]
      let title: string
      if (source === 'holdout') {
        rows = record.holdout
        title = 'Training CSV remainder'
        if (
          !Array.isArray(rows) ||
          rows.some(
            (r) =>
              !Array.isArray(r) ||
              r.length !== 2 ||
              typeof r[0] !== 'string' ||
              r[0].length > MAX_QUERY ||
              (r[1] !== 0 && r[1] !== 1),
          )
        ) {
          throw new Error('The saved test rows are invalid.')
        }
      } else if (source === 'file' && tempPath) {
        const streamed = await streamCsvFile(tempPath, { maxInMemoryRows: 250_000 })
        rows = streamed.rows
        title = basename(req.file?.originalname || 'test.csv')
      } else {
        throw new Error('Choose the training CSV remainder or upload a test CSV.')
      }

      const fps = record.fingerprints
      if (!Array.isArray(fps) || !fps.every((v) => typeof v === 'string' && v.length === 20)) {
        throw new Error('Invalid training fingerprints.')
      }
      const seen = new Set(fps)
      const distinct = rows.filter((r) => !seen.has(fingerprint(r[0])))
      if (!distinct.length) {
        throw new Error('No unseen test rows remain after removing matches with the training set.')
      }

      const probs = await defaultScheduler.run(TaskPriority.NORMAL, 'Model Evaluation', () =>
        pythonMl.scoreQueries(record.model, distinct.map((r) => r[0])),
      )
      const metrics = await pythonMl.evaluate(distinct, probs)
      const result = {
        id: randomUUID().replace(/-/g, ''),
        created: nowIso(),
        source: title,
        excluded: rows.length - distinct.length,
        ...metrics,
      }
      store.addModelTest(runId, result)
      res.json({ result })
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid model or request.' })
    } finally {
      safeUnlinkTemp(tempPath)
    }
  })

  app.post('/api/model-lab/active', requireAdmin, express.json({ limit: '1mb' }), (req: Request, res: Response) => {
    const modelId = req.body?.id
    const defaults = loadDefaultArtifacts(baseDir)
    if (typeof modelId !== 'string' || (modelId !== DEFAULT_MODEL_ID && !(modelId in defaults) && !store.hasModelRun(modelId))) {
      res.status(404).json({ error: 'Unknown model.' })
      return
    }
    store.setSetting('active_model', modelId)
    res.json({ active: modelId })
  })

  // ---- Log Sources API (Auto-discovery + Multi-location Sniffing) ----
  const getCustomSources = (): CustomLogSourceEntry[] =>
    store.getSetting<CustomLogSourceEntry[]>(CUSTOM_LOG_SOURCES_KEY, [])

  let discoveryCache = discoverLogSources({
    baseDir,
    defaultLogPath,
    customSources: getCustomSources(),
  })

  const refreshDiscovery = () => {
    discoveryCache = discoverLogSources({
      baseDir,
      defaultLogPath,
      customSources: getCustomSources(),
    })
    return discoveryCache
  }

  interface ActiveLogWatcher {
    id: string
    label: string
    server: string
    path: string
    domain: string | null
    offset: number
    partial: string
    lines: number
    recorded: number
    error: string | null
  }

  const monitorState: {
    running: boolean
    parameter: string
    error: string | null
    timer: NodeJS.Timeout | null
    watchers: Map<string, ActiveLogWatcher>
  } = {
    running: false,
    parameter: '',
    error: null,
    timer: null,
    watchers: new Map(),
  }

  const MAX_PARTIAL_LINE_BYTES = 65_536

  const recordLogLine = async (
    line: string,
    parameter: string,
    meta: { logSource: string; logPath: string; domain?: string | null },
  ): Promise<boolean> => {
    if (isInlineScan(line)) return false
    const parsed = parseRequestLine(line)
    if (!parsed) return false
    const qIdx = parsed.target.indexOf('?')
    if (qIdx < 0) return false
    const pathPart = parsed.target.slice(0, qIdx)
    const searchPart = parsed.target.slice(qIdx + 1)
    const params = new URLSearchParams(searchPart)
    let query = ''
    for (const [k, v] of params.entries()) {
      if ((!parameter || parameter === k) && v.trim()) {
        query = v.trim()
        break
      }
    }
    if (!query) return false
    const truncated = query.slice(0, MAX_QUERY)
    const result = await runDetection(truncated, undefined, undefined, true)
    const event: Omit<StoredEvent, 'id' | 'record_key'> = {
      ...result,
      ...geolocate(parsed.ip),
      source_ip: parsed.ip,
      method: parsed.method,
      path: pathPart,
      user_agent: extractUserAgent(line),
      source: 'monitor',
      log_source: meta.logSource,
      log_path: meta.logPath,
      domain: parsed.domain || meta.domain || null,
      log_line: line.trim(),
      ts: extractTimestamp(line) || eventTimestamp(),
      alerted: 0,
    }
    const saved = store.insertEvent(event)
    if (result.prediction === 1) {
      startEventAlertDispatch(store, saved, {
        onAnySent: () => store.markEventAlerted(saved.id),
      })
    }
    return true
  }

  const stopMonitor = () => {
    if (monitorState.timer) {
      clearInterval(monitorState.timer)
      monitorState.timer = null
    }
    monitorState.running = false
    monitorState.watchers.clear()
  }

  const serializeLogSources = (rescan = false) => {
    const discovered = rescan ? refreshDiscovery() : discoveryCache
    const activeIds = Array.from(monitorState.watchers.keys())
    let totalLines = 0
    let totalRecorded = 0
    for (const w of monitorState.watchers.values()) {
      totalLines += w.lines
      totalRecorded += w.recorded
    }
    return {
      mode: 'local' as const,
      running: monitorState.running,
      source: activeIds[0] ?? null,
      active_sources: activeIds,
      parameter: monitorState.parameter,
      lines: totalLines,
      recorded: totalRecorded,
      error: monitorState.error,
      detected_servers: discovered.detected_servers,
      scanned_at: discovered.scanned_at,
      sources: discovered.sources.map((item: DiscoveredLogSource) => {
        const watcher = monitorState.watchers.get(item.id)
        return {
          ...item,
          active: Boolean(watcher),
          lines: watcher?.lines ?? 0,
          recorded: watcher?.recorded ?? 0,
          error: watcher?.error ?? null,
        }
      }),
      saved: store.getSetting<{ source?: string; sources?: string[]; parameter?: string }>('log_source', {}),
    }
  }

  app.use('/api/log-source', (_req: Request, res: Response, next: NextFunction) => {
    res.set('Cache-Control', 'no-store')
    next()
  }, requireAdmin)

  app.get('/api/log-source', (req: Request, res: Response) => {
    if (!logTokenAllowed(req)) {
      res.json({ mode: 'restricted', token_required: Boolean(process.env.SQL_SNIFFER_LOG_TOKEN) })
      return
    }
    res.json(serializeLogSources(false))
  })

  app.post('/api/log-source/discover', (req: Request, res: Response) => {
    if (!logTokenAllowed(req)) {
      res.status(403).json({ error: 'Log sources can only be managed by an authorized operator of the collector host.' })
      return
    }
    res.json(serializeLogSources(true))
  })

  app.post('/api/log-source/custom', express.json({ limit: '16kb' }), (req: Request, res: Response) => {
    if (!logTokenAllowed(req)) {
      res.status(403).json({ error: 'Log sources can only be managed by an authorized operator of the collector host.' })
      return
    }
    try {
      const { path: cleanPath, label } = validateCustomLogPath(req.body?.path, req.body?.label)
      const current = getCustomSources()
      if (current.length >= 25) {
        throw new Error('You can register up to 25 custom log paths.')
      }
      if (current.some((item) => item.path === cleanPath)) {
        throw new Error('This log file path is already registered.')
      }
      const entry: CustomLogSourceEntry = {
        id: makeSourceId('custom', cleanPath),
        label,
        path: cleanPath,
      }
      store.setSetting(CUSTOM_LOG_SOURCES_KEY, [...current, entry])
      res.status(201).json(serializeLogSources(true))
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid log path.' })
    }
  })

  app.delete('/api/log-source/custom/:id', (req: Request, res: Response) => {
    if (!logTokenAllowed(req)) {
      res.status(403).json({ error: 'Log sources can only be managed by an authorized operator of the collector host.' })
      return
    }
    const id = String(req.params.id ?? '')
    if (monitorState.watchers.has(id)) {
      res.status(409).json({ error: 'Stop monitoring before removing an active log source.' })
      return
    }
    const current = getCustomSources()
    const next = current.filter((item) => item.id !== id)
    if (next.length === current.length) {
      res.status(404).json({ error: 'Custom log source not found.' })
      return
    }
    store.setSetting(CUSTOM_LOG_SOURCES_KEY, next)
    res.json(serializeLogSources(true))
  })

  app.post('/api/log-source/start', express.json({ limit: '64kb' }), (req: Request, res: Response) => {
    if (!logTokenAllowed(req)) {
      res.status(403).json({ error: 'Log sources can only be managed by an authorized operator of the collector host.' })
      return
    }
    if (monitorState.running) {
      res.status(409).json({ error: 'Stop the current monitor first.' })
      return
    }
    const discovered = refreshDiscovery()
    const sourceMap = new Map(discovered.sources.map((s) => [s.id, s]))

    const rawSources: unknown[] = Array.isArray(req.body?.sources)
      ? req.body.sources
      : typeof req.body?.source === 'string' && req.body.source
        ? [req.body.source]
        : []
    const requestedIds = [...new Set(rawSources.filter((v): v is string => typeof v === 'string' && sourceMap.has(v)))]
    const parameter = req.body?.parameter ?? ''
    if (
      requestedIds.length === 0 ||
      typeof parameter !== 'string' ||
      parameter.length > 80 ||
      !/^[A-Za-z0-9._-]*$/.test(parameter)
    ) {
      res.status(400).json({ error: 'Select at least one readable log source and a valid query parameter (letters, digits, ., _, -).' })
      return
    }

    const targets = requestedIds.map((id) => sourceMap.get(id)!)
    try {
      for (const target of targets) {
        assertSafeLogPath(target.path)
      }
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Selected log path is not allowed.' })
      return
    }
    const unreadable = targets.filter((t) => !isReadableRegularFile(t.path).readable)
    if (unreadable.length > 0) {
      res.status(400).json({
        error: `Cannot read ${unreadable.map((u) => u.path).join(', ')}. Check permissions or run "sudo sqlsniffer grant-log-access".`,
      })
      return
    }

    store.setSetting('log_source', { source: requestedIds[0], sources: requestedIds, parameter })
    monitorState.running = true
    monitorState.parameter = parameter
    monitorState.error = null
    monitorState.watchers.clear()

    for (const target of targets) {
      monitorState.watchers.set(target.id, {
        id: target.id,
        label: target.label,
        server: target.server_label,
        path: target.path,
        domain: target.domain ?? null,
        offset: statSync(target.path).size,
        partial: '',
        lines: 0,
        recorded: 0,
        error: null,
      })
    }

    monitorState.timer = setInterval(() => {
      void defaultScheduler.run(TaskPriority.CRITICAL, 'Log Source Scan', async () => {
        let readableWatchers = 0
        for (const watcher of monitorState.watchers.values()) {
          try {
            assertSafeLogPath(watcher.path)
            const st = statSync(watcher.path)
            readableWatchers++
            watcher.error = null
            if (st.size < watcher.offset) {
              watcher.offset = 0
              watcher.partial = ''
            }
            if (st.size > watcher.offset) {
              const toRead = Math.min(65536, st.size - watcher.offset)
              const buf = Buffer.alloc(toRead)
              const fd = openSync(watcher.path, 'r')
              let parts: string[] = []
              try {
                const bytesRead = readSync(fd, buf, 0, toRead, watcher.offset)
                watcher.offset += bytesRead
                const text = watcher.partial + buf.subarray(0, bytesRead).toString('utf8')
                parts = text.split('\n')
                const remainder = parts.pop() ?? ''
                watcher.partial =
                  remainder.length > MAX_PARTIAL_LINE_BYTES
                    ? remainder.slice(-MAX_PARTIAL_LINE_BYTES)
                    : remainder
              } finally {
                closeSync(fd)
              }
              for (const line of parts) {
                if (!line.trim()) continue
                watcher.lines++
                try {
                  const added = await recordLogLine(line + '\n', monitorState.parameter, {
                    logSource: watcher.label,
                    logPath: watcher.path,
                    domain: watcher.domain,
                  })
                  if (added) watcher.recorded++
                } catch {
                  watcher.error = 'A line could not be processed. Check log format and detector.'
                  monitorState.error = watcher.error
                }
              }
            }
          } catch {
            watcher.error = `Stopped being readable: ${watcher.path}`
            monitorState.error = watcher.error
          }
        }
        if (monitorState.watchers.size > 0 && readableWatchers === 0) {
          monitorState.error = 'All monitored log files stopped being readable.'
          stopMonitor()
        }
      })
    }, 300)
    monitorState.timer.unref?.()

    res.json({ status: 'started', active_sources: requestedIds })
  })

  app.post('/api/log-source/stop', (req: Request, res: Response) => {
    if (!logTokenAllowed(req)) {
      res.status(403).json({ error: 'Log sources can only be managed by an authorized operator of the collector host.' })
      return
    }
    stopMonitor()
    res.json({ status: 'stopped' })
  })

  const listTelemetrySources = (rescan = false): TelemetrySourceOption[] => {
    const discovered = rescan ? refreshDiscovery() : discoveryCache
    const allEvents = store.allEvents()
    const counts = new Map<string, number>()
    const seenMeta = new Map<string, { label: string; sublabel?: string }>()
    for (const ev of allEvents) {
      const key = getEventSourceKey(ev)
      counts.set(key, (counts.get(key) ?? 0) + 1)
      if (!seenMeta.has(key) && key !== 'query_scan') {
        const path = ev.log_path?.trim() || (key.startsWith('log:') ? key.slice(4) : undefined)
        const label = ev.log_source?.trim() || (path ? basename(path) : key.replace(/^log_name:/, ''))
        seenMeta.set(key, { label, ...(path ? { sublabel: path } : {}) })
      }
    }

    const result: TelemetrySourceOption[] = [
      {
        id: 'query_scan',
        label: 'Query Scan',
        sublabel: 'Manual & API query scans',
        kind: 'query_scan',
        count: counts.get('query_scan') ?? 0,
      },
    ]
    const seenIds = new Set<string>(['query_scan'])

    for (const src of discovered.sources) {
      const id = `log:${src.path}`
      if (seenIds.has(id)) continue
      seenIds.add(id)
      result.push({
        id,
        label: src.label,
        sublabel: src.path,
        kind: 'log',
        count: counts.get(id) ?? 0,
      })
    }

    const historical: TelemetrySourceOption[] = []
    for (const [id, meta] of seenMeta.entries()) {
      if (seenIds.has(id)) continue
      seenIds.add(id)
      historical.push({
        id,
        label: meta.label,
        ...(meta.sublabel ? { sublabel: meta.sublabel } : {}),
        kind: 'log',
        count: counts.get(id) ?? 0,
      })
    }
    const savedScope = getTelemetryScope() ?? []
    for (const id of savedScope) {
      if (seenIds.has(id)) continue
      seenIds.add(id)
      const path = id.startsWith('log:') ? id.slice(4) : undefined
      historical.push({
        id,
        label: path ? basename(path) : id.replace(/^log_name:/, ''),
        ...(path ? { sublabel: path } : {}),
        kind: 'log',
        count: counts.get(id) ?? 0,
      })
    }
    historical.sort((a, b) => a.label.localeCompare(b.label))
    return [...result, ...historical]
  }

  app.get('/api/telemetry-sources', requireAuth, (_req: Request, res: Response) => {
    res.set('Cache-Control', 'no-store')
    const scope = getTelemetryScope()
    const sources = listTelemetrySources(false)
    const scopedSources = scope === null ? sources : sources.filter((item) => scope.includes(item.id))
    res.json({
      scope,
      sources,
      scoped_sources: scopedSources,
    })
  })

  // ---- Preferences API (Manual Backup, Conflict-Aware Restore & Selective Clear) ----
  const backupUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 64 * 1024 * 1024, files: 1 },
  })
  const pendingRestores = new Map<string, { ownerId: string; bundle: ManualBackupBundle; expiresAt: number }>()
  const prunePendingRestores = () => {
    const now = Date.now()
    for (const [key, item] of pendingRestores.entries()) {
      if (item.expiresAt <= now) pendingRestores.delete(key)
    }
    while (pendingRestores.size > 12) {
      const oldest = pendingRestores.keys().next().value
      if (!oldest) break
      pendingRestores.delete(oldest)
    }
  }

  app.use(
    '/api/preferences',
    (_req, res, next) => {
      res.set('Cache-Control', 'no-store')
      next()
    },
    requireAdmin,
  )

  app.get('/api/preferences/telemetry-scope', (_req: Request, res: Response) => {
    res.json({
      scope: getTelemetryScope(),
      sources: listTelemetrySources(true),
    })
  })

  app.put('/api/preferences/telemetry-scope', express.json({ limit: '32kb' }), (req: Request, res: Response) => {
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        res.status(400).json({ error: 'Invalid telemetry scope payload.' })
        return
      }
      const rawScope = (req.body as Record<string, unknown>).scope
      let nextScope: string[] | null = null
      if (rawScope !== null && rawScope !== undefined) {
        if (!Array.isArray(rawScope)) {
          res.status(400).json({ error: 'Telemetry scope must be an array of source IDs or null.' })
          return
        }
        const cleaned: string[] = []
        for (const item of rawScope) {
          if (typeof item !== 'string') {
            res.status(400).json({ error: 'Each telemetry source identifier must be a string.' })
            return
          }
          const trimmed = item.trim()
          if (!trimmed || trimmed.length > 512 || /[\x00-\x1f\x7f]/.test(trimmed)) {
            res.status(400).json({ error: 'Invalid telemetry source identifier.' })
            return
          }
          if (!cleaned.includes(trimmed)) cleaned.push(trimmed)
        }
        if (cleaned.length === 0) {
          res.status(400).json({ error: 'Select at least one telemetry source or choose All sources.' })
          return
        }
        if (cleaned.length > 100) {
          res.status(400).json({ error: 'You can select up to 100 telemetry sources.' })
          return
        }
        nextScope = cleaned
      }
      store.setSetting(TELEMETRY_SCOPE_KEY, nextScope)
      res.json({
        scope: getTelemetryScope(),
        sources: listTelemetrySources(false),
      })
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Could not save telemetry scope.' })
    }
  })

  app.post('/api/preferences/clear/preview', express.json({ limit: '64kb' }), (req: Request, res: Response) => {
    try {
      const body = (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {}) as SelectiveClearRequest
      const preview = previewSelectiveClear(store, auth, body)
      res.json(preview)
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Could not compute clear preview.' })
    }
  })

  app.post('/api/preferences/clear', express.json({ limit: '64kb' }), (req: Request, res: Response) => {
    try {
      const body = (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {}) as SelectiveClearRequest
      const result = executeSelectiveClear(store, auth, backupBaseDir, body, stopMonitor)
      res.json(result)
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Selective clear failed.' })
    }
  })

  app.post('/api/preferences/backup/export', express.json({ limit: '128kb' }), async (req: Request, res: Response) => {
    try {
      const body = (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {}) as ManualBackupRequest & {
        delivery?: 'download' | 'remote'
        channels?: Array<'email' | 'telegram'>
      }
      const built = buildManualBackup(store, auth, body)
      if (body.delivery === 'remote') {
        const remoteChannels = Array.isArray(body.channels)
          ? [...new Set(body.channels.filter((c): c is 'email' | 'telegram' => c === 'email' || c === 'telegram'))]
          : []
        if (remoteChannels.length === 0) {
          res.status(400).json({ error: 'Select Email or Telegram to send this manual backup.' })
          return
        }
        const events = built.bundle.events ?? []
        const suspiciousCount = events.filter((e) => e.prediction === 1).length
        const alertedCount = events.filter((e) => e.alerted === 1).length
        const results = await defaultScheduler.run(TaskPriority.HIGH, 'Manual Backup Delivery', () =>
          sendExportPackage(
            store,
            remoteChannels,
            [
              {
                filename: built.filename,
                format: built.format,
                content: built.buffer,
                mimeType: built.mimeType,
              },
            ],
            {
              kind: 'backup',
              trigger: 'manual',
              totalRecords: events.length,
              suspiciousCount,
              normalCount: events.length - suspiciousCount,
              alertedCount,
              scheduleSummary: `Manual backup (${built.bundle.categories.join(', ')})`,
              files: [{ filename: built.filename, format: built.format, sizeBytes: built.buffer.length }],
              generatedAt: new Date(),
            },
          ),
        )
        res.json({ filename: built.filename, size_bytes: built.buffer.length, results })
        return
      }

      res.setHeader('Content-Type', built.mimeType)
      res.setHeader('Content-Disposition', `attachment; filename="${built.filename}"`)
      res.send(built.buffer)
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Manual backup failed.' })
    }
  })

  app.post('/api/preferences/backup/inspect', backupUpload.single('backup'), (req: Request, res: Response) => {
    try {
      const ctx = res.locals.auth as RequestAuthContext
      if (!req.file?.buffer || req.file.buffer.length === 0) {
        res.status(400).json({ error: 'Upload a SQL-Sniffer backup (.db, .zip, or .json) file.' })
        return
      }
      const bundle = parseBackupPayload(req.file.buffer)
      const inspection = inspectBackupRestore(store, auth, bundle)
      prunePendingRestores()
      const restoreId = randomUUID().replace(/-/g, '')
      const ownerId = ctx.user?.id ?? 'env-admin'
      pendingRestores.set(restoreId, {
        ownerId,
        bundle,
        expiresAt: Date.now() + 15 * 60 * 1000,
      })
      res.json({ restore_id: restoreId, inspection })
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Could not inspect backup file.' })
    }
  })

  app.post('/api/preferences/backup/apply', express.json({ limit: '512kb' }), (req: Request, res: Response) => {
    try {
      const ctx = res.locals.auth as RequestAuthContext
      const body = (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {}) as RestoreApplyPlan & {
        restore_id?: string
      }
      const restoreId = typeof body.restore_id === 'string' ? body.restore_id.trim() : ''
      prunePendingRestores()
      const pending = pendingRestores.get(restoreId)
      const ownerId = ctx.user?.id ?? 'env-admin'
      if (!pending || pending.ownerId !== ownerId) {
        res.status(404).json({ error: 'Uploaded backup session expired. Please upload the backup file again.' })
        return
      }
      const report = applyBackupRestore(store, auth, pending.bundle, body, stopMonitor)
      pendingRestores.delete(restoreId)
      res.json(report)
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Backup restore failed.' })
    }
  })

  // ---- Notifications API ----
  app.use('/api/notifications', (_req, res, next) => {
    res.set('Cache-Control', 'no-store')
    next()
  }, requireAdmin)

  const serializeNotifications = () => {
    const channels = getNotificationChannels(store)
    const { password, ...emailPublic } = channels.email
    const { token, ...telegramPublic } = channels.telegram
    const emailRecipients = getEmailRecipients(channels.email)
    const telegramRecipients = getTelegramRecipients(channels.telegram)
    const telegramChatIds = telegramRecipients.map((r) => r.chat_id)
    const exportRecipients = {
      email: Array.isArray(channels.export_recipients?.email) ? channels.export_recipients.email : null,
      telegram: Array.isArray(channels.export_recipients?.telegram) ? channels.export_recipients.telegram : null,
    }
    return {
      available: true,
      email: {
        ...emailPublic,
        recipient: emailRecipients[0] ?? '',
        recipients: emailRecipients,
        alert_enabled: channels.email.alert_enabled !== false,
        alert_recipients: Array.isArray(channels.email.alert_recipients) ? channels.email.alert_recipients : null,
        alert_min_risk: getChannelAlertMinRisk(channels.email, channels),
        alert_sources: Array.isArray(channels.email.alert_sources) ? channels.email.alert_sources : null,
        configured: isChannelConfigured('email', channels.email),
        has_secret: Boolean(password),
      },
      telegram: {
        ...telegramPublic,
        chat_id: telegramChatIds[0] ?? '',
        chat_ids: telegramChatIds,
        recipients: telegramRecipients,
        alert_enabled: channels.telegram.alert_enabled !== false,
        alert_recipients: Array.isArray(channels.telegram.alert_recipients) ? channels.telegram.alert_recipients : null,
        alert_min_risk: getChannelAlertMinRisk(channels.telegram, channels),
        alert_sources: Array.isArray(channels.telegram.alert_sources) ? channels.telegram.alert_sources : null,
        configured: isChannelConfigured('telegram', channels.telegram),
        has_secret: Boolean(token),
      },
      export_recipients: exportRecipients,
      alert_min_risk: getAlertMinRisk(channels),
    }
  }

  app.get('/api/notifications', (_req: Request, res: Response) => {
    res.json(serializeNotifications())
  })

  app.put('/api/notifications/threshold', express.json({ limit: '2kb' }), (req: Request, res: Response) => {
    const channels = getNotificationChannels(store)
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? (req.body as Record<string, unknown>) : {}
      const alertMinRisk = validateAlertMinRisk(body.alert_min_risk)
      const targetChannel = body.channel === 'email' || body.channel === 'telegram' ? body.channel : null
      if (targetChannel) {
        store.setSetting('notifications', {
          ...channels,
          [targetChannel]: { ...channels[targetChannel], alert_min_risk: alertMinRisk },
        })
      } else {
        store.setSetting('notifications', {
          ...channels,
          alert_min_risk: alertMinRisk,
          email: { ...channels.email, alert_min_risk: alertMinRisk },
          telegram: { ...channels.telegram, alert_min_risk: alertMinRisk },
        })
      }
      res.json(serializeNotifications())
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid alert risk threshold.' })
    }
  })

  app.put('/api/notifications/export-recipients', express.json({ limit: '8kb' }), (req: Request, res: Response) => {
    const channels = getNotificationChannels(store)
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        throw new Error('Missing export recipient selection.')
      }
      const body = req.body as Record<string, unknown>
      const prevExport = {
        email: Array.isArray(channels.export_recipients?.email) ? channels.export_recipients.email : null,
        telegram: Array.isArray(channels.export_recipients?.telegram) ? channels.export_recipients.telegram : null,
      }
      const nextEmail =
        body.email !== undefined
          ? normalizeRecipientSelection(body.email, getEmailRecipients(channels.email), true)
          : prevExport.email
      const nextTelegram =
        body.telegram !== undefined
          ? normalizeRecipientSelection(body.telegram, getTelegramChatIds(channels.telegram), false)
          : prevExport.telegram
      store.setSetting('notifications', {
        ...channels,
        export_recipients: { email: nextEmail, telegram: nextTelegram },
      })
      res.json(serializeNotifications())
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid export recipient selection.' })
    }
  })

  app.put('/api/notifications/:channel', express.json({ limit: '16kb' }), (req: Request, res: Response) => {
    const channel = req.params.channel
    if (channel !== 'email' && channel !== 'telegram') {
      res.status(404).json({ error: 'Unknown notification channel.' })
      return
    }
    const channels = getNotificationChannels(store)
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        throw new Error('Missing connection settings.')
      }
      const updated = validateChannelUpdate(channel, req.body as Record<string, unknown>, channels[channel])
      const validIds =
        channel === 'email'
          ? getEmailRecipients(updated as EmailChannelConfig)
          : getTelegramChatIds(updated as TelegramChannelConfig)
      const prevExport = {
        email: Array.isArray(channels.export_recipients?.email) ? channels.export_recipients.email : null,
        telegram: Array.isArray(channels.export_recipients?.telegram) ? channels.export_recipients.telegram : null,
      }
      const nextExportChannel = Array.isArray(prevExport[channel])
        ? resolveSelectedRecipients(validIds, prevExport[channel], channel === 'email')
        : null
      const next = {
        ...channels,
        [channel]: updated,
        export_recipients: { ...prevExport, [channel]: nextExportChannel },
      }
      store.setSetting('notifications', next)

      // Prune removed recipients from saved backup custom selection while keeping Select All (null) or existing subset intact
      const backupCfg = getBackupConfig(store)
      const prevBackupList = backupCfg.recipients?.[channel]
      if (Array.isArray(prevBackupList)) {
        const pruned = resolveSelectedRecipients(validIds, prevBackupList, channel === 'email')
        store.setSetting('backup_schedule', {
          ...backupCfg,
          recipients: {
            email: backupCfg.recipients?.email ?? null,
            telegram: backupCfg.recipients?.telegram ?? null,
            [channel]: pruned,
          },
        })
      }

      res.json(serializeNotifications())
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid connection settings.' })
    }
  })

  app.put('/api/notifications/:channel/connection', express.json({ limit: '2kb' }), (req: Request, res: Response) => {
    const channel = req.params.channel
    if (channel !== 'email' && channel !== 'telegram') {
      res.status(404).json({ error: 'Unknown connection channel.' })
      return
    }
    const channels = getNotificationChannels(store)
    try {
      const enabled = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>).enabled : undefined
      const updated = validateConnectionToggle(channel, enabled, channels[channel])
      store.setSetting('notifications', { ...channels, [channel]: updated })
      res.json(serializeNotifications())
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Could not update connection state.' })
    }
  })

  app.put('/api/notifications/:channel/alerts', express.json({ limit: '16kb' }), (req: Request, res: Response) => {
    const channel = req.params.channel
    if (channel !== 'email' && channel !== 'telegram') {
      res.status(404).json({ error: 'Unknown notification channel.' })
      return
    }
    const channels = getNotificationChannels(store)
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? (req.body as Record<string, unknown>) : {}
      const updated = validateAlertToggle(channel, body.alert_enabled, channels[channel], body.alert_recipients, {
        alertMinRisk: body.alert_min_risk,
        alertSources: body.alert_sources,
      })
      store.setSetting('notifications', { ...channels, [channel]: updated })
      res.json(serializeNotifications())
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Could not update alert notification state.' })
    }
  })

  app.post('/api/notifications/:channel/test', async (req: Request, res: Response) => {
    const channel = req.params.channel
    const channels = getNotificationChannels(store)
    if ((channel !== 'email' && channel !== 'telegram') || !channels[channel].enabled) {
      res.status(409).json({ error: 'Save and enable this channel before sending a test.' })
      return
    }
    const result = await sendChannelTestAlertDetailed(channel, channels[channel])
    if (!result.ok) {
      res.status(502).json({
        error:
          result.error ||
          (channel === 'email'
            ? 'Could not deliver the test email. Verify SMTP host, port, encryption, username, and App Password.'
            : 'Could not deliver the test Telegram message. Verify the bot token, chat ID, and press /start in the bot.'),
      })
      return
    }
    res.json({ sent: true })
  })

  app.post('/api/notifications/send-export', express.json({ limit: '24mb' }), async (req: Request, res: Response) => {
    let validated
    try {
      validated = validateExportSendPayload(req.body)
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid export delivery request.' })
      return
    }
    const channels = getNotificationChannels(store)
    const effectiveRecipients = {
      email: validated.recipients?.email !== undefined ? validated.recipients.email : (channels.export_recipients?.email ?? null),
      telegram: validated.recipients?.telegram !== undefined ? validated.recipients.telegram : (channels.export_recipients?.telegram ?? null),
    }
    const results = await defaultScheduler.run(TaskPriority.HIGH, 'Export Delivery', () =>
      sendExportPackage(store, validated.channels, validated.files, validated.meta, {
        recipients: effectiveRecipients,
      }),
    )
    res.json({ results })
  })

  // ---- Scheduled Backups API ----
  app.use('/api/backups', (_req, res, next) => {
    res.set('Cache-Control', 'no-store')
    next()
  }, requireAdmin)

  app.get('/api/backups', (_req: Request, res: Response) => {
    res.json(serializeBackupStatus(store, backupBaseDir))
  })

  app.put('/api/backups/config', express.json({ limit: '16kb' }), (req: Request, res: Response) => {
    try {
      const prev = getBackupConfig(store)
      const next = validateBackupConfigUpdate(req.body, prev)
      store.setSetting('backup_schedule', next)
      res.json(serializeBackupStatus(store, backupBaseDir))
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid backup schedule configuration.' })
    }
  })

  app.post('/api/backups/run', express.json({ limit: '24mb' }), async (req: Request, res: Response) => {
    try {
      let overrideEvents: StoredEvent[] | undefined
      if (req.body && typeof req.body === 'object' && !Array.isArray(req.body) && 'events' in req.body && (req.body as Record<string, unknown>).events !== undefined) {
        const rawCandidate = (req.body as Record<string, unknown>).events
        if (!Array.isArray(rawCandidate) || rawCandidate.length > 10_000) {
          res.status(400).json({ error: 'Backup override events must be an array of at most 10,000 items.' })
          return
        }
        overrideEvents = rawCandidate
          .filter((item): item is Record<string, unknown> => !!item && typeof item === 'object' && !Array.isArray(item))
          .map((item, idx): StoredEvent => {
            const pred = item.prediction === 1 ? 1 : 0
            const conf = Number(item.confidence)
            return {
              id: Number(item.id) || idx + 1,
              ts: typeof item.ts === 'string' && item.ts ? item.ts.slice(0, 64) : eventTimestamp(),
              query: typeof item.query === 'string' ? item.query.slice(0, MAX_QUERY) : '',
              prediction: pred,
              confidence: Number.isFinite(conf) ? Math.max(0, Math.min(1, conf)) : 0,
              verdict: typeof item.verdict === 'string' ? item.verdict.slice(0, 32) : pred === 1 ? 'Suspicious' : 'Normal',
              attack_type: typeof item.attack_type === 'string' ? item.attack_type.slice(0, 80) : null,
              source_ip: typeof item.source_ip === 'string' ? item.source_ip.slice(0, 64) : null,
              method: typeof item.method === 'string' ? item.method.slice(0, 16) : null,
              path: typeof item.path === 'string' ? item.path.slice(0, 2048) : null,
              user_agent: typeof item.user_agent === 'string' ? item.user_agent.slice(0, 512) : null,
              country: typeof item.country === 'string' ? item.country.slice(0, 64) : null,
              region: typeof item.region === 'string' ? item.region.slice(0, 120) : null,
              city: typeof item.city === 'string' ? item.city.slice(0, 120) : null,
              lat: typeof item.lat === 'number' && Number.isFinite(item.lat) ? item.lat : null,
              lon: typeof item.lon === 'number' && Number.isFinite(item.lon) ? item.lon : null,
              source: typeof item.source === 'string' ? item.source.slice(0, 64) : null,
              alerted: item.alerted === 1 || item.alerted === true ? 1 : 0,
              record_key: typeof item.record_key === 'string' ? item.record_key.slice(0, 100) : '',
              detector: typeof item.detector === 'string' ? item.detector.slice(0, 80) : null,
              log_line: typeof item.log_line === 'string' ? item.log_line.slice(0, 4096) : null,
              log_source: typeof item.log_source === 'string' ? item.log_source.slice(0, 120) : null,
              log_path: typeof item.log_path === 'string' ? item.log_path.slice(0, 512) : null,
              domain: typeof item.domain === 'string' ? item.domain.slice(0, 253) : null,
            }
          })
      }
      const run = await executeBackup(store, backupBaseDir, {
        trigger: 'manual',
        ...(overrideEvents && overrideEvents.length > 0 ? { overrideEvents } : {}),
      })
      res.json({ run, ...serializeBackupStatus(store, backupBaseDir) })
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Backup execution failed.' })
    }
  })

  app.get('/api/backups/files/:runId/:filename', (req: Request, res: Response) => {
    const runId = String(req.params.runId || '')
    const filename = String(req.params.filename || '')
    const safePath = resolveSafeBackupFilePath(backupBaseDir, runId, filename)
    if (!safePath || !existsSync(safePath)) {
      res.status(404).json({ error: 'Backup file not found.' })
      return
    }
    res.download(safePath, filename)
  })

  app.delete('/api/backups/history/:runId', (req: Request, res: Response) => {
    const runId = String(req.params.runId || '')
    if (!deleteBackupRun(store, backupBaseDir, runId)) {
      res.status(404).json({ error: 'Backup record not found.' })
      return
    }
    res.json(serializeBackupStatus(store, backupBaseDir))
  })

  // ---- ML Research, Explainability, Mitigation & Isolated E2E Lab ----
  app.get('/api/model/research', requireAuth, async (_req: Request, res: Response) => {
    const info = await pythonMl.info()
    const researchPath = resolve(baseDir, 'ml', 'artifacts', 'research_metrics.json')
    if (!existsSync(researchPath)) {
      res.status(404).json({ error: 'Research benchmark artifact not found. Run generation first.', runtime: info })
      return
    }
    try {
      const data = JSON.parse(readFileSync(researchPath, 'utf8')) as Record<string, unknown>
      res.json({ ...data, runtime: info })
    } catch {
      res.status(500).json({ error: 'Could not read research benchmark artifact.', runtime: info })
    }
  })

  app.post('/api/model/research/run', requireAdmin, async (_req: Request, res: Response) => {
    try {
      const info = await pythonMl.info()
      if (!info.sklearn_available) {
        res.status(400).json({ error: 'scikit-learn is not installed in the Python runtime.' })
        return
      }
      const data = await pythonMl.runResearchBenchmark()
      res.json({ ...data, runtime: info })
    } catch {
      res.status(500).json({ error: 'Failed to regenerate research benchmark.' })
    }
  })

  app.post('/api/scan/explain', requireAuth, express.json({ limit: '16kb' }), async (req: Request, res: Response) => {
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {}
    const query = typeof body.query === 'string' ? body.query.trim() : ''
    if (!query) {
      res.status(400).json({ error: 'Query must be a non-empty string.' })
      return
    }
    if (query.length > MAX_QUERY) {
      res.status(400).json({ error: `Query exceeds maximum length of ${MAX_QUERY} characters.` })
      return
    }
    const explanation = await pythonMl.explainQuery(query, 8)
    res.json(explanation)
  })

  app.get('/api/mitigation/blocks', requireAuth, (_req: Request, res: Response) => {
    res.json({
      blocks: loadActiveBlocks(store),
      prevention_note:
        'Temporary IP blocking and WAF rules provide defense-in-depth (IDS/IPS). Root-cause SQLi prevention requires parameterized queries.',
    })
  })

  app.post('/api/mitigation/blocks', requireAdmin, express.json({ limit: '8kb' }), (req: Request, res: Response) => {
    const ctx = res.locals.auth as RequestAuthContext
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {}
    try {
      const entry = addOrUpdateBlock(store, {
        ip: body.ip,
        reason: body.reason,
        ttl_minutes: body.ttl_minutes,
        created_by: ctx.user?.username || 'admin',
      })
      res.status(201).json({ block: entry, blocks: loadActiveBlocks(store) })
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid block request.' })
    }
  })

  app.delete('/api/mitigation/blocks/:ip', requireAdmin, (req: Request, res: Response) => {
    const rawIp = decodeURIComponent(String(req.params.ip || ''))
    if (!removeBlock(store, rawIp)) {
      res.status(404).json({ error: 'IP address is not currently blocked.' })
      return
    }
    res.json({ ok: true, blocks: loadActiveBlocks(store) })
  })

  app.get('/api/mitigation/waf-rules', requireAdmin, (_req: Request, res: Response) => {
    res.json(generateWafRules(store))
  })

  app.post('/api/lab/run-e2e', requireAdmin, async (_req: Request, res: Response) => {
    try {
      const report = await runIsolatedE2eLab({
        detect: (q) => runDetection(q, undefined, undefined, true),
        explain: (q) => pythonMl.explainQuery(q, 5),
      })
      res.json(report)
    } catch {
      res.status(500).json({ error: 'Failed to execute isolated end-to-end lab.' })
    }
  })

  const stopTelegramListener = startTelegramCallbackListener(store)
  const stopBackupScheduler = startBackupScheduler(store, backupBaseDir)

  // Unknown /api/* routes return JSON 404
  app.all('/api/{*splat}', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'not found' })
  })

  // Centralized JSON error handler — prevents HTML stack trace leaks on multer / JSON parse errors
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) return
    const obj = err && typeof err === 'object' ? (err as { code?: string; type?: string; status?: number; statusCode?: number; message?: string }) : {}
    if (obj.code === 'LIMIT_FILE_SIZE' || obj.type === 'entity.too.large') {
      res.status(413).json({ error: 'Request payload exceeds the maximum allowed size.' })
      return
    }
    if (err instanceof multer.MulterError) {
      res.status(400).json({ error: err.message || 'Invalid multipart upload.' })
      return
    }
    if (err instanceof SyntaxError && (obj.status === 400 || obj.statusCode === 400 || obj.type === 'entity.parse.failed')) {
      res.status(400).json({ error: 'Malformed JSON request body.' })
      return
    }
    res.status(500).json({ error: 'Internal server error.' })
  })

  return {
    app,
    store,
    auth,
    stopMonitors: () => {
      stopMonitor()
      trainingJobs.cancelAll()
      batchJobs.cancelAll()
      pythonMl.stop()
      stopTelegramListener()
      stopBackupScheduler()
      if (ownsStore) {
        store.close()
      }
    },
  }
}
