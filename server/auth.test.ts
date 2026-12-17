import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { createApiApp } from './app.ts'
import { AuthError, AuthManager, hashSecret, verifySecret } from './auth.ts'
import { MemoryStore } from './store.ts'

describe('Authentication & Single-Superadmin RBAC — unit tests', () => {
  it('hashes passwords/tokens with scrypt and never persists plaintext secrets on disk', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-auth-unit-'))
    const authFile = join(dir, 'auth.json')
    try {
      const h = hashSecret('MyStrongPass!99')
      assert.ok(h.startsWith('scrypt$16384$8$1$'))
      assert.equal(verifySecret('MyStrongPass!99', h), true)
      assert.equal(verifySecret('WrongPass', h), false)

      const mgr = new AuthManager(authFile)
      assert.equal(mgr.isInitialized(), false)
      const { user, superadminToken } = mgr.bootstrap('admin', 'InitialPass123!')
      assert.equal(user.username, 'admin')
      assert.equal(user.isSuperadmin, false)
      assert.ok(superadminToken.startsWith('sqsa_'))
      assert.equal(mgr.isInitialized(), true)

      // Second bootstrap must fail with 409
      assert.throws(() => mgr.bootstrap('other', 'OtherPass123!'), (err) => err instanceof AuthError && err.status === 409)

      // On-disk auth.json must NOT contain plaintext password or plaintext token, and mode must be 0600
      const raw = readFileSync(authFile, 'utf8')
      assert.equal(raw.includes('InitialPass123!'), false)
      assert.equal(raw.includes(superadminToken), false)
      const mode = statSync(authFile).mode & 0o777
      assert.equal(mode, 0o600)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('enforces strictly one Superadmin at a time and immediately demotes on token rotation', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-auth-single-'))
    const authFile = join(dir, 'auth.json')
    try {
      const mgr = new AuthManager(authFile)
      const { user: u1, superadminToken } = mgr.bootstrap('alice', 'AlicePass123!')
      const u2 = mgr.createUser('bob', 'BobPass123!')

      // Alice claims Superadmin
      const elevated = mgr.claimSuperadmin(u1.id, superadminToken)
      assert.equal(elevated.isSuperadmin, true)
      assert.equal(elevated.role, 'superadmin')

      // Bob cannot claim Superadmin while Alice holds it
      assert.throws(
        () => mgr.claimSuperadmin(u2.id, superadminToken),
        (err) => err instanceof AuthError && err.status === 409,
      )

      // Active Superadmin cannot be deleted
      assert.throws(
        () => mgr.deleteUser(u1.id),
        (err) => err instanceof AuthError && err.status === 409,
      )

      // Active session for Alice sees live elevation, then immediate demotion after token rotate
      const aliceSession = mgr.createSession(u1.id)
      assert.equal(mgr.resolveSession(aliceSession.token)?.isSuperadmin, true)

      const { superadminToken: nextToken, previousSuperadminDemoted } = mgr.rotateSuperadminToken()
      assert.equal(previousSuperadminDemoted, true)
      assert.notEqual(nextToken, superadminToken)
      assert.equal(mgr.resolveSession(aliceSession.token)?.isSuperadmin, false, 'Old Superadmin must immediately drop to Viewer')

      // Old token is burned
      assert.throws(
        () => mgr.claimSuperadmin(u2.id, superadminToken),
        (err) => err instanceof AuthError && err.status === 403,
      )

      // Bob can claim with the new token
      const bobElevated = mgr.claimSuperadmin(u2.id, nextToken)
      assert.equal(bobElevated.isSuperadmin, true)
      assert.equal(mgr.listUsers().filter((u) => u.isSuperadmin).length, 1)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('supports CLI user management & live token rotation reload across processes', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-auth-cli-'))
    const authFile = join(dir, 'auth.json')
    const tsxBin = resolve(process.cwd(), 'node_modules', '.bin', 'tsx')
    const cliScript = resolve(process.cwd(), 'server', 'authCli.ts')
    try {
      const initOut = execFileSync(tsxBin, [cliScript, 'init', '--file', authFile, '--username', 'rootops', '--json'], {
        env: { ...process.env, SQL_SNIFFER_CLI_PASSWORD: 'CliPassword!99' },
        encoding: 'utf8',
      })
      const initJson = JSON.parse(initOut) as { username: string; password: string; superadminToken: string }
      assert.equal(initJson.username, 'rootops')
      assert.ok(initJson.superadminToken.startsWith('sqsa_'))

      const mgr = new AuthManager(authFile)
      const rootUser = mgr.authenticate('rootops', 'CliPassword!99')
      const session = mgr.createSession(rootUser.id)
      mgr.claimSuperadmin(rootUser.id, initJson.superadminToken)
      assert.equal(mgr.resolveSession(session.token)?.isSuperadmin, true)

      // Add a viewer user via CLI
      execFileSync(tsxBin, [cliScript, 'user-add', '--file', authFile, '--username', 'viewer1'], {
        env: { ...process.env, SQL_SNIFFER_CLI_PASSWORD: 'ViewerPass123!' },
        encoding: 'utf8',
      })
      assert.equal(mgr.listUsers().length, 2)

      // Rotate Superadmin token via external CLI process -> running AuthManager must reload & demote immediately
      const rotOut = execFileSync(tsxBin, [cliScript, 'token-rotate', '--file', authFile, '--json'], {
        encoding: 'utf8',
      })
      const rotJson = JSON.parse(rotOut) as { superadminToken: string; previousSuperadminDemoted: boolean }
      assert.equal(rotJson.previousSuperadminDemoted, true)
      assert.notEqual(rotJson.superadminToken, initJson.superadminToken)
      assert.equal(mgr.resolveSession(session.token)?.isSuperadmin, false)

      // Delete viewer via CLI
      execFileSync(tsxBin, [cliScript, 'user-delete', '--file', authFile, '--username', 'viewer1'], {
        encoding: 'utf8',
      })
      assert.equal(mgr.listUsers().length, 1)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('Authentication & RBAC — Express HTTP integration & brute-force protection', () => {
  it('enforces auth, Viewer read-only Query Scan, Superadmin admin controls, HSTS, and login rate limiting', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sqli-auth-http-'))
    const authFile = join(dir, 'auth.json')
    const store = new MemoryStore({ maxEvents: 100 })
    const { app, stopMonitors } = createApiApp({ store, authFilePath: authFile })
    const server: Server = createServer(app)
    await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen))
    const { port } = server.address() as AddressInfo
    const base = `http://127.0.0.1:${port}`

    try {
      // 1. Unauthenticated requests to protected routes return 401; /api/auth/status is public
      const status0 = await fetch(`${base}/api/auth/status`)
      assert.equal(status0.status, 200)
      const status0Json = (await status0.json()) as { initialized: boolean }
      assert.equal(status0Json.initialized, false)

      for (const path of ['/api/events', '/api/stats', '/api/notifications', '/api/backups', '/api/log-source']) {
        const res = await fetch(`${base}${path}`)
        assert.equal(res.status, 401, `Expected 401 unauthenticated for ${path}`)
      }
      const unauthPref = await fetch(`${base}/api/preferences/clear/preview`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ clearAll: true }),
      })
      assert.equal(unauthPref.status, 401, 'Expected 401 unauthenticated for /api/preferences/clear/preview')
      const unauthScan = await fetch(`${base}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: 'SELECT 1' }),
      })
      assert.equal(unauthScan.status, 401)

      // HSTS emitted when X-Forwarded-Proto: https, CSP present, no X-Frame-Options
      const httpsHealth = await fetch(`${base}/api/health`, {
        headers: { 'X-Forwarded-Proto': 'https' },
      })
      assert.ok(httpsHealth.headers.get('strict-transport-security')?.includes('max-age=31536000'))
      assert.ok(httpsHealth.headers.get('content-security-policy')?.includes("default-src 'self'"))
      assert.equal(httpsHealth.headers.get('x-frame-options'), null)

      // 2. First-run bootstrap returns session cookie, bearer token, and one-time Superadmin token
      const bootRes = await fetch(`${base}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'AdminPassword!1' }),
      })
      assert.equal(bootRes.status, 201)
      const setCookie = bootRes.headers.get('set-cookie') || ''
      assert.ok(setCookie.includes('HttpOnly'))
      assert.ok(setCookie.includes('SameSite=None'))
      assert.ok(setCookie.includes('Secure'))
      assert.ok(setCookie.includes('Partitioned'))
      const bootBody = (await bootRes.json()) as {
        user: { username: string; isSuperadmin: boolean }
        token: string
        superadmin_token: string
      }
      assert.equal(bootBody.user.isSuperadmin, false)
      assert.ok(bootBody.superadmin_token.startsWith('sqsa_'))

      // 3. Before claiming Superadmin, user is Viewer: CAN scan (read-only!) & read events, CANNOT mutate or read admin APIs
      const viewerHeaders = { Authorization: `Bearer ${bootBody.token}`, 'Content-Type': 'application/json' }
      const viewerScan = await fetch(`${base}/api/scan`, {
        method: 'POST',
        headers: viewerHeaders,
        body: JSON.stringify({ query: "' OR 1=1 --" }),
      })
      assert.equal(viewerScan.status, 200)
      const viewerScanData = (await viewerScan.json()) as { verdict: string; read_only?: boolean }
      assert.equal(viewerScanData.verdict, 'Suspicious')
      assert.equal(viewerScanData.read_only, true)
      assert.equal(store.eventPage(10, 0).total, 0, 'Viewer scan must NOT write to server event store')

      for (const [method, path] of [
        ['POST', '/api/reset'],
        ['GET', '/api/notifications'],
        ['GET', '/api/backups'],
        ['GET', '/api/log-source'],
        ['POST', '/api/preferences/clear/preview'],
        ['GET', '/api/auth/users'],
        ['POST', '/api/model-lab/active'],
      ] as const) {
        const denied = await fetch(`${base}${path}`, { method, headers: viewerHeaders })
        assert.equal(denied.status, 403, `Viewer must get 403 on ${method} ${path}`)
      }

      // 4. Claim Superadmin with one-time token -> admin endpoints & user creation unlock
      const claimRes = await fetch(`${base}/api/auth/superadmin/claim`, {
        method: 'POST',
        headers: viewerHeaders,
        body: JSON.stringify({ token: bootBody.superadmin_token }),
      })
      assert.equal(claimRes.status, 200)
      const claimJson = (await claimRes.json()) as { user: { isSuperadmin: boolean } }
      assert.equal(claimJson.user.isSuperadmin, true)

      const createViewerRes = await fetch(`${base}/api/auth/users`, {
        method: 'POST',
        headers: viewerHeaders,
        body: JSON.stringify({ username: 'analyst', password: 'AnalystPass!9' }),
      })
      assert.equal(createViewerRes.status, 201)

      // Superadmin scan DOES persist to server store
      const adminScan = await fetch(`${base}/api/scan`, {
        method: 'POST',
        headers: viewerHeaders,
        body: JSON.stringify({ query: "' UNION SELECT password FROM users --" }),
      })
      assert.equal(adminScan.status, 200)
      assert.equal(store.eventPage(10, 0).total, 1)

      // Superadmin can configure alert_min_risk threshold
      const threshRes = await fetch(`${base}/api/notifications/threshold`, {
        method: 'PUT',
        headers: viewerHeaders,
        body: JSON.stringify({ alert_min_risk: 75 }),
      })
      assert.equal(threshRes.status, 200)
      const threshBody = (await threshRes.json()) as { alert_min_risk: number }
      assert.equal(threshBody.alert_min_risk, 75)

      // 5. Logout invalidates session AND tolerates already-expired/unauthenticated calls cleanly
      const logoutRes = await fetch(`${base}/api/auth/logout`, {
        method: 'POST',
        headers: viewerHeaders,
      })
      assert.equal(logoutRes.status, 200)
      const afterLogout = await fetch(`${base}/api/events`, { headers: viewerHeaders })
      assert.equal(afterLogout.status, 401)
      const repeatLogoutRes = await fetch(`${base}/api/auth/logout`, { method: 'POST' })
      assert.equal(repeatLogoutRes.status, 200)

      // 6. Brute-force rate limiting triggers 429 on repeated failed logins
      let got429 = false
      for (let i = 0; i < 12; i++) {
        const failRes = await fetch(`${base}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'analyst', password: 'wrong-password' }),
        })
        if (failRes.status === 429) {
          got429 = true
          assert.ok(Number(failRes.headers.get('retry-after')) >= 1)
          break
        }
        assert.equal(failRes.status, 401)
      }
      assert.equal(got429, true, 'Expected 429 rate limit after repeated failed login attempts')
    } finally {
      stopMonitors()
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()))
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
