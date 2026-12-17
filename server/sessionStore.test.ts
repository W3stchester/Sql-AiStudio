import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createApiApp } from './app.ts'
import { AuthManager, SESSION_TTL_MS } from './auth.ts'
import { buildManualBackup } from './backupRestore.ts'

test('SQLite login sessions survive app restarts and honor logout, password changes, and expiry', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sqlsniffer-sessions-'))
  const authFilePath = join(dir, 'auth.json')
  const dbPath = join(dir, 'sqlsniffer.db')
  async function start() {
    const api = createApiApp({ baseDir: dir, dbPath, authFilePath })
    const server = api.app.listen(0, '127.0.0.1')
    await new Promise<void>((resolve, reject) => {
      server.once('listening', resolve)
      server.once('error', reject)
    })
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    return {
      ...api,
      request: (path: string, init?: RequestInit) => fetch(`${base}/api${path}`, init),
      async stop() {
        server.closeAllConnections()
        await new Promise<void>((resolve) => server.close(() => resolve()))
        api.stopMonitors()
      },
    }
  }
  const username = 'restart-user'
  const password = 'RestartTestPassword123!'
  const updatedPassword = 'NewRestartTestPassword123!'
  async function login(instance: Awaited<ReturnType<typeof start>>, currentPassword: string) {
    const response = await instance.request('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password: currentPassword }),
    })
    assert.equal(response.status, 200)
    const { token } = await response.json() as { token: string }
    const cookie = response.headers.get('set-cookie')?.split(';')[0]
    assert.ok(token && cookie)
    return { token, headers: { Cookie: cookie } }
  }
  const hash = (token: string) => createHash('sha256').update(token).digest('hex')

  let running: Awaited<ReturnType<typeof start>> | undefined
  try {
    running = await start()
    const { user } = running.auth.bootstrap(username, password)
    const existing = await login(running, password)
    const other = await login(running, password)

    const liveDb = new DatabaseSync(dbPath, { readOnly: true })
    try {
      const row = liveDb.prepare('SELECT token_hash, expires_at FROM auth_sessions WHERE user_id = ? AND token_hash = ?')
        .get(user.id, hash(existing.token))
      assert.equal(row?.token_hash, hash(existing.token))
      const remaining = Number(row?.expires_at) - Date.now()
      assert.ok(remaining > SESSION_TTL_MS - 10_000 && remaining <= SESSION_TTL_MS)
    } finally {
      liveDb.close()
    }

    const backup = buildManualBackup(running.store, running.auth, { format: 'db' })
    const backupPath = join(dir, 'downloaded-backup.db')
    writeFileSync(backupPath, backup.buffer)
    const backupDb = new DatabaseSync(backupPath, { readOnly: true })
    try {
      assert.equal(backupDb.prepare("SELECT name FROM sqlite_master WHERE name = 'auth_sessions'").get(), undefined)
    } finally {
      backupDb.close()
    }

    await running.stop()
    running = undefined
    running = await start()
    assert.equal((await running.request('/events', { headers: existing.headers })).status, 200)
    assert.equal((await running.request('/auth/logout', { method: 'POST', headers: existing.headers })).status, 200)

    const cliAuth = new AuthManager(authFilePath)
    cliAuth.resetUserPassword(user.id, updatedPassword)
    assert.equal((await running.request('/events', { headers: other.headers })).status, 401)
    const expiring = await login(running, updatedPassword)
    await running.stop()
    running = undefined

    const expiryDb = new DatabaseSync(dbPath)
    try {
      expiryDb.prepare('UPDATE auth_sessions SET expires_at = ? WHERE token_hash = ?')
        .run(Date.now() - 1, hash(expiring.token))
    } finally {
      expiryDb.close()
    }
    running = await start()
    assert.equal((await running.request('/events', { headers: existing.headers })).status, 401)
    assert.equal((await running.request('/events', { headers: expiring.headers })).status, 401)
  } finally {
    await running?.stop()
    rmSync(dir, { recursive: true, force: true })
  }
})
