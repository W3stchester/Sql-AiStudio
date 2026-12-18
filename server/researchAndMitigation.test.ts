import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createApiApp } from './app.ts'
import { runIsolatedE2eLab } from './labDemo.ts'
import {
  addOrUpdateBlock,
  checkIpBlocked,
  generateWafRules,
  loadActiveBlocks,
  normalizeAndValidateIp,
  removeBlock,
  sanitizeTtlMinutes,
} from './mitigation.ts'
import { MemoryStore } from './store.ts'

test('mitigation validates IPs, clamps TTL, expires stale entries, and escapes WAF comments', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sniffer-mitigation-'))
  const store = new MemoryStore({ dbPath: join(dir, 'test.db') })
  try {
    assert.equal(normalizeAndValidateIp('203.0.113.10'), '203.0.113.10')
    assert.equal(normalizeAndValidateIp('::ffff:198.51.100.4'), '198.51.100.4')
    assert.equal(normalizeAndValidateIp('999.1.1.1'), null)
    assert.equal(normalizeAndValidateIp('1.2.3.4; rm -rf /'), null)
    assert.equal(sanitizeTtlMinutes(0), 1)
    assert.equal(sanitizeTtlMinutes(999_999), 10_080)

    const now = Date.parse('2026-12-18T10:00:00.000Z')
    const added = addOrUpdateBlock(
      store,
      {
        ip: '203.0.113.10',
        ttl_minutes: 30,
        reason: 'Probe\nINJECTED; ${bad}',
        created_by: 'alice',
      },
      now,
    )
    assert.equal(added.ip, '203.0.113.10')
    assert.ok(!added.reason.includes('\n'))

    const hit = checkIpBlocked(store, '203.0.113.10', true, now + 60_000)
    assert.ok(hit)
    assert.equal(hit.blocked_hits, 1)

    const rules = generateWafRules(store, now + 60_000)
    assert.equal(rules.active_blocks, 1)
    assert.ok(rules.nginx.includes('deny 203.0.113.10;'))
    assert.ok(!rules.nginx.includes('INJECTED\n'))
    assert.ok(rules.modsecurity.includes('REMOTE_ADDR "@ipMatch 203.0.113.10"'))
    assert.ok(rules.prevention_note.toLowerCase().includes('parameterized queries'))

    // Entry expires automatically after TTL
    assert.equal(loadActiveBlocks(store, now + 31 * 60_000).length, 0)

    // Remove flow
    addOrUpdateBlock(store, { ip: '198.51.100.8', ttl_minutes: 15 }, now)
    assert.equal(removeBlock(store, '198.51.100.8', now), true)
    assert.equal(removeBlock(store, '198.51.100.8', now), false)
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('isolated E2E lab runs safely in memory and blocks repeat attackers', async () => {
  const report = await runIsolatedE2eLab({
    detect: async (q) => {
      const suspicious = /union|or\s+'?1'?\s*=\s*'?1'?|%27|un\/\*\*\/ion/i.test(q)
      return {
        query: q,
        prediction: suspicious ? 1 : 0,
        confidence: suspicious ? 0.94 : 0.04,
        verdict: suspicious ? 'Suspicious' : 'Normal',
        attack_type: suspicious ? 'Tautology / Auth Bypass' : null,
        attack_type_method: 'post-detection-rule-tagging',
        detector: 'default-logistic',
      }
    },
    explain: async (q) => ({
      method: 'linear-tfidf-ngram',
      note: 'test',
      attack_type_method: 'post-detection-rule-tagging',
      normalized_query: q.toLowerCase(),
      normalization_changed: false,
      obfuscation_flags: [],
      matched_rules: [],
      contributions: [{ token: 'or', weight: 1.5, direction: 'suspicious' }],
    }),
  })

  assert.equal(report.sandbox_engine, 'sqlite-in-memory')
  assert.equal(report.prevention_mode, 'parameterized-query-enforced')
  assert.equal(report.passed_cases, report.total_cases)
  assert.equal(report.false_positives, 0)
  assert.equal(report.blocked_repeat_hits, 1)

  const unionCase = report.cases.find((c) => c.id === 'sqli-union')
  assert.ok(unionCase)
  assert.equal(unionCase.parameterized_rows_returned, 0)
})

test('research, explain, mitigation, and lab endpoints enforce authentication and admin roles', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sniffer-research-api-'))
  const ctx = createApiApp({
    baseDir: process.cwd(),
    dbPath: join(dir, 'test.db'),
    authFilePath: join(dir, 'auth.json'),
    backupBaseDir: join(dir, 'backups'),
  })
  const server = ctx.app.listen(0)
  const port = (server.address() as { port: number }).port
  const base = `http://127.0.0.1:${port}`

  try {
    // Unauthenticated access is blocked
    const unauth = await fetch(`${base}/api/model/research`)
    assert.equal(unauth.status, 401)
    const unauthMit = await fetch(`${base}/api/mitigation/blocks`, { method: 'POST' })
    assert.equal(unauthMit.status, 401)

    // Bootstrap account (starts as Viewer until claiming Superadmin token)
    const bootRes = await fetch(`${base}/api/auth/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'StrongPassword123!' }),
    })
    assert.equal(bootRes.status, 201)
    const bootBody = (await bootRes.json()) as { token: string; superadmin_token: string }
    const adminHeaders = { Authorization: `Bearer ${bootBody.token}`, 'Content-Type': 'application/json' }

    // Claim Superadmin privilege
    const claimRes = await fetch(`${base}/api/auth/superadmin/claim`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ token: bootBody.superadmin_token }),
    })
    assert.equal(claimRes.status, 200)

    // Create viewer account (non-admin)
    const viewerCreate = await fetch(`${base}/api/auth/users`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ username: 'viewer1', password: 'ViewerPassword123!' }),
    })
    assert.equal(viewerCreate.status, 201)
    const viewerLogin = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'viewer1', password: 'ViewerPassword123!' }),
    })
    assert.equal(viewerLogin.status, 200)
    const viewerBody = (await viewerLogin.json()) as { token: string }
    const viewerHeaders = { Authorization: `Bearer ${viewerBody.token}`, 'Content-Type': 'application/json' }

    // Viewer can read research benchmarks and explain queries
    const resBench = await fetch(`${base}/api/model/research`, {
      headers: viewerHeaders,
    })
    assert.equal(resBench.status, 200)
    const benchJson = (await resBench.json()) as { backend: string; models: unknown[]; runtime: { sklearn_available: boolean } }
    assert.equal(benchJson.backend, 'scikit-learn')
    assert.equal(benchJson.runtime.sklearn_available, true)
    assert.ok(benchJson.models.length >= 5)

    // Viewer cannot mutate mitigation blocks, export WAF rules, or run E2E lab
    assert.equal(
      (
        await fetch(`${base}/api/mitigation/blocks`, {
          method: 'POST',
          headers: viewerHeaders,
          body: JSON.stringify({ ip: '203.0.113.99', ttl_minutes: 10 }),
        })
      ).status,
      403,
    )
    assert.equal((await fetch(`${base}/api/mitigation/waf-rules`, { headers: viewerHeaders })).status, 403)
    assert.equal(
      (await fetch(`${base}/api/lab/run-e2e`, { method: 'POST', headers: viewerHeaders })).status,
      403,
    )

    // Superadmin can block IP, generate WAF rules, explain a query, run isolated E2E lab, and unblock IP
    const blockRes = await fetch(`${base}/api/mitigation/blocks`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ ip: '203.0.113.99', ttl_minutes: 30, reason: 'Automated test' }),
    })
    assert.equal(blockRes.status, 201)

    const wafRes = await fetch(`${base}/api/mitigation/waf-rules`, { headers: adminHeaders })
    assert.equal(wafRes.status, 200)
    const wafJson = (await wafRes.json()) as { nginx: string }
    assert.ok(wafJson.nginx.includes('deny 203.0.113.99;'))

    const explainRes = await fetch(`${base}/api/scan/explain`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ query: "' OR 1=1--" }),
    })
    assert.equal(explainRes.status, 200)
    const explainJson = (await explainRes.json()) as { attack_type_method: string; normalized_query: string }
    assert.equal(explainJson.attack_type_method, 'post-detection-rule-tagging')
    assert.ok(explainJson.normalized_query.includes('or 1=1'))

    const labRes = await fetch(`${base}/api/lab/run-e2e`, { method: 'POST', headers: adminHeaders })
    assert.equal(labRes.status, 200)
    const labJson = (await labRes.json()) as { sandbox_engine: string; passed_cases: number; total_cases: number }
    assert.equal(labJson.sandbox_engine, 'sqlite-in-memory')
    assert.ok(labJson.total_cases >= 7)

    const unblockRes = await fetch(`${base}/api/mitigation/blocks/203.0.113.99`, {
      method: 'DELETE',
      headers: adminHeaders,
    })
    assert.equal(unblockRes.status, 200)
  } finally {
    server.close()
    ctx.stopMonitors()
    rmSync(dir, { recursive: true, force: true })
  }
})
