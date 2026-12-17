import assert from 'node:assert/strict'
import test from 'node:test'
import { executeBatchScan, executeBatchScanAsync, parseBatchCsv } from './batchScan.ts'

test('parseBatchCsv parses rich structured CSV with full URL domain extraction and labels', () => {
  const csv = [
    'query,endpoint,ip,method,domain,user_agent,timestamp,label',
    '"SELECT * FROM books WHERE id = 1",https://shop.example.com/api/books,198.51.100.14,GET,,"Mozilla/5.0",2026-04-01T10:00:00Z,0',
    '"\' OR 1=1 --",/auth/login,203.0.113.42,POST,auth.example.com,"sqlmap/1.8",2026-04-01T10:01:00Z,1',
    '"1 UNION SELECT user, pass FROM users--",/search,not-an-ip,DELETE,api.example.com,"curl/8.5",invalid-ts,suspicious',
  ].join('\r\n')

  const parsed = parseBatchCsv(csv)
  assert.equal(parsed.mode, 'rich')
  assert.equal(parsed.rows.length, 3)
  assert.equal(parsed.rows[0].domain, 'shop.example.com')
  assert.equal(parsed.rows[0].path, '/api/books')
  assert.equal(parsed.rows[0].sourceIp, '198.51.100.14')
  assert.equal(parsed.rows[0].label, 0)

  assert.equal(parsed.rows[1].domain, 'auth.example.com')
  assert.equal(parsed.rows[1].method, 'POST')
  assert.equal(parsed.rows[1].label, 1)

  assert.equal(parsed.rows[2].sourceIp, null)
  assert.equal(parsed.rows[2].label, 1)
  assert.equal(parsed.warnings.length, 1)
  assert.match(parsed.warnings[0], /invalid IP/i)
})

test('parseBatchCsv parses simple headerless CSV (one query per line)', () => {
  const csv = [
    'SELECT id, name FROM users WHERE active = 1',
    "' OR '1'='1' --",
    '1; DROP TABLE orders--',
  ].join('\n')

  const parsed = parseBatchCsv(csv)
  assert.equal(parsed.mode, 'simple-raw')
  assert.deepEqual(parsed.detectedColumns, ['query'])
  assert.equal(parsed.rows.length, 3)
  assert.equal(parsed.rows[0].rowNumber, 1)
  assert.equal(parsed.rows[1].query, "' OR '1'='1' --")
})

test('parseBatchCsv rejects empty, binary, header-only, and unclosed-quote CSVs', () => {
  assert.throws(() => parseBatchCsv(''), /empty/i)
  assert.throws(() => parseBatchCsv(Buffer.from([0x50, 0x4b, 0x00, 0x04])), /binary/i)
  assert.throws(() => parseBatchCsv('query,endpoint\n'), /header row/i)
  assert.throws(() => parseBatchCsv('query\n"unclosed quote'), /unclosed quoted/i)
})

test('executeBatchScan and executeBatchScanAsync classify payloads and compute evaluation metrics', async () => {
  const csv = [
    'query,endpoint,ip,method,domain,label',
    '"SELECT name FROM products WHERE id = 5",/products,198.51.100.10,GET,shop.example.com,0',
    '"\' OR 1=1 --",/login,203.0.113.20,POST,auth.example.com,1',
    '"1 UNION SELECT username, password FROM users--",/search,192.0.2.30,GET,api.example.com,1',
  ].join('\n')
  const parsed = parseBatchCsv(csv)

  const syncRes = executeBatchScan({
    parsed,
    modelId: 'default-logistic',
    modelName: 'Default Logistic Regression',
    portable: null,
    baseDir: process.cwd(),
    fileName: 'sample.csv',
  })

  const asyncRes = await executeBatchScanAsync({
    parsed,
    modelId: 'default-logistic',
    modelName: 'Default Logistic Regression',
    portable: null,
    baseDir: process.cwd(),
    fileName: 'sample.csv',
  })

  for (const res of [syncRes, asyncRes]) {
    assert.equal(res.summary.total, 3)
    assert.ok(res.summary.suspicious >= 2)
    assert.equal(res.summary.mode, 'rich')
    assert.ok(res.summary.evaluation !== null)
    assert.equal(res.summary.evaluation?.rows, 3)
    assert.equal(res.events[1].source, 'batch_scan')
    assert.equal(res.events[1].log_source, 'Batch Scan - sample.csv')
    assert.equal(res.events[1].domain, 'auth.example.com')
  }
})
