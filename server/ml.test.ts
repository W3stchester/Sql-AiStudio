import test from 'node:test'
import assert from 'node:assert/strict'
import {
  classifyAttackType,
  detectWithDefault,
  evaluatePredictions,
  fingerprint,
  loadDefaultArtifacts,
  readCsvBuffer,
  scoreQueries,
  splitRows,
  trainModel,
  validateModel,
} from './ml.ts'

test('pre-trained model_lab.json artifacts accurately classify canonical SQLi vs benign queries', () => {
  const defaults = loadDefaultArtifacts()
  assert.ok(defaults['default-svm'], 'default-svm artifact should load')
  assert.ok(defaults['default-forest'], 'default-forest artifact should load')
  assert.ok(defaults['default-bayes'], 'default-bayes artifact should load')

  const attacks = [
    "' OR 1=1 --",
    "1 UNION SELECT username, password FROM users--",
    "1; DROP TABLE users;--",
    "1' AND SLEEP(5)--",
    "admin' OR 'a'='a",
  ]
  const benign = [
    'hello world',
    'wireless mechanical keyboard',
    'john.doe@example.com',
    'blue cotton t-shirt size medium',
    '2026 annual report summary',
  ]

  for (const q of attacks) {
    const res = detectWithDefault(q)
    assert.equal(res.prediction, 1, `expected attack for: ${q} (got conf=${res.confidence})`)
    assert.equal(res.verdict, 'Suspicious')
    assert.ok(res.attack_type, `expected attack_type for: ${q}`)
  }

  for (const q of benign) {
    const res = detectWithDefault(q)
    assert.equal(res.prediction, 0, `expected benign for: ${q} (got conf=${res.confidence})`)
    assert.equal(res.verdict, 'Normal')
    assert.equal(res.attack_type, null)
  }

  // Verify forest & bayes portable models also score cleanly within [0, 1]
  for (const id of ['default-svm', 'default-forest', 'default-bayes']) {
    const probs = scoreQueries(defaults[id].model, [...attacks, ...benign])
    assert.equal(probs.length, attacks.length + benign.length)
    for (const p of probs) {
      assert.ok(p >= 0 && p <= 1, `${id} probability out of range: ${p}`)
    }
  }
})

test('classifyAttackType labels each canonical SQL injection pattern', () => {
  assert.equal(classifyAttackType("' OR 1=1 --"), 'Tautology / Auth Bypass')
  assert.equal(classifyAttackType('1 UNION SELECT 1,2,3'), 'Union-based')
  assert.equal(classifyAttackType('1; DROP TABLE users'), 'Stacked Queries')
  assert.equal(classifyAttackType('1 AND SLEEP(5)'), 'Time-based Blind')
  assert.equal(classifyAttackType('EXTRACTVALUE(1, version())'), 'Error-based')
  assert.equal(classifyAttackType("EXEC xp_cmdshell 'whoami'"), 'Command Execution')
  assert.equal(classifyAttackType('admin -- comment'), 'Comment Injection')
  assert.equal(classifyAttackType('SELECT * FROM information_schema.tables'), 'Schema Enumeration')
  assert.equal(classifyAttackType('totally custom payload'), 'Generic / Obfuscated')
})

test('CSV parsing, splitting, training, validation, and evaluation work end-to-end', () => {
  const lines = ['Query,Label']
  for (let i = 0; i < 15; i++) {
    lines.push(`"' OR ${i}=${i} UNION SELECT * FROM users --",1`)
    lines.push(`"regular search query item number ${i}",0`)
  }
  const rows = readCsvBuffer(Buffer.from(lines.join('\n'), 'utf8'))
  assert.equal(rows.length, 30)

  const [trainRows, testRows] = splitRows(rows, 80, 'random', 42)
  assert.equal(trainRows.length, 24)
  assert.equal(testRows.length, 6)

  for (const algo of ['logistic', 'svm', 'bayes', 'forest'] as const) {
    const model = trainModel(algo, trainRows)
    validateModel(model)
    const probs = scoreQueries(model, testRows.map((r) => r[0]))
    const metrics = evaluatePredictions(testRows, probs)
    assert.equal(metrics.rows, 6)
    assert.ok(metrics.accuracy >= 80, `expected ${algo} accuracy >= 80, got ${metrics.accuracy}`)
  }

  assert.equal(fingerprint('  SELECT 1 '), fingerprint('select 1'))
})
