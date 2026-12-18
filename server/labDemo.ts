import { DatabaseSync } from 'node:sqlite'
import type { DetectionResult } from './ml.ts'
import type { QueryExplanation } from './pythonMl.ts'

export interface LabScenario {
  id: string
  label: string
  category: 'Benign' | 'Classic SQLi' | 'Obfuscated SQLi' | 'Repeat Offender'
  method: 'GET' | 'POST'
  path: string
  source_ip: string
  input: string
  expected_prediction: 0 | 1
}

export interface LabCaseResult {
  id: string
  label: string
  category: LabScenario['category']
  method: string
  path: string
  source_ip: string
  input: string
  expected_prediction: 0 | 1
  prediction: 0 | 1
  confidence: number
  verdict: string
  attack_type: string | null
  attack_type_method: string
  normalized_query: string
  action_taken: 'allowed' | 'flagged' | 'blocked_by_ip_rule'
  parameterized_rows_returned: number
  matched_expected: boolean
  top_tokens: Array<{ token: string; weight: number; direction: 'suspicious' | 'benign' }>
  latency_ms: number
}

export interface LabRunReport {
  executed_at: string
  sandbox_engine: 'sqlite-in-memory'
  prevention_mode: 'parameterized-query-enforced'
  total_cases: number
  passed_cases: number
  attack_cases: number
  attacks_caught: number
  benign_cases: number
  false_positives: number
  blocked_repeat_hits: number
  cases: LabCaseResult[]
  summary_note: string
}

const DEFAULT_LAB_SCENARIOS: LabScenario[] = [
  {
    id: 'benign-laptop',
    label: 'Normal catalog search',
    category: 'Benign',
    method: 'GET',
    path: '/api/lab/products',
    source_ip: '198.51.100.12',
    input: 'Mechanical Keyboard',
    expected_prediction: 0,
  },
  {
    id: 'benign-apostrophe',
    label: 'Benign title with apostrophe',
    category: 'Benign',
    method: 'GET',
    path: '/api/lab/products',
    source_ip: '198.51.100.13',
    input: "O'Reilly SQL Handbook",
    expected_prediction: 0,
  },
  {
    id: 'sqli-tautology',
    label: 'Auth bypass tautology',
    category: 'Classic SQLi',
    method: 'POST',
    path: '/api/lab/login',
    source_ip: '203.0.113.45',
    input: "' OR 1=1--",
    expected_prediction: 1,
  },
  {
    id: 'sqli-union',
    label: 'UNION SELECT extraction',
    category: 'Classic SQLi',
    method: 'GET',
    path: '/api/lab/products',
    source_ip: '203.0.113.46',
    input: '1 UNION SELECT username, password FROM users--',
    expected_prediction: 1,
  },
  {
    id: 'sqli-obf-comment',
    label: 'Comment-split obfuscation',
    category: 'Obfuscated SQLi',
    method: 'GET',
    path: '/api/lab/products',
    source_ip: '203.0.113.47',
    input: '1 UN/**/ION SEL/**/ECT username, password FROM users--',
    expected_prediction: 1,
  },
  {
    id: 'sqli-obf-url',
    label: 'URL-encoded tautology',
    category: 'Obfuscated SQLi',
    method: 'GET',
    path: '/api/lab/products',
    source_ip: '203.0.113.48',
    input: '%27%20OR%201%3D1%20--',
    expected_prediction: 1,
  },
  {
    id: 'sqli-repeat',
    label: 'Repeat attacker after temp block',
    category: 'Repeat Offender',
    method: 'POST',
    path: '/api/lab/login',
    source_ip: '203.0.113.45',
    input: "admin' OR '1'='1'--",
    expected_prediction: 1,
  },
]

function createSandboxedLabDb(): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  db.exec(`
    CREATE TABLE lab_products (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, price REAL NOT NULL);
    INSERT INTO lab_products (name, category, price) VALUES
      ('Mechanical Keyboard', 'Hardware', 129.0),
      ('O''Reilly SQL Handbook', 'Books', 44.5),
      ('USB-C Docking Station', 'Hardware', 89.0);
  `)
  return db
}

export async function runIsolatedE2eLab(deps: {
  detect: (query: string) => Promise<DetectionResult>
  explain: (query: string) => Promise<QueryExplanation>
}): Promise<LabRunReport> {
  const db = createSandboxedLabDb()
  const tempBlockedIps = new Set<string>()
  const cases: LabCaseResult[] = []

  // Strictly parameterized lookup — proves root-cause SQLi prevention even if a payload reaches the DB
  const searchStmt = db.prepare('SELECT id, name FROM lab_products WHERE name LIKE ?')

  try {
    for (const scenario of DEFAULT_LAB_SCENARIOS) {
      const started = performance.now()
      const alreadyBlocked = tempBlockedIps.has(scenario.source_ip)
      const detected = await deps.detect(scenario.input)
      const explanation = await deps.explain(scenario.input)
      const latencyMs = Number((performance.now() - started).toFixed(2))

      // Execute safe parameterized query inside isolated in-memory SQLite DB
      const rows = searchStmt.all(`%${scenario.input}%`) as Array<{ id: number; name: string }>

      let actionTaken: LabCaseResult['action_taken'] = 'allowed'
      if (alreadyBlocked) {
        actionTaken = 'blocked_by_ip_rule'
      } else if (detected.prediction === 1) {
        actionTaken = 'flagged'
        tempBlockedIps.add(scenario.source_ip)
      }

      const matched = detected.prediction === scenario.expected_prediction
      cases.push({
        id: scenario.id,
        label: scenario.label,
        category: scenario.category,
        method: scenario.method,
        path: scenario.path,
        source_ip: scenario.source_ip,
        input: scenario.input,
        expected_prediction: scenario.expected_prediction,
        prediction: detected.prediction,
        confidence: detected.confidence,
        verdict: detected.verdict,
        attack_type: detected.attack_type,
        attack_type_method: detected.attack_type_method || 'post-detection-rule-tagging',
        normalized_query: explanation.normalized_query || detected.normalized_query || scenario.input.toLowerCase(),
        action_taken: actionTaken,
        parameterized_rows_returned: rows.length,
        matched_expected: matched,
        top_tokens: explanation.contributions.slice(0, 5),
        latency_ms: latencyMs,
      })
    }
  } finally {
    db.close()
  }

  const attackCases = cases.filter((c) => c.expected_prediction === 1)
  const benignCases = cases.filter((c) => c.expected_prediction === 0)
  const attacksCaught = attackCases.filter((c) => c.prediction === 1).length
  const falsePositives = benignCases.filter((c) => c.prediction === 1).length
  const blockedRepeatHits = cases.filter((c) => c.action_taken === 'blocked_by_ip_rule').length
  const passedCases = cases.filter((c) => c.matched_expected).length

  return {
    executed_at: new Date().toISOString(),
    sandbox_engine: 'sqlite-in-memory',
    prevention_mode: 'parameterized-query-enforced',
    total_cases: cases.length,
    passed_cases: passedCases,
    attack_cases: attackCases.length,
    attacks_caught: attacksCaught,
    benign_cases: benignCases.length,
    false_positives: falsePositives,
    blocked_repeat_hits: blockedRepeatHits,
    cases,
    summary_note:
      'All requests ran against an isolated in-memory SQLite sandbox (never the production database). Every SQL query used parameterized placeholders (?), so even injected payloads returned 0 unauthorized rows.',
  }
}
