import test from 'node:test'
import assert from 'node:assert/strict'
import { detectWithDefault, validateModel, type DatasetRow } from './ml.ts'
import { PythonMlBridge, runPythonTrainingSubprocess, type PythonTrainingProgress } from './pythonMl.ts'

test('PythonMlBridge reports Python engine info and scores queries consistently with JS baseline', async () => {
  const bridge = new PythonMlBridge(process.cwd())
  try {
    const info = await bridge.info()
    assert.equal(info.engine, 'python')
    assert.ok(info.python_version && info.python_version.startsWith('3.'), `unexpected python_version: ${info.python_version}`)

    const samples = [
      "' OR 1=1 --",
      '1 UNION SELECT username, password FROM users--',
      'hello world',
      'wireless mechanical keyboard',
    ]

    for (const q of samples) {
      const pyRes = await bridge.detectDefault(q)
      const jsRes = detectWithDefault(q)
      assert.equal(pyRes.prediction, jsRes.prediction, `prediction mismatch for ${q}`)
      assert.equal(pyRes.verdict, jsRes.verdict, `verdict mismatch for ${q}`)
      assert.ok(Math.abs(pyRes.confidence - jsRes.confidence) < 0.005, `confidence drift for ${q}: ${pyRes.confidence} vs ${jsRes.confidence}`)
    }

    const batchRes = await bridge.detectDefaultBatch(samples)
    assert.equal(batchRes.length, samples.length)
    assert.equal(batchRes[0].prediction, 1)
    assert.equal(batchRes[2].prediction, 0)
  } finally {
    bridge.stop()
  }
})

test('runPythonTrainingSubprocess trains all algorithms with progress, scoring, and evaluation', async () => {
  const trainRows: DatasetRow[] = []
  const testRows: DatasetRow[] = []
  for (let i = 0; i < 16; i++) {
    trainRows.push([`' OR ${i}=${i} UNION SELECT * FROM users --`, 1])
    trainRows.push([`regular search query item number ${i}`, 0])
  }
  for (let i = 16; i < 20; i++) {
    testRows.push([`' OR ${i}=${i} UNION SELECT password FROM accounts --`, 1])
    testRows.push([`everyday catalog lookup phrase ${i}`, 0])
  }

  const bridge = new PythonMlBridge(process.cwd())
  try {
    for (const algo of ['logistic', 'svm', 'bayes', 'forest'] as const) {
      const updates: PythonTrainingProgress[] = []
      const { model } = await runPythonTrainingSubprocess({
        baseDir: process.cwd(),
        algorithm: algo,
        rows: trainRows,
        onProgress: (p) => updates.push(p),
      })

      validateModel(model)
      assert.ok(updates.length > 0, `expected progress updates for ${algo}`)

      const probs = await bridge.scoreQueries(model, testRows.map((r) => r[0]))
      assert.equal(probs.length, testRows.length)
      const metrics = await bridge.evaluate(testRows, probs)
      assert.equal(metrics.rows, testRows.length)
      assert.ok(metrics.accuracy >= 75, `expected ${algo} accuracy >= 75, got ${metrics.accuracy}`)
    }
  } finally {
    bridge.stop()
  }
})

test('runPythonTrainingSubprocess aborts cleanly when cancelled', async () => {
  const rows: DatasetRow[] = []
  for (let i = 0; i < 40; i++) {
    rows.push([`' OR ${i}=${i} --`, 1])
    rows.push([`benign query ${i}`, 0])
  }

  let aborted = true
  await assert.rejects(
    () =>
      runPythonTrainingSubprocess({
        baseDir: process.cwd(),
        algorithm: 'forest',
        rows,
        isAborted: () => aborted,
      }),
    /cancelled/i,
  )
})
