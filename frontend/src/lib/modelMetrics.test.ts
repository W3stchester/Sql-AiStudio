import assert from 'node:assert/strict'
import test from 'node:test'
import { clampScorePercent, getScoreTone } from './modelMetrics.ts'

test('getScoreTone maps score ranges to red (<70), yellow (70–90), blue (90–95), and green (95–100)', () => {
  assert.equal(getScoreTone(0), 'red')
  assert.equal(getScoreTone(54.2), 'red')
  assert.equal(getScoreTone(69.99), 'red')

  assert.equal(getScoreTone(70), 'yellow')
  assert.equal(getScoreTone(82.5), 'yellow')
  assert.equal(getScoreTone(89.99), 'yellow')

  assert.equal(getScoreTone(90), 'blue')
  assert.equal(getScoreTone(92.4), 'blue')
  assert.equal(getScoreTone(94.99), 'blue')

  assert.equal(getScoreTone(95), 'green')
  assert.equal(getScoreTone(99.71), 'green')
  assert.equal(getScoreTone(100), 'green')
})

test('clampScorePercent clamps invalid and out-of-range values to [0, 100]', () => {
  assert.equal(clampScorePercent(-12), 0)
  assert.equal(clampScorePercent(120), 100)
  assert.equal(clampScorePercent(Number.NaN), 0)
  assert.equal(clampScorePercent(88.4), 88.4)
})
