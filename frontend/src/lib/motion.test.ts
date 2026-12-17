import test from 'node:test'
import assert from 'node:assert/strict'
import { easeOutExpo, interpolateNumber } from './motion.ts'

test('easeOutExpo is bounded [0, 1], monotonic, and settles rapidly', () => {
  assert.equal(easeOutExpo(-0.5), 0)
  assert.equal(easeOutExpo(0), 0)
  assert.equal(easeOutExpo(1), 1)
  assert.equal(easeOutExpo(1.5), 1)

  const q1 = easeOutExpo(0.25)
  const q2 = easeOutExpo(0.5)
  const q3 = easeOutExpo(0.75)
  assert.ok(q1 > 0.7, `expected fast initial burst at t=0.25, got ${q1}`)
  assert.ok(q1 < q2 && q2 < q3 && q3 < 1)
})

test('interpolateNumber transitions cleanly from start to end', () => {
  assert.equal(interpolateNumber(0, 431, 0), 0)
  assert.equal(interpolateNumber(0, 431, 1), 431)
  const mid = interpolateNumber(100, 200, 0.5)
  assert.ok(mid > 190 && mid < 200)
  const reverse = interpolateNumber(80, 40, 0.5)
  assert.ok(reverse < 50 && reverse > 40)
})
