export type ScoreTone = 'red' | 'yellow' | 'blue' | 'green'

export function clampScorePercent(value: number): number {
  if (!Number.isFinite(value)) return 0
  return Math.max(0, Math.min(100, value))
}

export function getScoreTone(value: number): ScoreTone {
  const score = clampScorePercent(value)
  if (score < 70) return 'red'
  if (score < 90) return 'yellow'
  if (score < 95) return 'blue'
  return 'green'
}
