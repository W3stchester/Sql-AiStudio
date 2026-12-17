import type { TimeseriesBucket } from '../types'

const THIRTY_FIVE_MINUTES_MS = 35 * 60 * 1000

export function isHalfHourSeries(timeseries: TimeseriesBucket[]): boolean {
  if (timeseries.length > 25) return true
  if (timeseries.length >= 2) {
    const first = Date.parse(timeseries[0].bucket)
    const second = Date.parse(timeseries[1].bucket)
    if (Number.isFinite(first) && Number.isFinite(second) && second - first <= THIRTY_FIVE_MINUTES_MS) {
      return true
    }
  }
  return false
}

export function sliceTrendSeries(timeseries: TimeseriesBucket[], rangeHours: number): TimeseriesBucket[] {
  if (!timeseries.length) return timeseries
  const count = isHalfHourSeries(timeseries) ? rangeHours * 2 + 1 : rangeHours
  return timeseries.slice(-count)
}

export function computeTrendTickIndices(count: number): number[] {
  if (count <= 0) return []
  if (count <= 2) return Array.from({ length: count }, (_, i) => i)
  const first = 1
  const last = count - 2
  const span = last - first
  const tickCount = Math.min(6, span + 1)
  if (tickCount <= 1) return [first]
  const indices: number[] = []
  for (let i = 0; i < tickCount; i++) {
    const idx = first + Math.round((i * span) / (tickCount - 1))
    if (!indices.includes(idx)) indices.push(idx)
  }
  return indices
}
