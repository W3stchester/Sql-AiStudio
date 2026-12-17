// Small formatting helpers used across the dashboard.

const tehran = { timeZone: 'Asia/Tehran', hourCycle: 'h23', calendar: 'gregory' } as const
const clock = new Intl.DateTimeFormat('en-GB', { ...tehran, hour: '2-digit', minute: '2-digit' })
const timestamp = new Intl.DateTimeFormat('en-GB', {
  ...tehran, year: 'numeric', month: 'short', day: 'numeric',
  hour: '2-digit', minute: '2-digit', second: '2-digit',
})

export function absoluteTime(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : timestamp.format(d)
}

export function tehranClock(iso: string): string {
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? iso : clock.format(date)
}

export function thousands(n: number): string {
  return new Intl.NumberFormat().format(n)
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export function sameStringList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false
  return a.every((item, idx) => item === b[idx])
}

export function sameListOrNull(a: string[] | null | undefined, b: string[] | null | undefined): boolean {
  const normA = Array.isArray(a) ? [...a].sort() : null
  const normB = Array.isArray(b) ? [...b].sort() : null
  if (normA === null && normB === null) return true
  if (normA === null || normB === null) return false
  return sameStringList(normA, normB)
}
