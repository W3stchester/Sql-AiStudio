import type { ScanEvent, StatsResponse } from '../types'
import { announceBrowserData, openDb } from './modelLab'

export type Mode = 'auto' | 'live' | 'sample'

export const eventPrefix = 'sql-sniffer:v1:event:'
export const modeKey = 'sql-sniffer:v1:mode'
const legacyEventPrefix = 'sqlinsight:v1:event:'
const legacyModeKey = 'sqlinsight:v1:mode'

export const isHistoryKey = (key: string) => key.startsWith(eventPrefix) || key.startsWith(legacyEventPrefix)
export const isModeKey = (key: string) => key === modeKey || key === legacyModeKey

export function readMode(): Mode {
  try {
    const value = localStorage.getItem(modeKey) ?? localStorage.getItem(legacyModeKey)
    return value === 'live' || value === 'sample' ? value : 'auto'
  } catch {
    return 'auto'
  }
}

function eventKeys() {
  return Object.keys(localStorage).filter(isHistoryKey)
}

function legacyEvents(): ScanEvent[] {
  try {
    const events = new Map<string | number, ScanEvent>()
    for (const key of eventKeys()) {
      try {
        const event = JSON.parse(localStorage.getItem(key) ?? 'null') as ScanEvent | null
        if (event && Number.isFinite(Date.parse(event.ts)) && (!events.has(event.id) || key.startsWith(eventPrefix))) events.set(event.id, event)
      } catch { continue }
    }
    return Array.from(events.values()).sort((left, right) => Date.parse(right.ts) - Date.parse(left.ts))
  } catch {
    return []
  }
}

export const eventIdentity = (event: ScanEvent) => event.record_key || 'browser:' + event.id
let migration: Promise<unknown> | undefined
export async function eventStorage() {
  const db = await openDb()
  migration ??= new Promise<void>((resolve, reject) => {
    const transaction = db.transaction(['events', 'preferences'], 'readwrite')
    const preferences = transaction.objectStore('preferences')
    const migrated = preferences.get('history-migrated')
    migrated.onsuccess = () => {
      if (migrated.result) return
      for (const event of legacyEvents()) transaction.objectStore('events').put({ ...event, record_key: eventIdentity(event) })
      preferences.put(true, 'history-migrated')
    }
    transaction.oncomplete = () => resolve()
    transaction.onabort = () => reject(transaction.error)
  }).catch(error => { migration = undefined; throw error })
  await migration
  return db
}

export async function readBrowserEvents(): Promise<ScanEvent[]> {
  const db = await eventStorage()
  return new Promise((resolve, reject) => {
    const request = db.transaction('events').objectStore('events').getAll()
    request.onsuccess = () => resolve((request.result as ScanEvent[]).sort((left, right) => Date.parse(right.ts) - Date.parse(left.ts)))
    request.onerror = () => reject(request.error)
  })
}

async function updateEvents(update: (store: IDBObjectStore) => void) {
  const db = await eventStorage()
  await new Promise<void>((resolve, reject) => {
    const transaction = db.transaction('events', 'readwrite')
    try { update(transaction.objectStore('events')) } catch (error) { transaction.abort(); reject(error) }
    transaction.oncomplete = () => resolve()
    transaction.onabort = () => reject(transaction.error)
  })
  announceBrowserData()
}

export const saveBrowserEvent = (event: ScanEvent) => updateEvents(store => store.put({ ...event, record_key: eventIdentity(event) }))
export const clearBrowserEvents = () => updateEvents(store => store.clear())

export function summarizeBrowserEvents(events: ScanEvent[], now = Date.now()): Omit<StatsResponse, 'model'> {
  const hour = 3_600_000
  const currentHour = Math.floor(now / hour) * hour
  const firstHour = currentHour - 23 * hour
  const timeseries = Array.from({ length: 24 }, (_, index) => {
    const bucket = new Date(firstHour + hour * index).toISOString()
    return { bucket, hour: bucket.slice(11, 16), attacks: 0, normal: 0 }
  })
  const types = new Map<string, number>()
  const countries = new Map<string, number>()
  const sources = new Map<string, { ip: string; country: string; count: number }>()
  let attacks = 0
  let alerts = 0

  for (const event of events) {
    const point = timeseries[Math.floor((Date.parse(event.ts) - firstHour) / hour)]
    if (event.alerted) alerts++
    if (event.prediction === 0) {
      if (point) point.normal++
      continue
    }

    attacks++
    if (point) point.attacks++
    const type = event.attack_type || 'Uncategorized'
    types.set(type, (types.get(type) ?? 0) + 1)
    if (event.country) countries.set(event.country, (countries.get(event.country) ?? 0) + 1)
    if (event.source_ip) {
      const source = sources.get(event.source_ip) ?? { ip: event.source_ip, country: event.country ?? '', count: 0 }
      source.count++
      sources.set(event.source_ip, source)
    }
  }

  return {
    totals: { requests: events.length, attacks, normal: events.length - attacks, alerts, attack_rate: events.length ? 100 * attacks / events.length : 0 },
    last_24h: { attacks: timeseries.reduce((total, bucket) => total + bucket.attacks, 0) },
    timeseries,
    by_type: Array.from(types, ([type, count]) => ({ type, count })).sort((left, right) => right.count - left.count),
    by_country: Array.from(countries, ([country, count]) => ({ country, count })).sort((left, right) => right.count - left.count).slice(0, 10),
    top_ips: Array.from(sources.values()).sort((left, right) => right.count - left.count).slice(0, 10),
  }
}
