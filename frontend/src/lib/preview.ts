import type { ScanEvent, StatsResponse, TimeseriesBucket } from '../types'

const BUCKET_MS = 30 * 60 * 1000
const endBucketMs = Math.floor(Date.now() / BUCKET_MS) * BUCKET_MS
const suspicious = [
  6, 7, 7, 7, 10, 10, 10, 10, 7, 8, 8, 7, 11, 11, 11, 11, 8, 8, 9, 8, 14, 14, 14, 14,
  14, 14, 9, 8, 9, 9, 9, 9, 4, 4, 4, 4, 4, 4, 7, 7, 7, 7, 7, 7, 9, 9, 9, 9, 9,
]
const normal = [
  17, 18, 17, 17, 14, 15, 14, 15, 17, 17, 17, 17, 17, 17, 15, 16, 15, 16, 17, 17, 18, 19, 18, 19,
  17, 18, 19, 20, 20, 21, 20, 21, 20, 21, 19, 19, 15, 16, 15, 16, 18, 18, 18, 18, 19, 18, 20, 20, 20,
]

const timeseries: TimeseriesBucket[] = suspicious.map((attacks, index) => {
  const date = new Date(endBucketMs - (suspicious.length - 1 - index) * BUCKET_MS)
  return { bucket: date.toISOString(), hour: date.toISOString().slice(11, 16), attacks, normal: normal[index] }
})

const totalAttacks = suspicious.reduce((sum, value) => sum + value, 0)
const totalNormal = normal.reduce((sum, value) => sum + value, 0)

export const preview = {
  timeseries,
  totals: {
    requests: totalAttacks + totalNormal,
    attacks: totalAttacks,
    normal: totalNormal,
    alerts: 18,
    attack_rate: (100 * totalAttacks) / (totalAttacks + totalNormal),
  },
  last_24h: { attacks: totalAttacks },
  by_type: [
    { type: 'Tautology / Auth Bypass', count: 173 },
    { type: 'Union-based', count: 121 },
    { type: 'Time-based Blind', count: 76 },
    { type: 'Other patterns', count: totalAttacks - 370 },
  ],
  top_ips: [
    { ip: '203.0.113.24', count: 43, country: 'US' },
    { ip: '198.51.100.18', count: 38, country: 'DE' },
    { ip: '192.0.2.42', count: 25, country: 'NL' },
  ],
  by_country: [
    { country: 'US', count: 117 },
    { country: 'DE', count: 83 },
    { country: 'NL', count: 49 },
  ],
} satisfies Omit<StatsResponse, 'model'>

const entries = [
  { query: 'Authentication probe', path: '/login', ip: '203.0.113.24', country: 'US', type: 'Tautology / Auth Bypass', probability: 0.989, method: 'POST' },
  { query: 'wireless headphones', path: '/search', ip: '198.51.100.35', country: 'GB', type: null, probability: 0.012, method: 'GET' },
  { query: 'Unexpected UNION pattern', path: '/catalog', ip: '198.51.100.18', country: 'DE', type: 'Union-based', probability: 0.963, method: 'GET' },
  { query: 'order status 48213', path: '/orders', ip: '192.0.2.12', country: 'FR', type: null, probability: 0.023, method: 'GET' },
  { query: 'Timing anomaly', path: '/products', ip: '192.0.2.42', country: 'NL', type: 'Time-based Blind', probability: 0.924, method: 'GET' },
  { query: 'blue running shoes', path: '/search', ip: '203.0.113.40', country: 'US', type: null, probability: 0.008, method: 'GET' },
]

export const previewEvents: ScanEvent[] = entries.map((entry, index) => ({
  id: index + 1,
  query: entry.query,
  prediction: entry.type ? 1 : 0,
  confidence: entry.probability,
  verdict: entry.type ? 'Suspicious' : 'Normal',
  attack_type: entry.type,
  source_ip: entry.ip,
  method: entry.method,
  path: entry.path,
  source: 'sample',
  country: entry.country,
  region: null,
  city: null,
  lat: null,
  lon: null,
  ts: new Date(Date.now() - (index + 1) * 185000).toISOString(),
  alerted: index === 0 ? 1 : 0,
  detector: 'default-logistic',
}))
