import type { ScanEvent, StatsResponse, TimeseriesBucket } from '../types'

const now = new Date()
now.setUTCMinutes(0, 0, 0)
const suspicious = [13, 14, 20, 20, 15, 15, 22, 22, 16, 17, 28, 28, 28, 17, 18, 18, 8, 8, 8, 14, 14, 14, 18, 18, 18]
const normal = [35, 34, 29, 29, 34, 34, 34, 31, 31, 34, 37, 37, 35, 39, 41, 41, 41, 38, 31, 31, 36, 36, 37, 40, 40]

const timeseries: TimeseriesBucket[] = suspicious.map((attacks, index) => {
  const date = new Date(now.getTime() - (24 - index) * 3600000)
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
