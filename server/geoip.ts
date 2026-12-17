import { isIP } from 'node:net'

export interface GeoLocation {
  country: string | null
  region: string | null
  city: string | null
  lat: number | null
  lon: number | null
}

const EMPTY: GeoLocation = { country: null, region: null, city: null, lat: null, lon: null }

export function isPrivateOrLocal(ip: string): boolean {
  const clean = ip.replace(/^::ffff:/i, '').toLowerCase()
  if (
    clean === '::1' ||
    clean === '::' ||
    clean === 'localhost' ||
    clean.startsWith('fe80:') ||
    clean.startsWith('fc') ||
    clean.startsWith('fd')
  ) {
    return true
  }
  const parts = clean.split('.').map(Number)
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p))) return false
  const [a, b] = parts
  if (a === 127 || a === 10 || a === 0) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  return false
}

function locationFromEdge(headers?: Record<string, string | string[] | undefined>): GeoLocation {
  if (!headers) return { ...EMPTY }
  const first = (name: string) => {
    const val = headers[name]
    return Array.isArray(val) ? val[0] : val || ''
  }
  const country = first('x-vercel-ip-country').toUpperCase()
  if (!/^[A-Z]{2}$/.test(country) || country === 'XX' || country === 'ZZ') {
    return { ...EMPTY }
  }
  const region = first('x-vercel-ip-country-region') || null
  let city: string | null = null
  try {
    city = decodeURIComponent(first('x-vercel-ip-city')) || null
  } catch {
    city = null
  }
  const latNum = Number(first('x-vercel-ip-latitude'))
  const lonNum = Number(first('x-vercel-ip-longitude'))
  const validCoords =
    first('x-vercel-ip-latitude') !== '' &&
    first('x-vercel-ip-longitude') !== '' &&
    Number.isFinite(latNum) &&
    Number.isFinite(lonNum) &&
    latNum >= -90 &&
    latNum <= 90 &&
    lonNum >= -180 &&
    lonNum <= 180
  return {
    country,
    region,
    city,
    lat: validCoords ? latNum : null,
    lon: validCoords ? lonNum : null,
  }
}

export function geolocate(ip: string | null | undefined, edgeHeaders?: Record<string, string | string[] | undefined>): GeoLocation {
  if (!ip || typeof ip !== 'string' || ip.includes('%')) return { ...EMPTY }
  const trimmed = ip.trim().replace(/^::ffff:/i, '')
  if (!isIP(trimmed)) return { ...EMPTY }
  if (isPrivateOrLocal(trimmed)) {
    return { ...EMPTY, country: 'Local' }
  }
  const edge = locationFromEdge(edgeHeaders)
  if (edge.country) return edge
  return { ...EMPTY }
}
