import { Globe2 } from 'lucide-react'
import { useEffect, useState } from 'react'

const regions = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' })

export function countryName(country: string | null | undefined) {
  const value = country?.trim()
  if (!value || /^(unknown|zz)$/i.test(value)) return 'Unknown'
  return /^[a-z]{2}$/i.test(value) ? regions.of(value.toUpperCase()) ?? 'Unknown' : value
}

export default function SourceFlag({ country, describe = false }: { country: string | null | undefined; describe?: boolean }) {
  const code = country?.trim().toUpperCase() ?? ''
  const [flag, setFlag] = useState<{ code: string; svg: string } | null>(null)
  useEffect(() => {
    if (!/^[A-Z]{2}$/.test(code)) return
    let disposed = false
    void import('country-flag-icons/string/3x2').then((countries: Record<string, string>) => {
      if (!disposed && countries[code]) setFlag({ code, svg: countries[code] })
    }).catch(() => {})
    return () => { disposed = true }
  }, [code])
  const label = describe ? countryName(country) : ''
  return flag && flag.code === code
    ? <img className="source-flag" src={'data:image/svg+xml,' + encodeURIComponent(flag.svg)} alt={label} title={label || undefined} width={23} height={16} />
    : <span className="source-flag unknown-flag" role={describe ? 'img' : undefined} aria-label={label || undefined} aria-hidden={!describe}><Globe2 size={12} /></span>
}
