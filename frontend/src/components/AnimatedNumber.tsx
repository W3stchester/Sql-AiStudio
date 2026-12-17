import { useEffect, useRef } from 'react'
import { animateValue } from '../lib/motion'

interface AnimatedNumberProps {
  value: number | null | undefined
  format?: (value: number) => string
  duration?: number
  resetKey?: string | number
  placeholder?: string
  className?: string
}

const defaultFormat = (value: number) => Math.round(value).toLocaleString()

/**
 * Animates a numeric readout from 0 on mount (or resetKey change) and glides
 * smoothly on subsequent updates by mutating textContent directly via ref —
 * zero React re-renders per animation frame.
 */
export default function AnimatedNumber({
  value,
  format = defaultFormat,
  duration = 480,
  resetKey,
  placeholder = '—',
  className,
}: AnimatedNumberProps) {
  const spanRef = useRef<HTMLSpanElement>(null)
  const prevValueRef = useRef<number | null>(null)
  const prevResetRef = useRef<string | number | undefined>(resetKey)
  const formatRef = useRef(format)
  formatRef.current = format

  useEffect(() => {
    const el = spanRef.current
    if (!el) return

    if (value === null || value === undefined || !Number.isFinite(value)) {
      prevValueRef.current = null
      el.textContent = placeholder
      return
    }

    const resetChanged = prevResetRef.current !== resetKey
    prevResetRef.current = resetKey

    const from = resetChanged || prevValueRef.current === null ? 0 : prevValueRef.current
    prevValueRef.current = value

    if (from === value) {
      el.textContent = formatRef.current(value)
      return
    }

    // Use a slightly shorter glide for small incremental live updates
    const effectiveDuration = from === 0 ? duration : Math.min(duration, 320)
    return animateValue(from, value, effectiveDuration, (current) => {
      if (spanRef.current) {
        spanRef.current.textContent = formatRef.current(current)
      }
    })
  }, [value, duration, resetKey, placeholder])

  const initialText =
    value === null || value === undefined || !Number.isFinite(value)
      ? placeholder
      : format(value)

  return (
    <span ref={spanRef} className={className}>
      {initialText}
    </span>
  )
}
