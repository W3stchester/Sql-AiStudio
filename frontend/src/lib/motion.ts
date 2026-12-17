/**
 * Fast, decisive exponential ease-out curve (snappy start, smooth crisp settle).
 * Clamps progress strictly to [0, 1].
 */
export function easeOutExpo(progress: number): number {
  if (progress <= 0) return 0
  if (progress >= 1) return 1
  return 1 - Math.pow(2, -10 * progress)
}

/**
 * Interpolates between two numeric values using easeOutExpo.
 */
export function interpolateNumber(from: number, to: number, progress: number): number {
  if (progress <= 0) return from
  if (progress >= 1) return to
  return from + (to - from) * easeOutExpo(progress)
}

/**
 * Checks if the user prefers reduced motion in a browser-safe way.
 */
export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

/**
 * Drives a lightweight requestAnimationFrame animation without React state re-renders.
 * Returns a cancel function.
 */
export function animateValue(
  from: number,
  to: number,
  durationMs: number,
  onUpdate: (value: number) => void,
): () => void {
  if (from === to || durationMs <= 0 || prefersReducedMotion() || typeof requestAnimationFrame !== 'function') {
    onUpdate(to)
    return () => undefined
  }

  let frame = 0
  const start = performance.now()
  onUpdate(from)

  const step = (now: number) => {
    const elapsed = now - start
    const progress = Math.min(1, elapsed / durationMs)
    onUpdate(interpolateNumber(from, to, progress))
    if (progress < 1) {
      frame = requestAnimationFrame(step)
    }
  }

  frame = requestAnimationFrame(step)
  return () => {
    if (frame) cancelAnimationFrame(frame)
  }
}
