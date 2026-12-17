import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { AlertTriangle, CheckCircle2, CircleAlert, Info, X } from 'lucide-react'
import { MAX_TOAST_DURATION_MS, MAX_TOASTS, toastStore, type ToastItem, type ToastTone } from '../lib/toastStore'

function ToastIcon({ tone }: { tone: ToastTone }) {
  if (tone === 'success') return <CheckCircle2 size={16} aria-hidden="true" />
  if (tone === 'error') return <CircleAlert size={16} aria-hidden="true" />
  if (tone === 'warning') return <AlertTriangle size={16} aria-hidden="true" />
  return <Info size={16} aria-hidden="true" />
}

function ToastCard({ item, onDismiss }: { item: ToastItem; onDismiss: (id: string) => void }) {
  const [paused, setPaused] = useState(false)

  // Normal auto-dismiss (pauses on hover)
  useEffect(() => {
    if (paused) return
    const timer = window.setTimeout(() => onDismiss(item.id), item.durationMs)
    return () => window.clearTimeout(timer)
  }, [item.id, item.durationMs, paused, onDismiss])

  // Hard 15-second ceiling regardless of hover state so pop-ups never linger
  useEffect(() => {
    const remaining = Math.max(0, MAX_TOAST_DURATION_MS - (Date.now() - item.createdAt))
    const hardTimer = window.setTimeout(() => onDismiss(item.id), remaining)
    return () => window.clearTimeout(hardTimer)
  }, [item.id, item.createdAt, onDismiss])

  return (
    <div
      className="toast-item"
      data-tone={item.tone}
      role={item.tone === 'error' ? 'alert' : 'status'}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
    >
      <span className="toast-icon">
        <ToastIcon tone={item.tone} />
      </span>
      <div className="toast-copy">
        <strong className="toast-title">{item.title}</strong>
        {item.description && <p className="toast-desc">{item.description}</p>}
      </div>
      <button
        type="button"
        className="icon-button toast-close"
        onClick={() => onDismiss(item.id)}
        aria-label={`Dismiss ${item.title}`}
      >
        <X size={15} />
      </button>
      <span
        className="toast-progress"
        data-paused={paused}
        style={{ animationDuration: `${item.durationMs}ms` }}
        aria-hidden="true"
      />
    </div>
  )
}

export default function ToastViewport({
  modalActive,
  offsetForAlert,
}: {
  modalActive: boolean
  offsetForAlert: boolean
}) {
  const allItems = useSyncExternalStore(toastStore.subscribe, toastStore.getSnapshot, toastStore.getSnapshot)
  // Keep total stacked pop-ups on screen strictly <= 4 (including AlertToast if active)
  const limit = offsetForAlert ? Math.max(1, MAX_TOASTS - 1) : MAX_TOASTS
  const items = allItems.length > limit ? allItems.slice(allItems.length - limit) : allItems
  const ref = useRef<HTMLDivElement>(null)
  const latestKey = items.map((i) => i.id).join(',')

  useEffect(() => {
    const el = ref.current as (HTMLDivElement & { showPopover?: () => void; hidePopover?: () => void }) | null
    if (!el || !el.showPopover || !el.hidePopover) return
    if (!items.length) {
      try {
        el.hidePopover()
      } catch {
        // Ignore if already closed.
      }
      return
    }
    try {
      el.hidePopover()
    } catch {
      // Ignore if not open.
    }
    try {
      el.showPopover()
    } catch {
      // Fallback to fixed positioning if unsupported.
    }
  }, [items.length, latestKey, modalActive])

  if (!items.length) return null

  return (
    <div
      ref={ref}
      popover="manual"
      className={'toast-viewport' + (offsetForAlert ? ' has-alert-toast' : '')}
      aria-live="polite"
      aria-label="Notifications"
    >
      {items.map((item) => (
        <ToastCard key={item.id} item={item} onDismiss={toastStore.dismiss} />
      ))}
    </div>
  )
}
