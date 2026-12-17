import { useEffect, useRef } from 'react'
import { Bell, CheckCircle2, CircleAlert, Clock, Loader2, Mail, Send, X } from 'lucide-react'
import type { AlertChannelDelivery, AlertDeliveryJob } from '../types'

function statusLabel(item: AlertChannelDelivery): string {
  switch (item.status) {
    case 'sending':
      return 'Sending notification…'
    case 'sent':
      return 'Sent successfully'
    case 'failed':
      return item.error || 'Delivery failed'
    case 'cooldown':
      return 'Cooldown active'
  }
}

function StatusIcon({ status }: { status: AlertChannelDelivery['status'] }) {
  if (status === 'sending') return <Loader2 size={14} className="spin-icon" aria-hidden="true" />
  if (status === 'sent') return <CheckCircle2 size={14} aria-hidden="true" />
  if (status === 'failed') return <CircleAlert size={14} aria-hidden="true" />
  return <Clock size={14} aria-hidden="true" />
}

export default function AlertToast({
  job,
  modalActive,
  onDismiss,
}: {
  job: AlertDeliveryJob | null
  modalActive: boolean
  onDismiss: () => void
}) {
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const el = ref.current as (HTMLDivElement & { showPopover?: () => void; hidePopover?: () => void }) | null
    if (!el || !el.showPopover || !el.hidePopover) return
    if (!job) {
      try {
        el.hidePopover()
      } catch {
        // Ignore if already hidden.
      }
      return
    }
    // Re-promote popover to top-layer so it stays above an open native <dialog>.
    try {
      el.hidePopover()
    } catch {
      // Ignore if not currently open.
    }
    try {
      el.showPopover()
    } catch {
      // Fallback to fixed positioning if unsupported.
    }
    return () => {
      try {
        el.hidePopover?.()
      } catch {
        // Ignore on unmount.
      }
    }
  }, [job?.id, modalActive, !!job])

  if (!job || !job.channels.length) return null

  const sending = job.channels.some((c) => c.status === 'sending')
  const allSent = !sending && job.channels.every((c) => c.status === 'sent')
  const anyFailed = !sending && job.channels.some((c) => c.status === 'failed')
  const heading = sending
    ? 'Sending notifications…'
    : allSent
      ? 'Notifications sent'
      : anyFailed
        ? 'Notification status'
        : 'Notifications checked'

  return (
    <div
      ref={ref}
      popover="manual"
      className="alert-toast"
      role="status"
      aria-live="polite"
      aria-label="Notification delivery status"
      data-state={sending ? 'sending' : allSent ? 'sent' : anyFailed ? 'failed' : 'idle'}
    >
      <div className="alert-toast-head">
        <span className="alert-toast-title">
          <span className="alert-toast-bell" aria-hidden="true">
            <Bell size={15} />
          </span>
          <strong>{heading}</strong>
        </span>
        <button type="button" className="icon-button alert-toast-close" onClick={onDismiss} aria-label="Dismiss notifications">
          <X size={16} />
        </button>
      </div>
      <ul className="alert-toast-list">
        {job.channels.map((item) => (
          <li key={item.channel} className="alert-toast-row">
            <span className="alert-channel-name">
              <span className="alert-channel-icon" aria-hidden="true">
                {item.channel === 'email' ? <Mail size={14} /> : <Send size={14} />}
              </span>
              <span>{item.label}</span>
            </span>
            <span className="alert-channel-status" data-status={item.status}>
              <StatusIcon status={item.status} />
              <span>{statusLabel(item)}</span>
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}
