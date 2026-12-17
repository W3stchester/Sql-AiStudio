import { Check, ChevronDown, Loader2 } from 'lucide-react'
import { useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'

export interface Choice<T extends string | number> { value: T; label: string; disabled?: boolean; group?: string }

export default function ChoiceMenu<T extends string | number>({ label, value, options, onChange, disabled, loading = false, icon, placeholder = 'Choose an option' }: {
  label: string
  value: T
  options: readonly Choice<T>[]
  onChange: (value: T) => void
  disabled?: boolean
  loading?: boolean
  icon?: ReactNode
  placeholder?: string
}) {
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const listId = useId()
  const activeLabel = options.find((item) => item.value === value)?.label ?? placeholder

  useLayoutEffect(() => {
    const panel = list.current
    const anchor = trigger.current
    if (!open || disabled || !panel || !anchor) return
    panel.showPopover?.()
    const position = () => {
      const edge = 12
      const gap = 5
      const viewportWidth = document.documentElement.clientWidth
      const viewportHeight = window.innerHeight
      const bounds = anchor.getBoundingClientRect()
      const width = Math.min(viewportWidth - 2 * edge, icon ? 165 : Math.max(bounds.width, 80))
      const below = Math.max(0, viewportHeight - edge - bounds.bottom - gap)
      const above = Math.max(0, bounds.top - gap - edge)
      panel.style.width = width + 'px'
      const desired = Math.min(258, Math.floor(viewportHeight * .47), panel.scrollHeight + 2)
      const flip = below < desired && above > below
      const height = Math.min(desired, flip ? above : below)
      const left = Math.max(edge, Math.min(viewportWidth - edge - width, icon ? bounds.right - width : bounds.left))
      panel.style.left = left + 'px'
      panel.style.top = (flip ? bounds.top - gap - height : bounds.bottom + gap) + 'px'
      panel.style.maxHeight = height + 'px'
    }
    position()
    const selected = panel.querySelector<HTMLButtonElement>('[aria-checked="true"]:not(:disabled)') ?? panel.querySelector<HTMLButtonElement>('button:not(:disabled)')
    const focusTarget = selected ?? panel
    focusTarget.focus({ preventScroll: true })
    selected?.scrollIntoView({ block: 'nearest' })
    const dismiss = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false)
    }
    const handleScroll = (event: Event) => {
      if (event.target !== panel) position()
    }
    document.addEventListener('pointerdown', dismiss)
    window.addEventListener('resize', position)
    window.addEventListener('scroll', handleScroll, true)
    return () => {
      panel.hidePopover?.()
      document.removeEventListener('pointerdown', dismiss)
      window.removeEventListener('resize', position)
      window.removeEventListener('scroll', handleScroll, true)
    }
  }, [open, disabled, icon !== undefined, options.length])

  function close() {
    setOpen(false)
    trigger.current?.focus({ preventScroll: true })
  }

  return <div className="choice-menu" ref={root}
    onBlur={(event) => { if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false) }}
    onKeyDown={(event) => {
      if (event.key === 'Escape' && open) {
        event.preventDefault()
        event.stopPropagation()
        close()
        return
      }
      if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return
      event.preventDefault()
      if (!open) { if (!disabled) setOpen(true); return }
      const buttons = Array.from(list.current?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') ?? [])
      if (!buttons.length) return
      const index = buttons.indexOf(document.activeElement as HTMLButtonElement)
      const next = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 :
        (index + (event.key === 'ArrowDown' ? 1 : -1) + buttons.length) % buttons.length
      buttons[next]?.focus()
    }}>
    <button ref={trigger} type="button" className={icon ? 'icon-button panel-button' : 'choice-trigger'}
      aria-label={label + ': ' + activeLabel} aria-haspopup="menu" aria-expanded={open} aria-controls={open ? listId : undefined}
      aria-busy={loading} data-loading={loading}
      title={icon ? activeLabel : undefined} disabled={disabled || loading} onClick={() => setOpen(!open)}>
      {icon || (
        <>
          <span>{activeLabel}</span>
          {loading ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <ChevronDown size={14} aria-hidden="true" />}
        </>
      )}
    </button>
    {open && !disabled && <div ref={list} popover="manual" className="choice-list" id={listId} role="menu" aria-label={label} tabIndex={-1}>
      {options.map((option) => <button type="button" key={option.value} role="menuitemradio" aria-checked={value === option.value} disabled={option.disabled}
        onClick={() => { onChange(option.value); close() }}>
        <span>{option.group && <small aria-hidden="true">{option.group}</small>}{option.label}</span>{value === option.value && <Check size={14} aria-hidden="true" />}
      </button>)}
    </div>}
  </div>
}
