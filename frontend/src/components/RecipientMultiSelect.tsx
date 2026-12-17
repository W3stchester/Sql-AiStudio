import { Check, ChevronDown, Loader2, SlidersHorizontal, Users } from 'lucide-react'
import { useId, useLayoutEffect, useRef, useState } from 'react'

export interface RecipientOption {
  id: string
  label: string
  sublabel?: string
}

export default function RecipientMultiSelect({
  label,
  options,
  selected,
  onChange,
  disabled = false,
  loading = false,
  caseInsensitive = false,
  variant = 'recipients',
}: {
  label: string
  options: readonly RecipientOption[]
  /** null means Select All (dynamically includes all configured items) */
  selected: string[] | null
  onChange: (next: string[] | null) => void
  disabled?: boolean
  loading?: boolean
  caseInsensitive?: boolean
  variant?: 'recipients' | 'sources'
}) {
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const listId = useId()

  const norm = (v: string) => (caseInsensitive ? v.trim().toLowerCase() : v.trim())
  const selectedSet = selected === null ? null : new Set(selected.map(norm))
  const isAllMode = selected === null
  const activeCount = selectedSet === null ? options.length : options.filter((o) => selectedSet.has(norm(o.id))).length
  const effectivelyDisabled = disabled || options.length <= 1

  const summaryText =
    options.length === 0
      ? variant === 'sources'
        ? 'Sources'
        : 'Recipients'
      : isAllMode || options.length === 1
        ? `All (${options.length})`
        : activeCount === 0
          ? '0 selected'
          : `${activeCount} of ${options.length}`

  useLayoutEffect(() => {
    const panel = list.current
    const anchor = trigger.current
    if (open && effectivelyDisabled) {
      setOpen(false)
      return
    }
    if (!open || effectivelyDisabled || !panel || !anchor) return
    panel.showPopover?.()
    const position = () => {
      const edge = 12
      const gap = 5
      const viewportWidth = document.documentElement.clientWidth
      const viewportHeight = window.innerHeight
      const bounds = anchor.getBoundingClientRect()
      const width = Math.min(viewportWidth - 2 * edge, Math.max(bounds.width, 236))
      const below = Math.max(0, viewportHeight - edge - bounds.bottom - gap)
      const above = Math.max(0, bounds.top - gap - edge)
      panel.style.width = width + 'px'
      const desired = Math.min(280, Math.floor(viewportHeight * 0.47), panel.scrollHeight + 2)
      const flip = below < desired && above > below
      const height = Math.min(desired, flip ? above : below)
      const left = Math.max(edge, Math.min(viewportWidth - edge - width, bounds.right - width))
      panel.style.left = left + 'px'
      panel.style.top = (flip ? bounds.top - gap - height : bounds.bottom + gap) + 'px'
      panel.style.maxHeight = height + 'px'
    }
    position()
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
  }, [open, effectivelyDisabled, options.length])

  function handleSelectAll() {
    if (isAllMode) {
      onChange([])
    } else {
      onChange(null)
    }
  }

  function toggleOne(optionId: string) {
    const key = norm(optionId)
    if (selected === null) {
      onChange(options.filter((o) => norm(o.id) !== key).map((o) => o.id))
      return
    }
    const exists = selected.some((id) => norm(id) === key)
    if (exists) {
      onChange(selected.filter((id) => norm(id) !== key))
    } else {
      onChange([...selected, optionId])
    }
  }

  return (
    <div
      className="recipient-multi-select"
      ref={root}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(event) => {
        if (event.key === 'Escape' && open) {
          event.preventDefault()
          event.stopPropagation()
          setOpen(false)
          trigger.current?.focus({ preventScroll: true })
        }
      }}
    >
      <button
        ref={trigger}
        type="button"
        className="recipient-select-trigger"
        aria-label={`${label}: ${summaryText}`}
        aria-haspopup="menu"
        aria-expanded={open && !effectivelyDisabled}
        aria-controls={open && !effectivelyDisabled ? listId : undefined}
        data-empty={!effectivelyDisabled && options.length > 1 && activeCount === 0}
        data-loading={loading}
        aria-busy={loading}
        disabled={effectivelyDisabled}
        onClick={(e) => {
          e.stopPropagation()
          if (!effectivelyDisabled) setOpen((prev) => !prev)
        }}
      >
        {loading ? (
          <Loader2 size={13} className="spin-icon" aria-hidden="true" />
        ) : variant === 'sources' ? (
          <SlidersHorizontal size={13} aria-hidden="true" />
        ) : (
          <Users size={13} aria-hidden="true" />
        )}
        <span>{summaryText}</span>
        <ChevronDown size={13} aria-hidden="true" />
      </button>

      {open && !effectivelyDisabled && (
        <div
          ref={list}
          popover="manual"
          className="choice-list recipient-multi-list"
          id={listId}
          role="menu"
          aria-label={label}
        >
          <button
            type="button"
            role="menuitemcheckbox"
            aria-checked={isAllMode}
            className="recipient-multi-item recipient-multi-all"
            data-selected={isAllMode}
            onClick={handleSelectAll}
          >
            <span className="export-check" aria-hidden="true">
              {isAllMode && <Check size={11} strokeWidth={2.8} />}
            </span>
            <span className="recipient-multi-copy">
              <strong>Select All</strong>
              <small>
                {variant === 'sources'
                  ? 'Includes Query Scan & all monitored logs'
                  : 'Includes all current & future recipients'}
              </small>
            </span>
          </button>

          <div className="recipient-multi-divider" role="separator" />

          {options.map((option) => {
            const checked = selectedSet === null || selectedSet.has(norm(option.id))
            return (
              <button
                type="button"
                key={option.id}
                role="menuitemcheckbox"
                aria-checked={checked}
                className="recipient-multi-item"
                data-selected={checked}
                onClick={() => toggleOne(option.id)}
              >
                <span className="export-check" aria-hidden="true">
                  {checked && <Check size={11} strokeWidth={2.8} />}
                </span>
                <span className="recipient-multi-copy">
                  <strong>{option.label}</strong>
                  {option.sublabel && <small className="mono">{option.sublabel}</small>}
                </span>
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
