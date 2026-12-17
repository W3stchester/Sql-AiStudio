import { X } from 'lucide-react'
import { useEffect, useRef, type MouseEvent, type PointerEvent, type ReactNode } from 'react'

export default function Dialog({
  title,
  close,
  actions,
  className,
  children,
}: {
  title: string
  close: () => void
  actions?: ReactNode
  className?: string
  children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const pressedBackdrop = useRef(false)

  useEffect(() => {
    const dialog = ref.current
    dialog?.showModal()
    return () => {
      dialog?.close()
    }
  }, [])

  function isOutsideBox(clientX: number, clientY: number): boolean {
    const dialog = ref.current
    if (!dialog) return false
    const rect = dialog.getBoundingClientRect()
    return clientX < rect.left || clientX > rect.right || clientY < rect.top || clientY > rect.bottom
  }

  function onPointerDown(event: PointerEvent<HTMLDialogElement>) {
    pressedBackdrop.current = event.target === ref.current && isOutsideBox(event.clientX, event.clientY)
  }

  function onClick(event: MouseEvent<HTMLDialogElement>) {
    if (pressedBackdrop.current && event.target === ref.current && isOutsideBox(event.clientX, event.clientY)) {
      close()
    }
    pressedBackdrop.current = false
  }

  return (
    <dialog
      ref={ref}
      className={className ? 'dialog ' + className : 'dialog'}
      aria-label={title}
      onPointerDown={onPointerDown}
      onClick={onClick}
      onCancel={(event) => {
        event.preventDefault()
        close()
      }}
    >
      <div className="dialog-head">
        <h2>{title}</h2>
        <div className="section-actions">
          {actions}
          <button type="button" className="icon-button" onClick={close} aria-label="Close dialog">
            <X size={19} />
          </button>
        </div>
      </div>
      {children}
    </dialog>
  )
}
