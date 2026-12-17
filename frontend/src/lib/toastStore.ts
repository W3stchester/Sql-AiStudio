export type ToastTone = 'success' | 'error' | 'warning' | 'info'

export interface ToastInput {
  tone: ToastTone
  title: string
  description?: string
  durationMs?: number
  id?: string
}

export interface ToastItem {
  id: string
  tone: ToastTone
  title: string
  description?: string
  durationMs: number
  createdAt: number
}

const DEFAULT_DURATION: Record<ToastTone, number> = {
  success: 4500,
  info: 4000,
  warning: 6000,
  error: 8000,
}

export const MAX_TOASTS = 4
export const MAX_TOAST_DURATION_MS = 15_000

export class ToastManager {
  private items: ToastItem[] = []
  private listeners = new Set<() => void>()
  private counter = 0

  getSnapshot = (): ToastItem[] => this.items

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  private emit(): void {
    for (const listener of this.listeners) listener()
  }

  push(input: ToastInput): string {
    const id = input.id ?? `toast-${++this.counter}-${Date.now()}`
    const requested = input.durationMs ?? DEFAULT_DURATION[input.tone]
    const durationMs =
      requested > 0 ? Math.min(MAX_TOAST_DURATION_MS, Math.max(1500, requested)) : MAX_TOAST_DURATION_MS
    const next: ToastItem = {
      id,
      tone: input.tone,
      title: input.title,
      description: input.description,
      durationMs,
      createdAt: Date.now(),
    }

    // Replace identical id or collapse immediate duplicate title+description
    const filtered = this.items.filter(
      (item) => item.id !== id && !(item.tone === next.tone && item.title === next.title && item.description === next.description),
    )
    const combined = [...filtered, next]
    this.items = combined.length > MAX_TOASTS ? combined.slice(combined.length - MAX_TOASTS) : combined
    this.emit()
    return id
  }

  dismiss = (id: string): void => {
    const next = this.items.filter((item) => item.id !== id)
    if (next.length === this.items.length) return
    this.items = next
    this.emit()
  }

  clear(): void {
    if (!this.items.length) return
    this.items = []
    this.emit()
  }
}

export const toastStore = new ToastManager()

export const toast = {
  success(title: string, description?: string, durationMs?: number): string {
    return toastStore.push({ tone: 'success', title, description, durationMs })
  },
  error(title: string, description?: string, durationMs?: number): string {
    return toastStore.push({ tone: 'error', title, description, durationMs })
  },
  warning(title: string, description?: string, durationMs?: number): string {
    return toastStore.push({ tone: 'warning', title, description, durationMs })
  },
  info(title: string, description?: string, durationMs?: number): string {
    return toastStore.push({ tone: 'info', title, description, durationMs })
  },
  dismiss(id: string): void {
    toastStore.dismiss(id)
  },
  clear(): void {
    toastStore.clear()
  },
}
