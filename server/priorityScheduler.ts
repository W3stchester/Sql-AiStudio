import { performance } from 'node:perf_hooks'

/**
 * Priority tiers for server-side workloads.
 * Lower numeric value = higher execution priority.
 *
 * Hierarchy:
 *   CRITICAL (0): Live Query Scan, real-time Alert Notifications, Live Server Log Ingestion
 *   HIGH     (1): Scheduled & manual Backups, PDF/Report Export & Delivery
 *   NORMAL   (2): Ad-hoc Model Test Evaluation
 *   LOW      (3): Background CSV Model Training (higher priority than Batch Scan)
 *   BACKGROUND (4): Streaming Batch CSV Scan (lowest priority; yields to everything above)
 */
export const TaskPriority = {
  CRITICAL: 0,
  HIGH: 1,
  NORMAL: 2,
  LOW: 3,
  BACKGROUND: 4,
} as const

export type TaskPriority = (typeof TaskPriority)[keyof typeof TaskPriority]

const PRIORITY_NAMES: Record<TaskPriority, string> = {
  0: 'CRITICAL',
  1: 'HIGH',
  2: 'NORMAL',
  3: 'LOW',
  4: 'BACKGROUND',
}

export interface CheckpointOptions {
  sliceMs?: number
  lastYieldAt?: { value: number }
  onPause?: (preemptedBy: string) => void
  onResume?: () => void
  isAborted?: () => boolean
}

interface Waiter {
  priority: TaskPriority
  resolve: () => void
}

interface QueuedTask<T> {
  priority: TaskPriority
  seq: number
  label: string
  fn: () => Promise<T> | T
  resolve: (value: T) => void
  reject: (reason: unknown) => void
}

const yieldImmediate = (): Promise<void> => new Promise((resolve) => setImmediate(resolve))

/**
 * Cooperative preemptive priority scheduler for Node.js single-threaded workloads.
 *
 * - CRITICAL tasks execute immediately and preempt all lower tiers.
 * - HIGH / NORMAL tasks run in their own priority-ordered queue so long-running LOW/BACKGROUND
 *   workloads can NEVER starve backups, exports, or evaluations.
 * - LOW (Model Training) and BACKGROUND (Batch Scan) track active presence via `track()` (or `run()`)
 *   and call `checkpoint()` between short CPU slices (~8–10 ms), pausing cleanly whenever any
 *   higher-priority task is active or waiting, then resuming seamlessly.
 */
export class PriorityTaskScheduler {
  private activeCounts = new Map<TaskPriority, number>()
  private activeLabels = new Map<TaskPriority, string[]>()
  private waiters: Waiter[] = []
  private serializedQueue: QueuedTask<unknown>[] = []
  private serializedRunning = 0
  private seq = 0
  private readonly maxSerializedHigh: number

  constructor(options: { maxConcurrentHigh?: number } = {}) {
    this.maxSerializedHigh = Math.max(1, Math.trunc(options.maxConcurrentHigh ?? 2))
  }

  private addActive(priority: TaskPriority, label: string): void {
    this.activeCounts.set(priority, (this.activeCounts.get(priority) ?? 0) + 1)
    const list = this.activeLabels.get(priority) ?? []
    list.push(label)
    this.activeLabels.set(priority, list)
  }

  private removeActive(priority: TaskPriority, label: string): void {
    const next = Math.max(0, (this.activeCounts.get(priority) ?? 0) - 1)
    if (next === 0) {
      this.activeCounts.delete(priority)
      this.activeLabels.delete(priority)
    } else {
      this.activeCounts.set(priority, next)
      const list = this.activeLabels.get(priority)
      if (list) {
        const idx = list.indexOf(label)
        if (idx >= 0) list.splice(idx, 1)
      }
    }
    this.flushWaiters()
    this.pumpQueue()
  }

  hasHigherPriorityWork(myPriority: TaskPriority): boolean {
    for (const [prio, count] of this.activeCounts.entries()) {
      if (prio < myPriority && count > 0) return true
    }
    for (const item of this.serializedQueue) {
      if (item.priority < myPriority) return true
    }
    return false
  }

  highestBlockingLabel(myPriority: TaskPriority): string {
    let bestPrio = Infinity
    let bestLabel = 'higher-priority operation'
    for (const [prio, count] of this.activeCounts.entries()) {
      if (prio < myPriority && count > 0 && prio < bestPrio) {
        bestPrio = prio
        bestLabel = this.activeLabels.get(prio)?.[0] ?? bestLabel
      }
    }
    for (const item of this.serializedQueue) {
      if (item.priority < myPriority && item.priority < bestPrio) {
        bestPrio = item.priority
        bestLabel = item.label
      }
    }
    return bestLabel
  }

  private flushWaiters(): void {
    if (this.waiters.length === 0) return
    const remaining: Waiter[] = []
    for (const waiter of this.waiters) {
      if (!this.hasHigherPriorityWork(waiter.priority)) {
        waiter.resolve()
      } else {
        remaining.push(waiter)
      }
    }
    this.waiters = remaining
  }

  private waitUntilClear(myPriority: TaskPriority): Promise<void> {
    if (!this.hasHigherPriorityWork(myPriority)) return Promise.resolve()
    return new Promise<void>((resolve) => {
      this.waiters.push({ priority: myPriority, resolve })
    })
  }

  /**
   * Tracks a long-running cooperative background task (LOW or BACKGROUND) so it signals its
   * presence to lower tiers (e.g., Model Training preempting Batch Scan) without occupying
   * HIGH/NORMAL concurrency slots.
   */
  track<T>(priority: TaskPriority, label: string, fn: () => Promise<T> | T): Promise<T> {
    this.addActive(priority, label)
    return Promise.resolve()
      .then(() => fn())
      .finally(() => {
        this.removeActive(priority, label)
      })
  }

  /**
   * Executes a task under a given priority tier.
   * - CRITICAL tasks execute immediately and pause lower tiers.
   * - HIGH / NORMAL tasks run through a priority-ordered queue so higher tiers always run first.
   * - LOW / BACKGROUND tasks wait until no higher tier is active, then execute in their own
   *   cooperative lane (via `track`) so they never block HIGH/NORMAL slots.
   */
  run<T>(priority: TaskPriority, label: string, fn: () => Promise<T> | T): Promise<T> {
    if (priority === TaskPriority.CRITICAL) {
      return this.track(priority, label, fn)
    }

    if (priority >= TaskPriority.LOW) {
      return (async () => {
        while (this.hasHigherPriorityWork(priority)) {
          await this.waitUntilClear(priority)
          await yieldImmediate()
        }
        return this.track(priority, label, fn)
      })()
    }

    return new Promise<T>((resolve, reject) => {
      const task: QueuedTask<unknown> = {
        priority,
        seq: ++this.seq,
        label,
        fn,
        resolve: resolve as (v: unknown) => void,
        reject,
      }
      this.serializedQueue.push(task)
      this.serializedQueue.sort((a, b) => a.priority - b.priority || a.seq - b.seq)
      this.pumpQueue()
    })
  }

  private hasActiveHigherThan(priority: TaskPriority): boolean {
    for (const [prio, count] of this.activeCounts.entries()) {
      if (prio < priority && count > 0) return true
    }
    return false
  }

  private pumpQueue(): void {
    while (this.serializedRunning < this.maxSerializedHigh && this.serializedQueue.length > 0) {
      const peek = this.serializedQueue[0]
      if (this.hasActiveHigherThan(peek.priority)) {
        break
      }
      const next = this.serializedQueue.shift()!
      this.serializedRunning += 1
      this.addActive(next.priority, next.label)
      void Promise.resolve()
        .then(() => next.fn())
        .then(
          (value) => next.resolve(value),
          (err) => next.reject(err),
        )
        .finally(() => {
          this.serializedRunning = Math.max(0, this.serializedRunning - 1)
          this.removeActive(next.priority, next.label)
        })
    }
  }

  /**
   * Cooperative preemption checkpoint for long-running loops (model training, batch scoring).
   * Pauses cleanly while any higher-priority task is active or waiting, and yields to the
   * Node.js event loop whenever the CPU time slice expires so UI/HTTP stays responsive.
   */
  async checkpoint(myPriority: TaskPriority, options: CheckpointOptions = {}): Promise<void> {
    const sliceMs = options.sliceMs ?? 8
    const tracker = options.lastYieldAt

    if (this.hasHigherPriorityWork(myPriority)) {
      const blocker = this.highestBlockingLabel(myPriority)
      options.onPause?.(blocker)
      while (this.hasHigherPriorityWork(myPriority)) {
        if (options.isAborted?.()) break
        await this.waitUntilClear(myPriority)
        await yieldImmediate()
      }
      options.onResume?.()
      if (tracker) tracker.value = performance.now()
      return
    }

    if (!tracker) {
      await yieldImmediate()
      return
    }

    const now = performance.now()
    if (now - tracker.value >= sliceMs) {
      await yieldImmediate()
      tracker.value = performance.now()
    }
  }

  snapshot(): {
    active: Record<string, number>
    queued: number
    preemptingLow: boolean
    preemptingBackground: boolean
  } {
    const active: Record<string, number> = {}
    for (const [prio, count] of this.activeCounts.entries()) {
      active[PRIORITY_NAMES[prio]] = count
    }
    return {
      active,
      queued: this.serializedQueue.length,
      preemptingLow: this.hasHigherPriorityWork(TaskPriority.LOW),
      preemptingBackground: this.hasHigherPriorityWork(TaskPriority.BACKGROUND),
    }
  }
}

export const defaultScheduler = new PriorityTaskScheduler({ maxConcurrentHigh: 2 })
