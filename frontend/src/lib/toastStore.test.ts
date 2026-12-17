import test from 'node:test'
import assert from 'node:assert/strict'
import { ToastManager } from './toastStore.ts'

test('ToastManager pushes, deduplicates, caps queue length, and dismisses cleanly', () => {
  const manager = new ToastManager()
  let notifications = 0
  const unsubscribe = manager.subscribe(() => {
    notifications += 1
  })

  const id1 = manager.push({ tone: 'error', title: 'Permission denied', description: '403 Forbidden' })
  assert.equal(manager.getSnapshot().length, 1)
  assert.equal(manager.getSnapshot()[0].id, id1)
  assert.equal(notifications, 1)

  // Identical tone/title/description replaces instead of stacking duplicates
  manager.push({ tone: 'error', title: 'Permission denied', description: '403 Forbidden' })
  assert.equal(manager.getSnapshot().length, 1)

  // Queue caps at 4 visible items, keeping newest, and clamps duration <= 15s
  manager.push({ tone: 'success', title: 'Saved email', durationMs: 60_000 })
  manager.push({ tone: 'info', title: 'Refreshing' })
  manager.push({ tone: 'warning', title: 'Cooldown active', durationMs: 0 })
  manager.push({ tone: 'success', title: 'Saved Telegram' })
  assert.equal(manager.getSnapshot().length, 4)
  assert.equal(manager.getSnapshot()[0].durationMs, 15_000)
  assert.equal(manager.getSnapshot()[2].durationMs, 15_000)
  assert.equal(manager.getSnapshot()[3].title, 'Saved Telegram')

  const targetId = manager.getSnapshot()[0].id
  manager.dismiss(targetId)
  assert.equal(manager.getSnapshot().length, 3)

  manager.clear()
  assert.equal(manager.getSnapshot().length, 0)
  unsubscribe()
})
