import { useState } from 'react'
import { Loader2 } from 'lucide-react'
import { applyTransfer, isAdminAuthError, prepareTransfer, type Priority, type Resolution, type Transfer } from '../lib/storage'
import type { StorageMode } from '../lib/modelLab'
import { toast } from '../lib/toastStore'
import AdminAccess from './AdminAccess'
import ChoiceMenu from './ChoiceMenu'
import Dialog from './Dialog'

export default function StoragePreferences({
  mode,
  available,
  disabled,
  switched,
}: {
  mode: StorageMode
  available: boolean
  disabled: boolean
  switched: (mode: StorageMode) => void
}) {
  const [transfer, setTransfer] = useState<Transfer>()
  const [priorityStep, setPriorityStep] = useState(false)
  const [busy, setBusy] = useState(false)
  const [resolvingKey, setResolvingKey] = useState<string | null>(null)
  const [needsAdmin, setNeedsAdmin] = useState(false)
  const [requested, setRequested] = useState<StorageMode>(mode)

  function finish(next: StorageMode) {
    switched(next)
    setTransfer(undefined)
    setPriorityStep(false)
    setNeedsAdmin(false)
    toast.success('Storage location updated', next === 'browser' ? 'Now storing history privately in this browser.' : 'Now storing history in the server database.')
  }

  async function choose(next: StorageMode) {
    if (mode === next || busy) return
    setRequested(next)
    setNeedsAdmin(false)
    setBusy(true)
    try {
      const pending = await prepareTransfer(next)
      if (pending.conflicts) setTransfer(pending)
      else {
        await applyTransfer(pending, 'merge', next)
        finish(next)
      }
    } catch (failure) {
      const msg = failure instanceof Error ? failure.message : 'Could not switch storage.'
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error('Storage switch failed', msg)
    } finally {
      setBusy(false)
    }
  }

  async function resolve(resolution: Resolution, priority: Priority) {
    if (busy || !transfer) return
    setBusy(true)
    setResolvingKey(`${resolution}:${priority}`)
    try {
      await applyTransfer(transfer, resolution, priority)
      finish(transfer.target)
    } catch (failure) {
      const msg = failure instanceof Error ? failure.message : 'Could not switch storage.'
      setTransfer(undefined)
      setPriorityStep(false)
      if (isAdminAuthError(msg)) setNeedsAdmin(true)
      toast.error('Conflict resolution failed', msg)
    } finally {
      setBusy(false)
      setResolvingKey(null)
    }
  }

  return (
    <>
      <div className="pref-row">
        <div>
          <strong>Storage location</strong>
          <p>
            {available
              ? 'Stores events, model trainings and test results.'
              : 'This deployment stores private history in the browser. A running SQL-Sniffer server can use a persistent database.'}
          </p>
        </div>
        <ChoiceMenu
          label="Storage location"
          value={mode}
          loading={busy}
          onChange={(next) => {
            void choose(next)
          }}
          disabled={disabled || busy || !!transfer}
          options={[
            { value: 'browser', label: 'This browser' },
            { value: 'server', label: 'Server database', disabled: !available },
          ]}
        />
      </div>
      {busy && <p role="status" className="lab-note">Checking and transferring stored data…</p>}
      {needsAdmin && <AdminAccess onConnect={() => { void choose(requested) }} />}
      {transfer && (
        <Dialog
          title={priorityStep ? 'Choose which data wins conflicts' : 'Resolve storage conflicts'}
          close={() => {
            if (!busy) {
              setTransfer(undefined)
              setPriorityStep(false)
            }
          }}
        >
          <div className="dialog-body">
            <p>
              {priorityStep
                ? 'Matching records keep the version you choose below. Records unique to either side are kept.'
                : `Browser and server contain ${transfer.conflicts} conflicting ${transfer.conflicts === 1 ? 'item' : 'items'}. Your choice updates the destination; the source stays intact.`}
            </p>
            <div className="dialog-actions">
              {priorityStep ? (
                <>
                  <button type="button" className="secondary-button" disabled={busy} onClick={() => void resolve('merge', 'browser')}>
                    {resolvingKey === 'merge:browser' && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    Prefer browser data
                  </button>
                  <button type="button" className="primary-button" disabled={busy} onClick={() => void resolve('merge', 'server')}>
                    {resolvingKey === 'merge:server' && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    Prefer database data
                  </button>
                </>
              ) : (
                <>
                  <button type="button" className="secondary-button" disabled={busy} onClick={() => void resolve('browser', 'browser')}>
                    {resolvingKey === 'browser:browser' && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    Use browser data
                  </button>
                  <button type="button" className="secondary-button" disabled={busy} onClick={() => void resolve('server', 'server')}>
                    {resolvingKey === 'server:server' && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                    Use database data
                  </button>
                  <button type="button" className="primary-button" disabled={busy} onClick={() => setPriorityStep(true)}>
                    Merge
                  </button>
                </>
              )}
            </div>
          </div>
        </Dialog>
      )}
    </>
  )
}
