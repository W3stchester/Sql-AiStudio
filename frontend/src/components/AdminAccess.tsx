import { useState } from 'react'
import { KeyRound, Loader2 } from 'lucide-react'
import { claimSuperadmin } from '../lib/auth'
import { toast } from '../lib/toastStore'

export default function AdminAccess({ onConnect }: { onConnect: () => void }) {
  const [token, setToken] = useState('')
  const [busy, setBusy] = useState(false)

  return (
    <div className="admin-banner" role="region" aria-label="Superadmin elevation">
      <div className="admin-banner-head">
        <KeyRound size={15} aria-hidden="true" />
        <span>Superadmin privileges required for this action</span>
      </div>
      <form
        className="admin-access"
        onSubmit={async (event) => {
          event.preventDefault()
          const trimmed = token.trim()
          if (!trimmed || busy) return
          setBusy(true)
          try {
            await claimSuperadmin(trimmed)
            setToken('')
            toast.success('Superadmin activated', 'Retrying with Superadmin privileges.')
            onConnect()
          } catch (err) {
            toast.error('Invalid Superadmin token', err instanceof Error ? err.message : 'Verification failed.')
          } finally {
            setBusy(false)
          }
        }}
      >
        <label className="form-field">
          <span>Superadmin token</span>
          <input
            type="password"
            value={token}
            onChange={(event) => setToken(event.target.value)}
            placeholder="Paste sqsa_… Superadmin token"
            required
            autoComplete="off"
          />
        </label>
        <button type="submit" className="primary-button" disabled={busy || !token.trim()}>
          {busy && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
          {busy ? 'Verifying…' : 'Activate'}
        </button>
      </form>
    </div>
  )
}
