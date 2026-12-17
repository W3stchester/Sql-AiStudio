import { useEffect, useState, type FormEvent } from 'react'
import {
  Check,
  Copy,
  KeyRound,
  Loader2,
  Lock,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Trash2,
  UserPlus,
  Users,
} from 'lucide-react'
import {
  changeOwnPassword,
  claimSuperadmin,
  createUser,
  deleteUser,
  listUsers,
  resetUserPassword,
  rotateSuperadminToken,
  stepDownSuperadmin,
  type AuthUser,
} from '../lib/auth'
import { absoluteTime } from '../lib/format'
import { toast } from '../lib/toastStore'
import Dialog from './Dialog'
import { UserTableSkeletonRows } from './Skeleton'

interface UserManagementProps {
  currentUser: AuthUser
  hasSuperadmin: boolean
  onAuthChange: (user: AuthUser, hasSuperadmin: boolean) => void
}

export default function UserManagement({ currentUser, hasSuperadmin, onAuthChange }: UserManagementProps) {
  const isSuperadmin = currentUser.isSuperadmin

  // Superadmin elevation (for viewers)
  const [claimToken, setClaimToken] = useState('')
  const [claiming, setClaiming] = useState(false)

  // Superadmin controls
  const [steppingDown, setSteppingDown] = useState(false)
  const [rotating, setRotating] = useState(false)
  const [confirmRotate, setConfirmRotate] = useState(false)
  const [rotatedToken, setRotatedToken] = useState<string | null>(null)
  const [copiedToken, setCopiedToken] = useState(false)

  // Change own password
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [changingPassword, setChangingPassword] = useState(false)

  // User CRUD (Superadmin only)
  const [users, setUsers] = useState<AuthUser[]>([])
  const [loadingUsers, setLoadingUsers] = useState(false)
  const [newUsername, setNewUsername] = useState('')
  const [newUserPassword, setNewUserPassword] = useState('')
  const [creatingUser, setCreatingUser] = useState(false)
  const [deletingUserId, setDeletingUserId] = useState<string | null>(null)
  const [pendingDeleteUser, setPendingDeleteUser] = useState<AuthUser | null>(null)
  const [resetTarget, setResetTarget] = useState<AuthUser | null>(null)
  const [resetPasswordValue, setResetPasswordValue] = useState('')
  const [resettingPassword, setResettingPassword] = useState(false)

  useEffect(() => {
    if (!isSuperadmin) {
      setUsers([])
      return
    }
    let active = true
    setLoadingUsers(true)
    void listUsers()
      .then((res) => {
        if (active) setUsers(res.users)
      })
      .catch((err) => {
        if (active) toast.error('Could not load users', err instanceof Error ? err.message : 'Failed to fetch accounts.')
      })
      .finally(() => {
        if (active) setLoadingUsers(false)
      })
    return () => {
      active = false
    }
  }, [isSuperadmin])

  async function handleClaim(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (claiming || !claimToken.trim()) return
    setClaiming(true)
    try {
      const res = await claimSuperadmin(claimToken.trim())
      setClaimToken('')
      onAuthChange(res.user, res.has_superadmin)
      toast.success('Superadmin activated', 'Full administrative controls are now unlocked for your account.')
    } catch (err) {
      toast.error('Superadmin activation failed', err instanceof Error ? err.message : 'Invalid Superadmin token.')
    } finally {
      setClaiming(false)
    }
  }

  async function handleStepDown() {
    if (steppingDown) return
    setSteppingDown(true)
    try {
      const res = await stepDownSuperadmin()
      onAuthChange(res.user, res.has_superadmin)
      toast.info('Stepped down from Superadmin', 'Your account is now in read-only Viewer mode.')
    } catch (err) {
      toast.error('Could not step down', err instanceof Error ? err.message : 'Operation failed.')
    } finally {
      setSteppingDown(false)
    }
  }

  async function handleRotateToken() {
    if (rotating) return
    setRotating(true)
    try {
      const res = await rotateSuperadminToken()
      setConfirmRotate(false)
      setRotatedToken(res.superadmin_token)
      if (res.user) {
        onAuthChange(res.user, false)
      }
      toast.success('Superadmin token rotated', 'The previous token was burned and Superadmin privileges were revoked.')
    } catch (err) {
      toast.error('Token rotation failed', err instanceof Error ? err.message : 'Could not rotate Superadmin token.')
    } finally {
      setRotating(false)
    }
  }

  async function handleCopyRotatedToken() {
    if (!rotatedToken) return
    try {
      await navigator.clipboard.writeText(rotatedToken)
      setCopiedToken(true)
      window.setTimeout(() => setCopiedToken(false), 2200)
    } catch {
      // ignore clipboard errors
    }
  }

  async function handleChangeOwnPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (changingPassword) return
    if (newPassword !== confirmPassword) {
      toast.error('Passwords do not match', 'Confirm your new password identically.')
      return
    }
    setChangingPassword(true)
    try {
      const res = await changeOwnPassword(currentPassword, newPassword)
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      onAuthChange(res.user, hasSuperadmin)
      toast.success('Password updated', 'Your password was changed and other active sessions were signed out.')
    } catch (err) {
      toast.error('Password change failed', err instanceof Error ? err.message : 'Could not update password.')
    } finally {
      setChangingPassword(false)
    }
  }

  async function handleCreateUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (creatingUser) return
    setCreatingUser(true)
    try {
      const res = await createUser(newUsername.trim(), newUserPassword)
      setUsers(res.users)
      setNewUsername('')
      setNewUserPassword('')
      toast.success('User created', `Account "${res.user.username}" was created with read-only Viewer access.`)
    } catch (err) {
      toast.error('Could not create user', err instanceof Error ? err.message : 'User creation failed.')
    } finally {
      setCreatingUser(false)
    }
  }

  async function handleDeleteUser(user: AuthUser) {
    if (deletingUserId) return
    setDeletingUserId(user.id)
    try {
      const res = await deleteUser(user.id)
      setUsers(res.users)
      setPendingDeleteUser(null)
      toast.success('User removed', `Account "${res.username}" was deleted.`)
    } catch (err) {
      toast.error('Could not delete user', err instanceof Error ? err.message : 'Delete failed.')
    } finally {
      setDeletingUserId(null)
    }
  }

  async function handleResetPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!resetTarget || resettingPassword) return
    setResettingPassword(true)
    try {
      await resetUserPassword(resetTarget.id, resetPasswordValue)
      toast.success('Password reset', `Updated password for "${resetTarget.username}" and revoked their sessions.`)
      setResetTarget(null)
      setResetPasswordValue('')
    } catch (err) {
      toast.error('Password reset failed', err instanceof Error ? err.message : 'Could not reset password.')
    } finally {
      setResettingPassword(false)
    }
  }

  return (
    <div className="security-sections">
      <section className="panel extra-panel" aria-labelledby="account-security-title">
        <div className="section-head">
          <div>
            <h2 id="account-security-title">Account &amp; Access Control</h2>
            <p>
              Signed in as <strong>{currentUser.username}</strong> -{' '}
              {isSuperadmin
                ? 'Full Superadmin permissions'
                : 'Viewer access (Query Scan & local browser downloads only)'}
            </p>
          </div>
          <span className={'role-badge ' + (isSuperadmin ? 'role-badge-superadmin' : 'role-badge-viewer')}>
            {isSuperadmin ? <ShieldCheck size={13} aria-hidden="true" /> : <Lock size={13} aria-hidden="true" />}
            {isSuperadmin ? 'Superadmin' : 'Viewer'}
          </span>
        </div>

        <div className="lab-grid">
          {isSuperadmin ? (
            <div className="channel-card">
              <div className="channel-card-head">
                <div className="channel-title-group">
                  <span className="channel-icon-box" data-enabled={true}>
                    <KeyRound size={16} aria-hidden="true" />
                  </span>
                  <div>
                    <h3>Superadmin privilege</h3>
                    <p className="channel-meta">Strictly one Superadmin account at a time</p>
                  </div>
                </div>
              </div>
              <div className="channel-card-body">
                <p className="lab-note">
                  Your account currently holds the sole Superadmin role. You can step down to Viewer mode or burn and
                  rotate the Superadmin token to revoke elevation immediately.
                </p>
              </div>
              <div className="channel-card-foot">
                <button
                  type="button"
                  className="secondary-button"
                  disabled={steppingDown || rotating}
                  onClick={() => void handleStepDown()}
                >
                  {steppingDown ? (
                    <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                  ) : (
                    <ShieldOff size={14} aria-hidden="true" />
                  )}
                  {steppingDown ? 'Stepping down…' : 'Step down to Viewer'}
                </button>
                <button
                  type="button"
                  className="danger-button"
                  disabled={steppingDown || rotating}
                  onClick={() => setConfirmRotate(true)}
                >
                  <RefreshCw size={14} aria-hidden="true" />
                  Burn &amp; rotate token
                </button>
              </div>
            </div>
          ) : (
            <form className="channel-card" onSubmit={(e) => void handleClaim(e)}>
              <div className="channel-card-head">
                <div className="channel-title-group">
                  <span className="channel-icon-box" data-enabled={false}>
                    <KeyRound size={16} aria-hidden="true" />
                  </span>
                  <div>
                    <h3>Superadmin privilege</h3>
                    <p className="channel-meta">Strictly one Superadmin account at a time</p>
                  </div>
                </div>
              </div>
              <div className="channel-card-body">
                <p className="lab-note">
                  {hasSuperadmin
                    ? 'Another account currently holds Superadmin access. Ask them to step down or run "sudo sqlsniffer token rotate" on the server before claiming.'
                    : 'Enter the server Superadmin token to unlock settings, log sources, alerts, backups, and user management.'}
                </p>
                <label className="form-field">
                  <span>Superadmin token</span>
                  <input
                    type="password"
                    value={claimToken}
                    onChange={(e) => setClaimToken(e.target.value)}
                    placeholder="Paste sqsa_… token"
                    autoComplete="off"
                    required
                  />
                </label>
              </div>
              <div className="channel-card-foot">
                <button type="submit" className="primary-button" disabled={claiming || !claimToken.trim()}>
                  {claiming ? (
                    <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                  ) : (
                    <ShieldCheck size={14} aria-hidden="true" />
                  )}
                  {claiming ? 'Verifying…' : 'Activate Superadmin'}
                </button>
              </div>
            </form>
          )}

          <form className="channel-card" onSubmit={(e) => void handleChangeOwnPassword(e)}>
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="channel-icon-box">
                  <Lock size={16} aria-hidden="true" />
                </span>
                <div>
                  <h3>Change your password</h3>
                  <p className="channel-meta">Revokes all other active sessions for this account</p>
                </div>
              </div>
            </div>
            <div className="channel-card-body">
              <label className="form-field">
                <span>Current password</span>
                <input
                  type="password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </label>
              <div className="field-row">
                <label className="form-field">
                  <span>New password</span>
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="At least 8 characters"
                    autoComplete="new-password"
                    minLength={8}
                    maxLength={128}
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Confirm new password</span>
                  <input
                    type="password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Repeat new password"
                    autoComplete="new-password"
                    minLength={8}
                    maxLength={128}
                    required
                  />
                </label>
              </div>
            </div>
            <div className="channel-card-foot">
              <button
                type="submit"
                className="primary-button"
                disabled={changingPassword || !currentPassword || newPassword.length < 8 || !confirmPassword}
              >
                {changingPassword && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                {changingPassword ? 'Updating…' : 'Update password'}
              </button>
            </div>
          </form>
        </div>
      </section>

      {isSuperadmin && (
        <section className="panel extra-panel" aria-labelledby="users-management-title">
          <div className="section-head">
            <div>
              <h2 id="users-management-title">User Accounts</h2>
              <p>Create read-only Viewer accounts. Viewers can run Query Scan and download browser reports only.</p>
            </div>
            <Users size={17} />
          </div>

          <form className="user-create-row" onSubmit={(e) => void handleCreateUser(e)}>
            <label className="form-field">
              <span>New username</span>
              <input
                type="text"
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                placeholder="e.g. analyst1"
                minLength={3}
                maxLength={32}
                required
              />
            </label>
            <label className="form-field">
              <span>Initial password</span>
              <input
                type="password"
                value={newUserPassword}
                onChange={(e) => setNewUserPassword(e.target.value)}
                placeholder="At least 8 characters"
                minLength={8}
                maxLength={128}
                autoComplete="new-password"
                required
              />
            </label>
            <button
              type="submit"
              className="primary-button user-create-btn"
              disabled={creatingUser || newUsername.trim().length < 3 || newUserPassword.length < 8}
            >
              {creatingUser ? (
                <Loader2 size={14} className="spin-icon" aria-hidden="true" />
              ) : (
                <UserPlus size={14} aria-hidden="true" />
              )}
              {creatingUser ? 'Adding…' : 'Add user'}
            </button>
          </form>

          <div className="table-wrap user-table-wrap">
            <table className="event-table user-table">
              <thead>
                <tr>
                  <th scope="col">Username</th>
                  <th scope="col">Role</th>
                  <th scope="col">Created</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {loadingUsers && users.length === 0 ? (
                  <UserTableSkeletonRows rows={3} />
                ) : (
                  users.map((u) => (
                    <tr key={u.id}>
                      <td data-label="Username">
                        <div className="user-name-cell">
                          <strong>{u.username}</strong>
                          {u.id === currentUser.id && <span className="user-you-tag">You</span>}
                        </div>
                      </td>
                      <td data-label="Role">
                        <span className={'role-badge ' + (u.isSuperadmin ? 'role-badge-superadmin' : 'role-badge-viewer')}>
                          {u.isSuperadmin ? 'Superadmin' : 'Viewer'}
                        </span>
                      </td>
                      <td data-label="Created">{absoluteTime(u.createdAt)}</td>
                      <td data-label="Actions">
                        <div className="user-row-actions">
                          <button
                            type="button"
                            className="secondary-button"
                            onClick={() => {
                              setResetTarget(u)
                              setResetPasswordValue('')
                            }}
                          >
                            Reset password
                          </button>
                          <button
                            type="button"
                            className="danger-button"
                            disabled={u.isSuperadmin || users.length <= 1 || deletingUserId === u.id}
                            title={u.isSuperadmin ? 'Active Superadmin cannot be deleted' : 'Delete user'}
                            onClick={() => setPendingDeleteUser(u)}
                          >
                            {deletingUserId === u.id ? (
                              <Loader2 size={13} className="spin-icon" aria-hidden="true" />
                            ) : (
                              <Trash2 size={13} aria-hidden="true" />
                            )}
                            Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {confirmRotate && (
        <Dialog title="Burn and rotate Superadmin token?" close={() => !rotating && setConfirmRotate(false)}>
          <div className="dialog-body">
            <p>
              This immediately invalidates the current Superadmin token, revokes your current Superadmin elevation (you
              will drop to Viewer mode), and generates a new token shown only once.
            </p>
            <div className="dialog-actions">
              <button type="button" className="secondary-button" disabled={rotating} onClick={() => setConfirmRotate(false)}>
                Cancel
              </button>
              <button type="button" className="danger-button" disabled={rotating} onClick={() => void handleRotateToken()}>
                {rotating ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <RefreshCw size={14} aria-hidden="true" />}
                {rotating ? 'Rotating…' : 'Burn & generate new token'}
              </button>
            </div>
          </div>
        </Dialog>
      )}

      {rotatedToken && (
        <Dialog title="New Superadmin token (shown once)" className="token-dialog" close={() => setRotatedToken(null)}>
          <div className="dialog-body">
            <p>
              Copy and store this new Superadmin token immediately. It will not be shown again, and you are now in
              Viewer mode until someone claims Superadmin with this token.
            </p>
            <div className="auth-token-box">
              <code>{rotatedToken}</code>
              <button type="button" className="secondary-button" onClick={() => void handleCopyRotatedToken()}>
                {copiedToken ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                {copiedToken ? 'Copied' : 'Copy'}
              </button>
            </div>
            <div className="dialog-actions">
              <button type="button" className="primary-button" onClick={() => setRotatedToken(null)}>
                I have saved this token
              </button>
            </div>
          </div>
        </Dialog>
      )}

      {resetTarget && (
        <Dialog title={`Reset password for ${resetTarget.username}`} close={() => !resettingPassword && setResetTarget(null)}>
          <form className="dialog-body" onSubmit={(e) => void handleResetPassword(e)}>
            <p>Set a new password for this account. Any active sessions for this user will be signed out.</p>
            <label className="form-field">
              <span>New password</span>
              <input
                type="password"
                value={resetPasswordValue}
                onChange={(e) => setResetPasswordValue(e.target.value)}
                placeholder="At least 8 characters"
                minLength={8}
                maxLength={128}
                autoComplete="new-password"
                autoFocus
                required
              />
            </label>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={resettingPassword}
                onClick={() => setResetTarget(null)}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="primary-button"
                disabled={resettingPassword || resetPasswordValue.length < 8}
              >
                {resettingPassword && <Loader2 size={14} className="spin-icon" aria-hidden="true" />}
                {resettingPassword ? 'Saving…' : 'Save new password'}
              </button>
            </div>
          </form>
        </Dialog>
      )}
      {pendingDeleteUser && (
        <Dialog
          title={`Delete user "${pendingDeleteUser.username}"?`}
          close={() => !deletingUserId && setPendingDeleteUser(null)}
        >
          <div className="dialog-body">
            <p>
              This permanently deletes the account <strong>{pendingDeleteUser.username}</strong> and signs out any
              active sessions immediately. This action cannot be undone.
            </p>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={!!deletingUserId}
                onClick={() => setPendingDeleteUser(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={!!deletingUserId}
                onClick={() => void handleDeleteUser(pendingDeleteUser)}
              >
                {deletingUserId === pendingDeleteUser.id ? (
                  <Loader2 size={14} className="spin-icon" aria-hidden="true" />
                ) : (
                  <Trash2 size={14} aria-hidden="true" />
                )}
                {deletingUserId === pendingDeleteUser.id ? 'Deleting…' : 'Delete user'}
              </button>
            </div>
          </div>
        </Dialog>
      )}
    </div>
  )
}
