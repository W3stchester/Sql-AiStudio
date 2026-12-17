import { useState, type FormEvent } from 'react'
import { Check, Copy, Eye, EyeOff, KeyRound, Loader2, Lock, Shield, ShieldCheck, UserPlus } from 'lucide-react'
import { bootstrapAuth, claimSuperadmin, loginAuth, type AuthUser } from '../lib/auth'

interface AuthGateProps {
  initialized: boolean
  onAuthenticated: (user: AuthUser, hasSuperadmin: boolean) => void
}

export default function AuthGate({ initialized, onAuthenticated }: AuthGateProps) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  // One-time Superadmin token reveal state after first-run setup
  const [bootstrapResult, setBootstrapResult] = useState<{
    user: AuthUser
    superadminToken: string
  } | null>(null)
  const [copied, setCopied] = useState(false)
  const [confirmedSaved, setConfirmedSaved] = useState(false)
  const [claimingNow, setClaimingNow] = useState(false)

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    setError('')

    const cleanUser = username.trim()
    if (!cleanUser) {
      setError('Enter a username.')
      return
    }
    if (!initialized && password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }
    if (!initialized && password.length < 8) {
      setError('Password must be at least 8 characters long.')
      return
    }

    setBusy(true)
    try {
      if (!initialized) {
        const res = await bootstrapAuth(cleanUser, password)
        setBootstrapResult({ user: res.user, superadminToken: res.superadmin_token })
      } else {
        const res = await loginAuth(cleanUser, password)
        onAuthenticated(res.user, res.has_superadmin)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.')
    } finally {
      setBusy(false)
    }
  }

  async function handleCopyToken() {
    if (!bootstrapResult) return
    try {
      await navigator.clipboard.writeText(bootstrapResult.superadminToken)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2200)
    } catch {
      // Clipboard API may be unavailable in non-focused frames
    }
  }

  async function handleEnterAsSuperadmin() {
    if (!bootstrapResult || claimingNow) return
    setClaimingNow(true)
    setError('')
    try {
      const res = await claimSuperadmin(bootstrapResult.superadminToken)
      onAuthenticated(res.user, res.has_superadmin)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not activate Superadmin role.')
    } finally {
      setClaimingNow(false)
    }
  }

  function handleEnterAsViewer() {
    if (!bootstrapResult) return
    onAuthenticated(bootstrapResult.user, false)
  }

  return (
    <div className="auth-shell">
      <div className={'auth-card panel' + (bootstrapResult ? ' auth-card-wide' : '')}>
        <div className="auth-brand">
          <span className="brand-mark auth-brand-mark">
            <Shield size={20} strokeWidth={2.4} />
          </span>
          <div>
            <h1>
              SQL<span className="brand-name-accent">-Sniffer</span>
            </h1>
            <p className="auth-subtitle">
              {bootstrapResult
                ? 'Save your one-time Superadmin token'
                : initialized
                  ? 'Sign in to access the intrusion detection console'
                  : 'First-run setup — create the initial account'}
            </p>
          </div>
        </div>

        {bootstrapResult ? (
          <div className="auth-token-reveal">
            <div className="auth-notice auth-notice-warn" role="status">
              <KeyRound size={16} aria-hidden="true" />
              <div>
                <strong>Shown once only — store this token safely</strong>
                <p>
                  Only one user can hold Superadmin privileges at a time. Entering this token elevates your account to
                  full administrative access; standard users can only run Query Scan and download browser reports.
                </p>
              </div>
            </div>

            <div className="auth-token-box">
              <code data-testid="bootstrap-superadmin-token">{bootstrapResult.superadminToken}</code>
              <button type="button" className="secondary-button" onClick={() => void handleCopyToken()}>
                {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>

            <label className="auth-checkbox-row">
              <input
                type="checkbox"
                checked={confirmedSaved}
                onChange={(e) => setConfirmedSaved(e.target.checked)}
              />
              <span>I have copied and saved this Superadmin token securely.</span>
            </label>

            {error && (
              <p className="auth-error" role="alert">
                {error}
              </p>
            )}

            <div className="auth-reveal-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={!confirmedSaved || claimingNow}
                onClick={handleEnterAsViewer}
              >
                Continue as Viewer
              </button>
              <button
                type="button"
                className="primary-button"
                disabled={!confirmedSaved || claimingNow}
                onClick={() => void handleEnterAsSuperadmin()}
              >
                {claimingNow ? <Loader2 size={15} className="spin-icon" aria-hidden="true" /> : <ShieldCheck size={15} aria-hidden="true" />}
                {claimingNow ? 'Activating…' : 'Activate Superadmin & Enter'}
              </button>
            </div>
          </div>
        ) : (
          <form className="auth-form" onSubmit={(e) => void handleSubmit(e)}>
            {!initialized && (
              <div className="auth-notice" role="status">
                <UserPlus size={16} aria-hidden="true" />
                <div>
                  <strong>Initial console setup</strong>
                  <p>
                    Create your first account. A unique one-time Superadmin token will be generated automatically once
                    setup finishes.
                  </p>
                </div>
              </div>
            )}

            <label className="form-field">
              <span>Username</span>
              <input
                name="username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={initialized ? 'Enter username' : 'e.g. admin'}
                autoComplete="username"
                autoFocus
                required
                minLength={3}
                maxLength={32}
              />
            </label>

            <label className="form-field">
              <span>Password</span>
              <div className="auth-password-wrap">
                <input
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={initialized ? 'Enter password' : 'At least 8 characters'}
                  autoComplete={initialized ? 'current-password' : 'new-password'}
                  required
                  minLength={initialized ? 1 : 8}
                  maxLength={128}
                />
                <button
                  type="button"
                  className="icon-button auth-eye-btn"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPassword((prev) => !prev)}
                >
                  {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </label>

            {!initialized && (
              <label className="form-field">
                <span>Confirm password</span>
                <input
                  name="confirmPassword"
                  type={showPassword ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Repeat password"
                  autoComplete="new-password"
                  required
                  minLength={8}
                  maxLength={128}
                />
              </label>
            )}

            {error && (
              <p className="auth-error" role="alert">
                {error}
              </p>
            )}

            <button type="submit" className="primary-button auth-submit" disabled={busy}>
              {busy ? (
                <Loader2 size={15} className="spin-icon" aria-hidden="true" />
              ) : (
                <Lock size={15} aria-hidden="true" />
              )}
              {busy
                ? initialized
                  ? 'Signing in…'
                  : 'Setting up…'
                : initialized
                  ? 'Sign in'
                  : 'Complete setup'}
            </button>
          </form>
        )}
      </div>
    </div>
  )
}
