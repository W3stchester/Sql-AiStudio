export interface AuthUser {
  id: string
  username: string
  role: 'superadmin' | 'viewer'
  isSuperadmin: boolean
  createdAt: string
  updatedAt: string
}

export interface AuthStatusResponse {
  initialized: boolean
  authenticated: boolean
  user: AuthUser | null
  has_superadmin: boolean
}

export interface BootstrapResponse {
  user: AuthUser
  token: string
  superadmin_token: string
  has_superadmin: boolean
}

export interface LoginResponse {
  user: AuthUser
  token: string
  has_superadmin: boolean
}

// Held strictly in JS module memory — never persisted to localStorage or sessionStorage.
let memorySessionToken: string | null = null

export function setMemorySessionToken(token: string | null): void {
  memorySessionToken = token && token.trim() ? token.trim() : null
}

export function getAuthHeaders(): Record<string, string> {
  return memorySessionToken ? { Authorization: `Bearer ${memorySessionToken}` } : {}
}

async function authFetch<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...getAuthHeaders(),
    ...((options.headers as Record<string, string> | undefined) ?? {}),
  }
  const res = await fetch(url, {
    ...options,
    credentials: 'include',
    cache: 'no-store',
    headers,
  })
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new Error(data?.error || `Request failed (${res.status}).`)
  }
  return data as T
}

export function fetchAuthStatus(signal?: AbortSignal): Promise<AuthStatusResponse> {
  return authFetch<AuthStatusResponse>('/api/auth/status', { signal })
}

export async function bootstrapAuth(username: string, password: string): Promise<BootstrapResponse> {
  const data = await authFetch<BootstrapResponse>('/api/auth/bootstrap', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  setMemorySessionToken(data.token)
  return data
}

export async function loginAuth(username: string, password: string): Promise<LoginResponse> {
  const data = await authFetch<LoginResponse>('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  setMemorySessionToken(data.token)
  return data
}

export async function logoutAuth(): Promise<void> {
  try {
    await authFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' })
  } catch {
    // Ignore transient network or already-expired session errors during sign-out
  } finally {
    setMemorySessionToken(null)
  }
}

export function claimSuperadmin(token: string): Promise<{ user: AuthUser; has_superadmin: boolean }> {
  return authFetch<{ user: AuthUser; has_superadmin: boolean }>('/api/auth/superadmin/claim', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token }),
  })
}

export function stepDownSuperadmin(): Promise<{ user: AuthUser; has_superadmin: boolean }> {
  return authFetch<{ user: AuthUser; has_superadmin: boolean }>('/api/auth/superadmin/step-down', {
    method: 'POST',
  })
}

export function rotateSuperadminToken(): Promise<{
  superadmin_token: string
  previous_superadmin_demoted: boolean
  user: AuthUser | null
  has_superadmin: boolean
}> {
  return authFetch('/api/auth/superadmin/rotate', { method: 'POST' })
}

export async function changeOwnPassword(
  currentPassword: string,
  newPassword: string,
): Promise<{ user: AuthUser; token: string }> {
  const data = await authFetch<{ user: AuthUser; token: string }>('/api/auth/change-password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  })
  setMemorySessionToken(data.token)
  return data
}

export function listUsers(): Promise<{ users: AuthUser[]; has_superadmin: boolean }> {
  return authFetch<{ users: AuthUser[]; has_superadmin: boolean }>('/api/auth/users')
}

export function createUser(username: string, password: string): Promise<{ user: AuthUser; users: AuthUser[] }> {
  return authFetch<{ user: AuthUser; users: AuthUser[] }>('/api/auth/users', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
}

export function resetUserPassword(userId: string, password: string): Promise<{ user: AuthUser }> {
  return authFetch<{ user: AuthUser }>(`/api/auth/users/${encodeURIComponent(userId)}/password`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  })
}

export function deleteUser(userId: string): Promise<{ deleted: boolean; username: string; users: AuthUser[] }> {
  return authFetch<{ deleted: boolean; username: string; users: AuthUser[] }>(`/api/auth/users/${encodeURIComponent(userId)}`, {
    method: 'DELETE',
  })
}
