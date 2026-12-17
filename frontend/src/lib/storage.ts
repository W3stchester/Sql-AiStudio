import { getAuthHeaders } from './auth'

export const adminHeaders = (): Record<string, string> => getAuthHeaders()

export function isAdminAuthError(message: string): boolean {
  return /superadmin|administrator token|403|401|forbidden|unauthorized|sign in/i.test(message)
}
