import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

const ENC_PREFIX = 'enc:v1:'
const SCRYPT_SALT = 'sql-sniffer-aes256gcm-v1'
const derivedEnvCache = new Map<string, Buffer>()
let ephemeralFallbackKey: Buffer | null = null

export function resolveEncryptionKey(keyFilePath?: string): Buffer {
  const envSecret = process.env.SQL_SNIFFER_SECRET?.trim()
  if (envSecret && envSecret.length >= 8) {
    let cached = derivedEnvCache.get(envSecret)
    if (!cached) {
      cached = scryptSync(envSecret, SCRYPT_SALT, 32)
      derivedEnvCache.set(envSecret, cached)
    }
    return cached
  }

  if (keyFilePath) {
    try {
      if (existsSync(keyFilePath)) {
        const hex = readFileSync(keyFilePath, 'utf8').trim()
        if (/^[0-9a-f]{64}$/i.test(hex)) {
          return Buffer.from(hex, 'hex')
        }
      }
      const generated = randomBytes(32)
      mkdirSync(dirname(keyFilePath), { recursive: true })
      const tmp = `${keyFilePath}.${randomBytes(6).toString('hex')}.tmp`
      writeFileSync(tmp, generated.toString('hex') + '\n', { encoding: 'utf8', mode: 0o600 })
      try {
        chmodSync(tmp, 0o600)
      } catch {
        // Ignore on filesystems without POSIX chmod
      }
      renameSync(tmp, keyFilePath)
      return generated
    } catch {
      // Fall through to ephemeral key if disk is read-only
    }
  }

  if (!ephemeralFallbackKey) {
    ephemeralFallbackKey = randomBytes(32)
  }
  return ephemeralFallbackKey
}

export function isEncryptedSecret(value: string): boolean {
  return typeof value === 'string' && value.startsWith(ENC_PREFIX)
}

export function encryptSecret(plain: string, key: Buffer): string {
  if (!plain) return ''
  if (isEncryptedSecret(plain)) return plain
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return `${ENC_PREFIX}${iv.toString('base64')}:${tag.toString('base64')}:${ciphertext.toString('base64')}`
}

export function decryptSecret(stored: string, key: Buffer): string {
  if (!stored) return ''
  if (!isEncryptedSecret(stored)) return stored
  const payload = stored.slice(ENC_PREFIX.length)
  const parts = payload.split(':')
  if (parts.length !== 3) return ''
  try {
    const iv = Buffer.from(parts[0], 'base64')
    const tag = Buffer.from(parts[1], 'base64')
    const ciphertext = Buffer.from(parts[2], 'base64')
    if (iv.length !== 12 || tag.length !== 16) return ''
    const decipher = createDecipheriv('aes-256-gcm', key, iv)
    decipher.setAuthTag(tag)
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    return plain.toString('utf8')
  } catch {
    return ''
  }
}

export function protectSettingForStorage(name: string, value: unknown, key: Buffer): { serialized: string; encrypted: boolean } {
  if (name === 'notifications' && value && typeof value === 'object' && !Array.isArray(value)) {
    const cloned = structuredClone(value) as Record<string, unknown>
    let encrypted = false
    const email = cloned.email as Record<string, unknown> | undefined
    if (email && typeof email === 'object' && typeof email.password === 'string' && email.password.length > 0) {
      email.password = encryptSecret(email.password, key)
      encrypted = true
    }
    const telegram = cloned.telegram as Record<string, unknown> | undefined
    if (telegram && typeof telegram === 'object' && typeof telegram.token === 'string' && telegram.token.length > 0) {
      telegram.token = encryptSecret(telegram.token, key)
      encrypted = true
    }
    return { serialized: JSON.stringify(cloned), encrypted }
  }
  return { serialized: JSON.stringify(value), encrypted: false }
}

export function unprotectSettingFromStorage(name: string, serialized: string, key: Buffer): unknown {
  const parsed = JSON.parse(serialized) as unknown
  if (name === 'notifications' && parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>
    const email = obj.email as Record<string, unknown> | undefined
    if (email && typeof email === 'object' && typeof email.password === 'string' && email.password.length > 0) {
      email.password = decryptSecret(email.password, key)
    }
    const telegram = obj.telegram as Record<string, unknown> | undefined
    if (telegram && typeof telegram === 'object' && typeof telegram.token === 'string' && telegram.token.length > 0) {
      telegram.token = decryptSecret(telegram.token, key)
    }
  }
  return parsed
}
