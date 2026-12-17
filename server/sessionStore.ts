import { DatabaseSync } from 'node:sqlite'

const MAX_SESSIONS = 2000

export interface SessionEntry {
  userId: string
  passwordVersion: number
  expiresAt: number
}

export class SessionStore {
  private readonly db: DatabaseSync

  constructor(db = new DatabaseSync(':memory:')) {
    this.db = db
    db.exec(`
      CREATE TABLE IF NOT EXISTS auth_sessions (
        token_hash TEXT NOT NULL PRIMARY KEY,
        user_id TEXT NOT NULL,
        password_version INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
      CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(expires_at);
    `)
    this.purgeExpired(Date.now())
  }

  private purgeExpired(now: number): void {
    this.db.prepare('DELETE FROM auth_sessions WHERE expires_at <= ?').run(now)
  }

  insert(tokenHash: string, entry: SessionEntry, now: number): void {
    this.db.exec('BEGIN IMMEDIATE')
    try {
      this.purgeExpired(now)
      this.db.prepare(`
        INSERT INTO auth_sessions (token_hash, user_id, password_version, expires_at)
        VALUES (?, ?, ?, ?)
      `).run(tokenHash, entry.userId, entry.passwordVersion, entry.expiresAt)
      this.db.prepare(`
        DELETE FROM auth_sessions WHERE rowid IN (
          SELECT rowid FROM auth_sessions ORDER BY rowid DESC LIMIT -1 OFFSET ?
        )
      `).run(MAX_SESSIONS)
      this.db.exec('COMMIT')
    } catch (err) {
      this.db.exec('ROLLBACK')
      throw err
    }
  }

  get(tokenHash: string): SessionEntry | undefined {
    return this.db.prepare(`
      SELECT user_id AS userId, password_version AS passwordVersion, expires_at AS expiresAt
      FROM auth_sessions WHERE token_hash = ?
    `).get(tokenHash) as SessionEntry | undefined
  }

  delete(tokenHash: string): void {
    this.db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenHash)
  }

  deleteForUser(userId: string): void {
    this.db.prepare('DELETE FROM auth_sessions WHERE user_id = ?').run(userId)
  }
}
