import { resolve } from 'node:path'
import { AuthError, AuthManager, generateStrongPassword } from './auth.ts'

function parseArgs(argv: string[]): { command: string; flags: Record<string, string | boolean> } {
  const [command = '', ...rest] = argv
  const flags: Record<string, string | boolean> = {}
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]
    if (!arg.startsWith('--')) continue
    const key = arg.slice(2)
    const next = rest[i + 1]
    if (next !== undefined && !next.startsWith('--')) {
      flags[key] = next
      i++
    } else {
      flags[key] = true
    }
  }
  return { command, flags }
}

function getStringFlag(flags: Record<string, string | boolean>, key: string): string {
  const val = flags[key]
  return typeof val === 'string' ? val : ''
}

function main(): void {
  const { command, flags } = parseArgs(process.argv.slice(2))
  const fileArg = getStringFlag(flags, 'file') || process.env.SQL_SNIFFER_AUTH_PATH || resolve(process.cwd(), 'data', 'auth.json')
  const jsonOutput = Boolean(flags.json)
  const manager = new AuthManager(fileArg)

  try {
    switch (command) {
      case 'init': {
        if (manager.isInitialized()) {
          const payload = { alreadyInitialized: true, users: manager.listUsers().length }
          if (jsonOutput) process.stdout.write(JSON.stringify(payload) + '\n')
          else process.stdout.write('Authentication is already initialized.\n')
          return
        }
        const username = getStringFlag(flags, 'username') || 'admin'
        const password = process.env.SQL_SNIFFER_CLI_PASSWORD || getStringFlag(flags, 'password') || generateStrongPassword(16)
        const { user, superadminToken } = manager.bootstrap(username, password)
        const payload = {
          alreadyInitialized: false,
          username: user.username,
          password,
          superadminToken,
        }
        if (jsonOutput) {
          process.stdout.write(JSON.stringify(payload) + '\n')
        } else {
          process.stdout.write(`Username: ${user.username}\nPassword: ${password}\nSuperadmin Token: ${superadminToken}\n`)
        }
        return
      }

      case 'user-add': {
        const username = getStringFlag(flags, 'username')
        const password = process.env.SQL_SNIFFER_CLI_PASSWORD || getStringFlag(flags, 'password') || generateStrongPassword(16)
        const user = manager.createUser(username, password)
        if (jsonOutput) {
          process.stdout.write(JSON.stringify({ user, password }) + '\n')
        } else {
          process.stdout.write(`Created viewer account '${user.username}'.\n`)
        }
        return
      }

      case 'user-passwd': {
        const username = getStringFlag(flags, 'username')
        const password = process.env.SQL_SNIFFER_CLI_PASSWORD || getStringFlag(flags, 'password')
        const user = manager.resetUserPassword(username, password, true)
        if (jsonOutput) {
          process.stdout.write(JSON.stringify({ user }) + '\n')
        } else {
          process.stdout.write(`Updated password for '${user.username}'. Active sessions revoked.\n`)
        }
        return
      }

      case 'user-delete': {
        const username = getStringFlag(flags, 'username')
        const { deletedUsername } = manager.deleteUser(username, true)
        if (jsonOutput) {
          process.stdout.write(JSON.stringify({ deleted: deletedUsername }) + '\n')
        } else {
          process.stdout.write(`Deleted user '${deletedUsername}'.\n`)
        }
        return
      }

      case 'user-list': {
        const users = manager.listUsers()
        if (jsonOutput) {
          process.stdout.write(JSON.stringify({ initialized: manager.isInitialized(), users }) + '\n')
        } else if (users.length === 0) {
          process.stdout.write('No users configured yet.\n')
        } else {
          for (const u of users) {
            const roleLabel = u.isSuperadmin ? 'SUPERADMIN' : 'viewer'
            process.stdout.write(`${u.username}\t${roleLabel}\tcreated=${u.createdAt}\n`)
          }
        }
        return
      }

      case 'token-rotate': {
        const { superadminToken, previousSuperadminDemoted } = manager.rotateSuperadminToken()
        if (jsonOutput) {
          process.stdout.write(JSON.stringify({ superadminToken, previousSuperadminDemoted }) + '\n')
        } else {
          process.stdout.write(
            `Superadmin token rotated.${previousSuperadminDemoted ? ' Previous Superadmin has been demoted to viewer.' : ''}\nNew Superadmin Token (shown once): ${superadminToken}\n`,
          )
        }
        return
      }

      default:
        process.stderr.write('Usage: authCli.ts <init|user-add|user-passwd|user-delete|user-list|token-rotate> [--file PATH] [--json]\n')
        process.exit(1)
    }
  } catch (err) {
    const message = err instanceof AuthError || err instanceof Error ? err.message : 'Auth command failed.'
    if (jsonOutput) {
      process.stdout.write(JSON.stringify({ error: message }) + '\n')
    } else {
      process.stderr.write(`Error: ${message}\n`)
    }
    process.exit(1)
  }
}

main()
