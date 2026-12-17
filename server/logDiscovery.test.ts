import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  discoverLogSources,
  extractApacheAccessLogs,
  extractCaddyAccessLogs,
  extractLighttpdAccessLogs,
  extractNginxAccessLogs,
  validateCustomLogPath,
} from './logDiscovery.ts'

test('extractNginxAccessLogs parses real nginx access_log directives and skips off/syslog/variables', () => {
  const conf = `
    http {
      access_log /var/log/nginx/access.log combined;
      access_log /var/log/nginx/api-access.log main;
      access_log off;
      access_log syslog:server=127.0.0.1;
      access_log /var/log/nginx/$host.log;
      # access_log /var/log/nginx/commented.log;
    }
  `
  assert.deepEqual(extractNginxAccessLogs(conf), [
    '/var/log/nginx/access.log',
    '/var/log/nginx/api-access.log',
  ])
})

test('extractApacheAccessLogs expands APACHE_LOG_DIR and ignores piped loggers', () => {
  const conf = `
    <VirtualHost *:80>
      CustomLog \${APACHE_LOG_DIR}/site-access.log combined
      CustomLog "/var/log/apache2/custom.log" vhost_combined
      CustomLog "|/usr/bin/rotatelogs /var/log/apache2/pipe.log 86400" common
    </VirtualHost>
  `
  assert.deepEqual(extractApacheAccessLogs(conf, '/var/log/apache2'), [
    '/var/log/apache2/site-access.log',
    '/var/log/apache2/custom.log',
  ])
})

test('extractCaddyAccessLogs and extractLighttpdAccessLogs extract file outputs', () => {
  assert.deepEqual(
    extractCaddyAccessLogs(`
      log {
        output file /var/log/caddy/access.log
      }
    `),
    ['/var/log/caddy/access.log'],
  )
  assert.deepEqual(
    extractLighttpdAccessLogs(`accesslog.filename = "/var/log/lighttpd/access.log"`),
    ['/var/log/lighttpd/access.log'],
  )
})

test('discoverLogSources auto-detects installed nginx and apache configs & readable log files', () => {
  const root = join(tmpdir(), `sql-sniffer-disc-${Date.now()}`)
  const etcDir = join(root, 'etc')
  const varLogDir = join(root, 'varlog')
  const appDir = join(root, 'app')

  try {
    mkdirSync(join(etcDir, 'nginx', 'sites-enabled'), { recursive: true })
    mkdirSync(join(etcDir, 'apache2', 'sites-enabled'), { recursive: true })
    mkdirSync(join(varLogDir, 'nginx'), { recursive: true })
    mkdirSync(join(varLogDir, 'apache2'), { recursive: true })
    mkdirSync(join(appDir, 'logs'), { recursive: true })

    const nginxLog = join(varLogDir, 'nginx', 'shop-access.log')
    const apacheLog = join(varLogDir, 'apache2', 'portal-access.log')
    const localLog = join(appDir, 'logs', 'access.log')

    writeFileSync(nginxLog, '', 'utf8')
    writeFileSync(apacheLog, '', 'utf8')
    writeFileSync(localLog, '', 'utf8')

    writeFileSync(
      join(etcDir, 'nginx', 'sites-enabled', 'shop.conf'),
      `server { access_log ${nginxLog} combined; }\n`,
      'utf8',
    )
    writeFileSync(
      join(etcDir, 'apache2', 'sites-enabled', 'portal.conf'),
      `<VirtualHost *:80>\n  CustomLog ${apacheLog} combined\n</VirtualHost>\n`,
      'utf8',
    )

    const result = discoverLogSources({
      baseDir: appDir,
      defaultLogPath: localLog,
      envSources: '',
      fsRoots: { etcDir, varLogDir, binDirs: [] },
    })

    const serverIds = result.detected_servers.map((s) => s.id)
    assert.ok(serverIds.includes('nginx'))
    assert.ok(serverIds.includes('apache'))

    const paths = result.sources.map((s) => s.path)
    assert.ok(paths.includes(localLog))
    assert.ok(paths.includes(nginxLog))
    assert.ok(paths.includes(apacheLog))
    assert.equal(result.sources.find((s) => s.path === nginxLog)?.readable, true)
    assert.equal(result.sources.find((s) => s.path === apacheLog)?.readable, true)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('validateCustomLogPath rejects relative and sensitive system files', () => {
  assert.throws(() => validateCustomLogPath('logs/access.log'), /absolute/)
  assert.throws(() => validateCustomLogPath('/etc/shadow'), /Sensitive/)
  assert.throws(() => validateCustomLogPath('/proc/self/environ'), /cannot be monitored/)
  assert.throws(() => validateCustomLogPath('/var/www/.env'), /Sensitive/)

  const ok = validateCustomLogPath('/var/log/nginx/api.log', 'API Nginx')
  assert.equal(ok.path, '/var/log/nginx/api.log')
  assert.equal(ok.label, 'API Nginx')
})
