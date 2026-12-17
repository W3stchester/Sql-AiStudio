import test from 'node:test'
import assert from 'node:assert/strict'
import {
  getAlertDeliveryJob,
  resetAlertTrackingForTests,
  startEventAlertDispatch,
  type ChannelSender,
} from './notifications.ts'
import { MemoryStore } from './store.ts'

test('startEventAlertDispatch returns immediately and updates Telegram and Email independently', async () => {
  resetAlertTrackingForTests()
  const store = new MemoryStore()
  store.setSetting('notifications', {
    email: {
      enabled: true,
      host: 'smtp.example.com',
      port: 587,
      tls: 'starttls',
      username: 'sec@example.com',
      password: 'secret',
      sender: 'sec@example.com',
      recipient: 'ops@example.com',
    },
    telegram: {
      enabled: true,
      token: '123456:ABCDEF_valid_bot_token_123456',
      chat_id: '987654321',
    },
  })

  const event = store.insertEvent({
    ts: '2026-12-09T12:00:00Z',
    query: "' OR 1=1 --",
    prediction: 1,
    confidence: 0.96,
    verdict: 'Suspicious',
    attack_type: 'Tautology / Auth Bypass',
    source_ip: '203.0.113.42',
    method: 'GET',
    path: '/login',
    user_agent: 'test',
    country: null,
    region: null,
    city: null,
    lat: null,
    lon: null,
    source: 'scanner',
    alerted: 0,
    detector: 'default-logistic',
    log_line: '',
  })

  let resolveTelegram!: (ok: boolean) => void
  let resolveEmail!: (ok: boolean) => void

  const sender: ChannelSender = (channel) =>
    new Promise<boolean>((resolve) => {
      if (channel === 'telegram') resolveTelegram = resolve
      else resolveEmail = resolve
    })

  const startedAt = Date.now()
  const initial = startEventAlertDispatch(store, event, {
    sender,
    onAnySent: () => store.markEventAlerted(event.id),
  })
  const elapsed = Date.now() - startedAt

  assert.ok(initial, 'expected an active alert delivery job')
  assert.ok(elapsed < 50, `dispatch should be non-blocking, took ${elapsed}ms`)
  assert.equal(initial.done, false)
  assert.deepEqual(
    initial.channels.map((c) => [c.channel, c.status]),
    [
      ['email', 'sending'],
      ['telegram', 'sending'],
    ],
  )

  // Let scheduled async senders start, then finish Telegram first while Email is still sending
  await new Promise((r) => setImmediate(r))
  resolveTelegram(true)
  await new Promise((r) => setTimeout(r, 15))

  const mid = getAlertDeliveryJob(initial.id)
  assert.ok(mid)
  assert.equal(mid.done, false)
  assert.equal(mid.channels.find((c) => c.channel === 'telegram')?.status, 'sent')
  assert.equal(mid.channels.find((c) => c.channel === 'email')?.status, 'sending')
  assert.equal(store.getStats().totals.alerts, 1, 'event should be marked alerted once first channel succeeds')

  // Email finishes second
  resolveEmail(false)
  await new Promise((r) => setTimeout(r, 15))

  const final = getAlertDeliveryJob(initial.id)
  assert.ok(final)
  assert.equal(final.done, true)
  assert.equal(final.channels.find((c) => c.channel === 'telegram')?.status, 'sent')
  assert.equal(final.channels.find((c) => c.channel === 'email')?.status, 'failed')

  // High-throughput burst mode: a second immediate alert is NOT prematurely blocked
  const second = startEventAlertDispatch(store, event, {
    sender: async () => ({ ok: true }),
  })
  assert.ok(second)
  assert.equal(second.channels.find((c) => c.channel === 'telegram')?.status, 'sending')
  assert.equal(second.channels.find((c) => c.channel === 'email')?.status, 'sending')
})

test('Telegram interactive glass button expands details on click and collapses back on second click', async () => {
  const { defaultSendExportAttachments, handleTelegramCallbackQuery, resetAlertTrackingForTests } = await import(
    './notifications.ts'
  )
  resetAlertTrackingForTests()

  const calls: Array<{ url: string; body: any }> = []
  let capturedCallbackData = ''

  const fakeFetch: typeof fetch = (async (url: string | URL, init?: RequestInit) => {
    const urlStr = String(url)
    let parsed: any = null
    if (typeof init?.body === 'string') {
      parsed = JSON.parse(init.body)
      if (urlStr.endsWith('/sendMessage') && parsed?.reply_markup?.inline_keyboard?.[0]?.[0]?.callback_data) {
        capturedCallbackData = parsed.reply_markup.inline_keyboard[0][0].callback_data
      }
    }
    calls.push({ url: urlStr, body: parsed })
    return new Response(JSON.stringify({ ok: true, result: { message_id: 55 } }), { status: 200 })
  }) as typeof fetch

  const sendRes = await defaultSendExportAttachments(
    'telegram',
    { enabled: true, token: '123456:ABCDEF_valid_bot_token_123456', chat_id: '987654321' },
    [{ filename: 'SQL-Sniffer_2026-12-09_19-00-00.csv', format: 'csv', content: Buffer.from('id\n1'), mimeType: 'text/csv' }],
    {
      kind: 'export',
      totalRecords: 1,
      suspiciousCount: 1,
      normalCount: 0,
      alertedCount: 0,
      files: [{ filename: 'SQL-Sniffer_2026-12-09_19-00-00.csv', format: 'csv', sizeBytes: 4 }],
    },
    fakeFetch,
  )
  assert.equal(sendRes.ok, true)
  assert.ok(capturedCallbackData.startsWith('tg:more:'))

  // Click "Show details"
  const expandRes = await handleTelegramCallbackQuery(
    '123456:ABCDEF_valid_bot_token_123456',
    { id: 'cb-1', data: capturedCallbackData, message: { message_id: 55, chat: { id: 987654321 } } },
    fakeFetch,
  )
  assert.equal(expandRes.handled, true)
  assert.equal(expandRes.state, 'expanded')

  const editExpand = calls.find((c) => c.url.endsWith('/editMessageText'))
  assert.ok(editExpand)
  const collapseCallbackData = editExpand.body.reply_markup.inline_keyboard[0][0].callback_data
  assert.equal(editExpand.body.reply_markup.inline_keyboard[0][0].text, '▲ Hide details')
  assert.ok(collapseCallbackData.startsWith('tg:less:'))

  // Cross-chat callback must be rejected
  const wrongChat = await handleTelegramCallbackQuery(
    '123456:ABCDEF_valid_bot_token_123456',
    { id: 'cb-evil', data: collapseCallbackData, message: { message_id: 55, chat: { id: 111111 } } },
    fakeFetch,
  )
  assert.equal(wrongChat.handled, false)

  // Click "Hide details"
  const collapseRes = await handleTelegramCallbackQuery(
    '123456:ABCDEF_valid_bot_token_123456',
    { id: 'cb-2', data: collapseCallbackData, message: { message_id: 55, chat: { id: 987654321 } } },
    fakeFetch,
  )
  assert.equal(collapseRes.handled, true)
  assert.equal(collapseRes.state, 'collapsed')
})

test('validateExportSendPayload blocks path traversal and validates attachments cleanly', async () => {
  const { validateExportSendPayload } = await import('./notifications.ts')

  assert.throws(
    () =>
      validateExportSendPayload({
        channels: ['telegram'],
        files: [{ filename: '../secret.csv', format: 'csv', content_base64: Buffer.from('a,b').toString('base64') }],
      }),
    /Invalid attachment filename/,
  )

  const ok = validateExportSendPayload({
    channels: ['telegram', 'email'],
    files: [
      {
        filename: 'SQL-Sniffer_2026-12-09_19-30-00.json',
        format: 'json',
        content_base64: Buffer.from('{"ok":true}').toString('base64'),
      },
    ],
    meta: { totalRecords: 3, suspiciousCount: 1, normalCount: 2, alertedCount: 1 },
  })
  assert.deepEqual(ok.channels, ['telegram', 'email'])
  assert.equal(ok.files[0].filename, 'SQL-Sniffer_2026-12-09_19-30-00.json')
  assert.equal(ok.meta.totalRecords, 3)
})

test('connection toggle blocks enabling unconfigured channels and alert toggle requires active connection', async () => {
  const {
    validateConnectionToggle,
    validateAlertToggle,
    startEventAlertDispatch,
    resetAlertTrackingForTests,
  } = await import('./notifications.ts')
  resetAlertTrackingForTests()

  // Unconfigured Telegram cannot be enabled
  assert.throws(
    () => validateConnectionToggle('telegram', true, { enabled: false, token: '', chat_id: '' }),
    /Save first before enabling Telegram/,
  )

  // Unconfigured Email cannot be enabled
  assert.throws(
    () =>
      validateConnectionToggle('email', true, {
        enabled: false,
        host: 'smtp.gmail.com',
        port: 587,
        tls: 'starttls',
        username: '',
        password: '',
        sender: '',
        recipient: '',
      }),
    /Save first before enabling Email/,
  )

  // Configured Telegram can be enabled
  const enabledTg = validateConnectionToggle('telegram', true, {
    enabled: false,
    token: '123456:ABCDEF_valid_bot_token_123456',
    chat_id: '987654321',
  })
  assert.equal(enabledTg.enabled, true)

  // Alert toggle blocked when connection is OFF
  assert.throws(
    () =>
      validateAlertToggle('telegram', true, {
        enabled: false,
        alert_enabled: false,
        token: '123456:ABCDEF_valid_bot_token_123456',
        chat_id: '987654321',
      }),
    /Enable the Telegram connection first/,
  )

  // Alert toggle allowed when connection is ON, and disabling alerts suppresses live alert dispatch
  const mutedTg = validateAlertToggle('telegram', false, enabledTg)
  assert.equal(mutedTg.alert_enabled, false)

  const store = new MemoryStore()
  store.setSetting('notifications', {
    email: {
      enabled: false,
      alert_enabled: true,
      host: '',
      port: 587,
      tls: 'starttls',
      username: '',
      password: '',
      sender: '',
      recipient: '',
    },
    telegram: mutedTg,
  })
  const job = startEventAlertDispatch(store, {
    ts: '2026-12-10T10:00:00Z',
    query: "' OR 1=1 --",
    prediction: 1,
    confidence: 0.95,
    verdict: 'Suspicious',
    attack_type: 'Tautology / Auth Bypass',
    source_ip: '203.0.113.99',
    method: 'GET',
    path: '/login',
    user_agent: 'test',
    country: null,
    region: null,
    city: null,
    lat: null,
    lon: null,
    source: 'scanner',
    alerted: 0,
    detector: 'default-logistic',
    log_line: '',
  })
  assert.equal(job, null, 'alerts must not dispatch when alert_enabled is false even if connection is active')
})

test('validateChannelUpdate and Telegram delivery support multiple Email recipients and multiple Telegram chat IDs', async () => {
  const {
    validateChannelUpdate,
    defaultSendExportAttachments,
    getEmailRecipients,
    getTelegramChatIds,
    resetAlertTrackingForTests,
  } = await import('./notifications.ts')
  resetAlertTrackingForTests()

  const updatedEmail = validateChannelUpdate(
    'email',
    {
      enabled: true,
      host: 'smtp.example.com',
      port: 587,
      tls: 'starttls',
      username: 'alerts@example.com',
      password: 'app-password',
      sender: 'alerts@example.com',
      recipients: ['sec1@example.com', 'sec2@example.com', 'SEC1@example.com'],
    },
    {
      enabled: false,
      host: '',
      port: 587,
      tls: 'starttls',
      username: '',
      password: '',
      sender: '',
      recipient: '',
      recipients: [],
    },
  ) as any
  assert.deepEqual(getEmailRecipients(updatedEmail), ['sec1@example.com', 'sec2@example.com'])
  assert.equal(updatedEmail.recipient, 'sec1@example.com')

  const updatedTg = validateChannelUpdate(
    'telegram',
    {
      enabled: true,
      token: '123456:ABCDEF_valid_bot_token_123456',
      chat_ids: ['111111', '222222', '111111', '-100333333'],
    },
    { enabled: false, token: '', chat_id: '', chat_ids: [] },
  ) as any
  assert.deepEqual(getTelegramChatIds(updatedTg), ['111111', '222222', '-100333333'])

  const sentChats: number[] = []
  const fakeFetch: typeof fetch = (async (url: string | URL, init?: RequestInit) => {
    if (String(url).endsWith('/sendMessage') && typeof init?.body === 'string') {
      sentChats.push(JSON.parse(init.body).chat_id)
    }
    return new Response(JSON.stringify({ ok: true, result: { message_id: 99 } }), { status: 200 })
  }) as typeof fetch

  const res = await defaultSendExportAttachments(
    'telegram',
    updatedTg,
    [{ filename: 'SQL-Sniffer_2026-12-10_12-00-00.csv', format: 'csv', content: Buffer.from('id\n1'), mimeType: 'text/csv' }],
    {
      kind: 'export',
      totalRecords: 1,
      suspiciousCount: 1,
      normalCount: 0,
      alertedCount: 0,
      files: [{ filename: 'SQL-Sniffer_2026-12-10_12-00-00.csv', format: 'csv', sizeBytes: 4 }],
    },
    fakeFetch,
  )
  assert.equal(res.ok, true)
  assert.deepEqual(sentChats, [111111, 222222, -100333333])
})

test('named Telegram recipients and Select All vs custom recipient selection preserve settings on additions', async () => {
  const {
    validateChannelUpdate,
    validateAlertToggle,
    getTelegramRecipients,
    resolveSelectedRecipients,
    sendExportPackage,
    resetAlertTrackingForTests,
  } = await import('./notifications.ts')
  resetAlertTrackingForTests()

  assert.throws(
    () =>
      validateChannelUpdate(
        'telegram',
        {
          enabled: false,
          token: '123456:ABCDEF_valid_bot_token_123456',
          recipients: [{ chat_id: '111111', name: '' }],
        },
        { enabled: false, token: '', chat_id: '', chat_ids: [], recipients: [] },
      ),
    /Enter a display name/,
  )

  const tgTwo = validateChannelUpdate(
    'telegram',
    {
      enabled: true,
      token: '123456:ABCDEF_valid_bot_token_123456',
      recipients: [
        { chat_id: '111111', name: 'SOC Lead' },
        { chat_id: '222222', name: 'DevOps' },
      ],
    },
    { enabled: false, token: '', chat_id: '', chat_ids: [], recipients: [] },
  ) as any
  assert.deepEqual(getTelegramRecipients(tgTwo), [
    { chat_id: '111111', name: 'SOC Lead' },
    { chat_id: '222222', name: 'DevOps' },
  ])
  assert.equal(tgTwo.alert_recipients, null)

  assert.deepEqual(resolveSelectedRecipients(['111111', '222222', '333333'], tgTwo.alert_recipients), [
    '111111',
    '222222',
    '333333',
  ])

  const tgCustom = validateAlertToggle('telegram', true, tgTwo, ['111111']) as any
  assert.deepEqual(tgCustom.alert_recipients, ['111111'])

  const tgThree = validateChannelUpdate(
    'telegram',
    {
      enabled: true,
      token: '123456:ABCDEF_valid_bot_token_123456',
      recipients: [
        { chat_id: '111111', name: 'SOC Lead' },
        { chat_id: '222222', name: 'DevOps' },
        { chat_id: '333333', name: 'CISO' },
      ],
    },
    tgCustom,
  ) as any
  assert.deepEqual(tgThree.alert_recipients, ['111111'])

  const store = new MemoryStore()
  store.setSetting('notifications', {
    email: {
      enabled: true,
      alert_enabled: true,
      alert_recipients: null,
      host: 'smtp.example.com',
      port: 587,
      tls: 'starttls',
      username: 'u',
      password: 'p',
      sender: 'a@example.com',
      recipient: 'one@example.com',
      recipients: ['one@example.com', 'two@example.com'],
    },
    telegram: tgThree,
  })
  const deliveredTo: Record<string, string[]> = {}
  const results = await sendExportPackage(
    store,
    ['email', 'telegram'],
    [{ filename: 'SQL-Sniffer_2026-12-10_12-00-00.csv', format: 'csv', content: Buffer.from('a,b\n1,2'), mimeType: 'text/csv' }],
    {
      kind: 'export',
      totalRecords: 1,
      suspiciousCount: 0,
      normalCount: 1,
      alertedCount: 0,
      files: [{ filename: 'SQL-Sniffer_2026-12-10_12-00-00.csv', format: 'csv', sizeBytes: 7 }],
    },
    {
      recipients: { email: ['two@example.com'], telegram: ['222222'] },
      sender: async (channel, settings) => {
        if (channel === 'email') deliveredTo.email = (settings as any).recipients
        if (channel === 'telegram') deliveredTo.telegram = (settings as any).chat_ids
        return { ok: true }
      },
    },
  )
  assert.equal(results.every((r) => r.status === 'sent'), true)
  assert.deepEqual(deliveredTo.email, ['two@example.com'])
  assert.deepEqual(deliveredTo.telegram, ['222222'])
})

test('smart high-throughput burst cooldown dispatches one final warning notice and enforces cooldown', async () => {
  const { startEventAlertDispatch, resetAlertTrackingForTests } = await import('./notifications.ts')
  resetAlertTrackingForTests()

  const store = new MemoryStore()
  store.setSetting('notifications', {
    alert_min_risk: 50,
    email: {
      enabled: true,
      alert_enabled: true,
      host: 'smtp.example.com',
      port: 587,
      tls: 'starttls',
      username: 'u@example.com',
      password: 'secret',
      sender: 'u@example.com',
      recipient: 'ops@example.com',
      recipients: ['ops@example.com'],
    },
    telegram: { enabled: false, token: '', chat_id: '' },
  })

  const baseEvent = store.insertEvent({
    ts: '2026-12-12T10:00:00Z',
    query: "' OR 1=1 --",
    prediction: 1,
    confidence: 0.95,
    verdict: 'Suspicious',
    attack_type: 'Tautology / Auth Bypass',
    source_ip: '198.51.100.12',
    method: 'GET',
    path: '/api/search',
    user_agent: 'test',
    country: null,
    region: null,
    city: null,
    lat: null,
    lon: null,
    source: 'monitor',
    log_source: 'Nginx Access',
    log_path: '/var/log/nginx/access.log',
    domain: 'shop.example.com',
    alerted: 0,
    detector: 'default-logistic',
    log_line: '',
  })

  let sentAlerts = 0
  let cooldownNotices = 0
  const sender: ChannelSender = async (_ch, _cfg, subject) => {
    if (/cooldown|paused/i.test(subject)) {
      cooldownNotices += 1
    } else {
      sentAlerts += 1
    }
    return { ok: true }
  }

  for (let i = 0; i < 10; i++) {
    const job = startEventAlertDispatch(store, baseEvent, { sender })
    assert.ok(job)
    assert.equal(job.channels[0].status, 'sending', `Expected alert #${i + 1} to send`)
  }
  await new Promise((r) => setTimeout(r, 25))
  assert.equal(sentAlerts, 10)
  assert.equal(cooldownNotices, 0)

  const eleventh = startEventAlertDispatch(store, baseEvent, { sender })
  assert.ok(eleventh)
  assert.equal(eleventh.channels[0].status, 'cooldown')
  await new Promise((r) => setTimeout(r, 25))
  assert.equal(cooldownNotices, 1, 'Expected exactly one final cooldown notice')

  const twelfth = startEventAlertDispatch(store, baseEvent, { sender })
  assert.ok(twelfth)
  assert.equal(twelfth.channels[0].status, 'cooldown')
  await new Promise((r) => setTimeout(r, 25))
  assert.equal(cooldownNotices, 1, 'Expected no duplicate cooldown notices while cooling down')
  assert.equal(sentAlerts, 10)
})

test('alert_min_risk threshold suppresses low-risk suspicious events and allows high-risk events', async () => {
  const { startEventAlertDispatch, validateAlertMinRisk, resetAlertTrackingForTests } = await import('./notifications.ts')
  resetAlertTrackingForTests()

  assert.equal(validateAlertMinRisk(75), 75)
  assert.equal(validateAlertMinRisk('88'), 88)
  assert.throws(() => validateAlertMinRisk(-5), /between 0 and 100/)
  assert.throws(() => validateAlertMinRisk(101), /between 0 and 100/)

  const store = new MemoryStore()
  store.setSetting('notifications', {
    alert_min_risk: 80,
    email: { enabled: false, host: '', port: 587, tls: 'starttls', username: '', password: '', sender: '', recipient: '' },
    telegram: {
      enabled: true,
      alert_enabled: true,
      token: '123456:ABCDEF_valid_bot_token_123456',
      chat_id: '987654321',
    },
  })

  const lowRisk = store.insertEvent({
    ts: '2026-12-12T10:00:00Z',
    query: "' OR 1=1",
    prediction: 1,
    confidence: 0.72,
    verdict: 'Suspicious',
    attack_type: 'Tautology / Auth Bypass',
    source_ip: '203.0.113.5',
    method: 'GET',
    path: '/items',
    user_agent: 'test',
    country: null,
    region: null,
    city: null,
    lat: null,
    lon: null,
    source: 'scanner',
    alerted: 0,
    detector: 'default-logistic',
    log_line: '',
  })

  const highRisk = { ...lowRisk, id: lowRisk.id + 1, confidence: 0.85 }
  const skippedJob = startEventAlertDispatch(store, lowRisk, { sender: async () => ({ ok: true }) })
  assert.equal(skippedJob, null, 'Events below alert_min_risk must not trigger alerts')

  const sentJob = startEventAlertDispatch(store, highRisk, { sender: async () => ({ ok: true }) })
  assert.ok(sentJob, 'Events meeting alert_min_risk must dispatch alerts')
  assert.equal(sentJob.channels[0].status, 'sending')
})

test('Email password strips spaces, SMTP & Telegram errors are distinct, and event origin/domain are extracted & formatted', async () => {
  const { validateChannelUpdate, formatSmtpError, formatTelegramError } = await import('./notifications.ts')
  const { parseRequestLine } = await import('./accesslog.ts')
  const { extractNginxAccessLogsWithDomains, extractApacheAccessLogsWithDomains } = await import('./logDiscovery.ts')
  const { formatAlertEmail, formatAlertTelegram, resolveEventOrigin } = await import('./messageTemplates.ts')

  const emailCfg = validateChannelUpdate(
    'email',
    {
      enabled: false,
      host: 'smtp.gmail.com',
      port: 587,
      tls: 'starttls',
      username: 'alerts@gmail.com',
      password: 'abcd efgh ijkl mnop',
      sender: 'alerts@gmail.com',
      recipients: ['ops@example.com'],
    },
    { enabled: false, host: '', port: 587, tls: 'starttls', username: '', password: '', sender: '', recipient: '' },
  ) as any
  assert.equal(emailCfg.password, 'abcdefghijklmnop')

  const smtpAuthErr = formatSmtpError({ responseCode: 535, response: '535-5.7.8 Username and Password not accepted' }, emailCfg)
  assert.match(smtpAuthErr, /SMTP authentication failed/i)
  assert.match(smtpAuthErr, /App Password/i)
  assert.equal(smtpAuthErr.toLowerCase().includes('telegram'), false)

  const smtpConnErr = formatSmtpError({ code: 'ECONNREFUSED' }, emailCfg)
  assert.match(smtpConnErr, /refused the connection/i)
  assert.equal(smtpConnErr.toLowerCase().includes('telegram'), false)

  const tgAuthErr = formatTelegramError(401, 'Unauthorized')
  assert.match(tgAuthErr, /bot token/i)
  const tgBlockErr = formatTelegramError(403, 'Forbidden: bot was blocked by the user')
  assert.match(tgBlockErr, /blocked|start/i)

  const vhostParsed = parseRequestLine(
    'shop.example.com:443 203.0.113.10 - - [12/Dec/2026:10:00:00 +0000] "GET /search?q=%27+OR+1%3D1 HTTP/1.1" 200 123 "-" "curl/8.0"',
  )
  assert.equal(vhostParsed?.domain, 'shop.example.com')

  const refererParsed = parseRequestLine(
    '203.0.113.11 - - [12/Dec/2026:10:00:00 +0000] "GET /login?u=admin%27-- HTTP/1.1" 200 123 "https://portal.example.org/signin" "Mozilla/5.0"',
  )
  assert.equal(refererParsed?.domain, 'portal.example.org')

  const nginxHits = extractNginxAccessLogsWithDomains(`
    server {
      server_name api.example.net www.api.example.net;
      access_log /var/log/nginx/api.access.log combined;
    }
  `)
  assert.deepEqual(nginxHits, [{ path: '/var/log/nginx/api.access.log', domain: 'api.example.net' }])

  const apacheHits = extractApacheAccessLogsWithDomains(`
    <VirtualHost *:443>
      ServerName billing.example.io
      CustomLog /var/log/apache2/billing_access.log combined
    </VirtualHost>
  `)
  assert.deepEqual(apacheHits, [{ path: '/var/log/apache2/billing_access.log', domain: 'billing.example.io' }])

  const sampleEv = {
    id: 1,
    ts: '2026-12-12T10:00:00Z',
    query: "' OR 1=1 --",
    prediction: 1 as const,
    confidence: 0.94,
    verdict: 'Suspicious',
    attack_type: 'Tautology / Auth Bypass',
    source_ip: '203.0.113.10',
    method: 'GET',
    path: '/search',
    user_agent: 'curl/8.0',
    country: 'US',
    region: null,
    city: null,
    lat: null,
    lon: null,
    source: 'monitor',
    log_source: 'Nginx Access',
    log_path: '/var/log/nginx/api.access.log',
    domain: 'api.example.net',
    alerted: 0 as const,
    detector: 'default-logistic',
    log_line: '',
  }
  assert.equal(resolveEventOrigin(sampleEv), 'Log Monitor - Nginx Access')
  assert.equal(resolveEventOrigin({ source: 'scanner' }), 'Query Scan')
  const emailMsg = formatAlertEmail(sampleEv)
  assert.match(emailMsg.html, /Nginx Access/)
  assert.match(emailMsg.html, /api\.example\.net/)
  assert.match(emailMsg.text, /Origin \/ Source: Log Monitor - Nginx Access/)
  assert.match(emailMsg.text, /Domain \/ Site: api\.example\.net/)
  const tgMsg = formatAlertTelegram(sampleEv)
  assert.match(tgMsg.compactHtml, /Nginx Access/)
  assert.match(tgMsg.compactHtml, /api\.example\.net/)
  assert.match(tgMsg.expandedHtml, /api\.example\.net/)
})

test('defaultChannels starts with empty Email credentials (matching Telegram) even if SMTP_PASSWORD env var exists', async () => {
  const { defaultChannels } = await import('./notifications.ts')
  const prevPass = process.env.SMTP_PASSWORD
  const prevUser = process.env.SMTP_USER
  const prevEnabled = process.env.ALERTS_ENABLED
  try {
    process.env.SMTP_PASSWORD = 'placeholder_env_password'
    process.env.SMTP_USER = 'placeholder@example.com'
    process.env.ALERTS_ENABLED = 'true'
    const cfg = defaultChannels()
    assert.equal(cfg.email.enabled, false)
    assert.equal(cfg.email.password, '')
    assert.equal(cfg.email.username, '')
    assert.equal(cfg.email.sender, '')
    assert.deepEqual(cfg.email.recipients, [])
    assert.equal(cfg.telegram.enabled, false)
    assert.equal(cfg.telegram.token, '')
  } finally {
    if (prevPass === undefined) delete process.env.SMTP_PASSWORD
    else process.env.SMTP_PASSWORD = prevPass
    if (prevUser === undefined) delete process.env.SMTP_USER
    else process.env.SMTP_USER = prevUser
    if (prevEnabled === undefined) delete process.env.ALERTS_ENABLED
    else process.env.ALERTS_ENABLED = prevEnabled
  }
})

test('per-channel alert_min_risk and alert_sources route alerts independently to Email vs Telegram', async () => {
  const { startEventAlertDispatch, validateAlertToggle, resetAlertTrackingForTests } = await import('./notifications.ts')
  resetAlertTrackingForTests()

  const store = new MemoryStore()
  const disabledEmail = {
    enabled: false,
    alert_enabled: false,
    host: 'smtp.example.com',
    port: 587,
    tls: 'starttls' as const,
    username: 'u@example.com',
    password: 'secret',
    sender: 'u@example.com',
    recipient: 'ops@example.com',
    recipients: ['ops@example.com'],
  }

  // Disabled channel cannot configure notification rules or turn alerts on
  assert.throws(
    () => validateAlertToggle('email', undefined, disabledEmail, undefined, { alertMinRisk: 70 }),
    /Enable the Email connection first/i,
  )
  assert.throws(
    () => validateAlertToggle('email', true, disabledEmail),
    /Enable the Email connection first/i,
  )

  const enabledEmail = validateAlertToggle(
    'email',
    true,
    { ...disabledEmail, enabled: true },
    ['ops@example.com'],
    { alertMinRisk: 85, alertSources: ['query_scan'] },
  )
  const enabledTelegram = validateAlertToggle(
    'telegram',
    true,
    {
      enabled: true,
      alert_enabled: false,
      token: '123456:ABCDEF_valid_bot_token_123456',
      chat_id: '987654321',
      chat_ids: ['987654321'],
      recipients: [{ chat_id: '987654321', name: 'SecOps' }],
    },
    ['987654321'],
    { alertMinRisk: 55, alertSources: ['log:/var/log/nginx/access.log'] },
  )

  store.setSetting('notifications', {
    alert_min_risk: 50,
    email: enabledEmail,
    telegram: enabledTelegram,
  })

  const dispatched: Array<{ channel: string; query: string }> = []
  const sender: ChannelSender = async (ch, _cfg, _subject, text) => {
    dispatched.push({ channel: ch, query: text })
    return { ok: true }
  }

  // 1) Query Scan @ 70% risk: below Email's 85% and source doesn't match Telegram's nginx log -> neither fires
  const lowScanJob = startEventAlertDispatch(
    store,
    {
      ts: '2026-12-17T08:00:00Z',
      query: "' OR 1=1 --",
      prediction: 1,
      confidence: 0.7,
      verdict: 'Suspicious',
      attack_type: 'Tautology / Auth Bypass',
      source_ip: '203.0.113.1',
      method: 'GET',
      path: '/search',
      user_agent: 'test',
      country: null,
      region: null,
      city: null,
      lat: null,
      lon: null,
      source: 'scanner',
      log_source: 'Query Scan',
      alerted: 0,
      detector: 'default-logistic',
      log_line: '',
    },
    { sender },
  )
  assert.equal(lowScanJob, null)

  // 2) Query Scan @ 90% risk -> only Email fires (matches query_scan and >= 85%)
  const highScanJob = startEventAlertDispatch(
    store,
    {
      ts: '2026-12-17T08:01:00Z',
      query: "' UNION SELECT 1,2--",
      prediction: 1,
      confidence: 0.9,
      verdict: 'Suspicious',
      attack_type: 'Union-based',
      source_ip: '203.0.113.2',
      method: 'GET',
      path: '/search',
      user_agent: 'test',
      country: null,
      region: null,
      city: null,
      lat: null,
      lon: null,
      source: 'scanner',
      log_source: 'Query Scan',
      alerted: 0,
      detector: 'default-logistic',
      log_line: '',
    },
    { sender },
  )
  assert.ok(highScanJob)
  assert.deepEqual(highScanJob.channels.map((c) => c.channel), ['email'])

  // 3) Nginx Access @ 60% risk -> only Telegram fires (matches nginx log and >= 55%)
  const nginxJob = startEventAlertDispatch(
    store,
    {
      ts: '2026-12-17T08:02:00Z',
      query: "' AND SLEEP(5)--",
      prediction: 1,
      confidence: 0.6,
      verdict: 'Suspicious',
      attack_type: 'Time-based Blind',
      source_ip: '203.0.113.3',
      method: 'GET',
      path: '/login',
      user_agent: 'test',
      country: null,
      region: null,
      city: null,
      lat: null,
      lon: null,
      source: 'monitor',
      log_source: 'Nginx Access',
      log_path: '/var/log/nginx/access.log',
      alerted: 0,
      detector: 'default-logistic',
      log_line: '',
    },
    { sender },
  )
  assert.ok(nginxJob)
  assert.deepEqual(nginxJob.channels.map((c) => c.channel), ['telegram'])

  await new Promise((r) => setTimeout(r, 25))
  assert.equal(dispatched.filter((d) => d.channel === 'email').length, 1)
  assert.equal(dispatched.filter((d) => d.channel === 'telegram').length, 1)
})

