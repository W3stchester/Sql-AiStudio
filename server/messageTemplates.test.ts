import assert from 'node:assert/strict'
import test from 'node:test'
import {
  EMAIL_BRAND_ICON_CID,
  EMAIL_BRAND_ICON_FILENAME,
  escapeHtml,
  formatAlertEmail,
  formatAlertTelegram,
  formatCooldownNoticeEmail,
  formatExportEmail,
  formatExportTelegram,
  getEmailBrandIconPng,
} from './messageTemplates.ts'
import { buildSmtpAttachments } from './notifications.ts'

test('formatAlertEmail generates enterprise web-style HTML email and escapes untrusted payload characters', () => {
  const rendered = formatAlertEmail({
    ts: '2026-12-09T15:00:00Z',
    query: `<script>alert('xss')</script>' OR 1=1 --`,
    prediction: 1,
    confidence: 0.989,
    verdict: 'Suspicious',
    attack_type: 'Tautology / Auth Bypass',
    source_ip: '203.0.113.24',
    method: 'POST',
    path: '/login',
    user_agent: 'sqlmap/1.8',
    country: 'US',
    region: 'California',
    city: 'San Jose',
    lat: 37.33,
    lon: -121.88,
    source: 'access_log',
    alerted: 0,
    detector: 'default-logistic',
    log_line: null,
  })

  assert.ok(rendered.subject.includes('CRITICAL'))
  assert.ok(rendered.subject.includes('98.9%'))
  assert.ok(rendered.html.includes('<!doctype html>'))
  assert.ok(rendered.html.includes('SQL<span style="color:#60a5fa;">-Sniffer</span>'))
  assert.ok(
    rendered.html.includes(`src="cid:${EMAIL_BRAND_ICON_CID}"`),
    'alert email header should embed the shield icon via inline CID image',
  )
  assert.ok(
    !rendered.html.includes('>S</span>'),
    'alert email header must not fall back to the legacy letter S badge',
  )
  assert.ok(rendered.html.includes('Default Logistic Regression'))
  assert.ok(!rendered.html.includes('<script>alert('), 'raw script tag must be HTML-escaped')
  assert.ok(rendered.html.includes('&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;'))
  assert.ok(rendered.text.includes('Captured Payload:'))
})

test('formatAlertTelegram generates compact summary and expanded full-details views with glass-button labels', () => {
  const tg = formatAlertTelegram({
    ts: '2026-12-09T15:00:00Z',
    query: `' UNION SELECT password FROM users --`,
    prediction: 1,
    confidence: 0.963,
    verdict: 'Suspicious',
    attack_type: 'Union-based',
    source_ip: '198.51.100.18',
    method: 'GET',
    path: '/catalog',
    user_agent: 'curl/8.0',
    country: 'DE',
    region: 'Berlin',
    city: 'Berlin',
    lat: null,
    lon: null,
    source: 'scanner',
    alerted: 0,
    detector: 'default-svm',
    log_line: null,
  })

  assert.ok(tg.compactHtml.includes('Union-based'))
  assert.ok(tg.compactHtml.includes('198.51.100.18'))
  assert.ok(!tg.compactHtml.includes('UNION SELECT password'), 'compact alert should stay concise without full SQL payload')
  assert.ok(tg.expandedHtml.includes('UNION SELECT password'))
  assert.ok(tg.expandedHtml.includes('Default Linear SVM'))
  assert.ok(tg.expandedHtml.includes('Berlin, Berlin, DE'))
  assert.equal(tg.expandButtonLabel, '🔍 Show details')
  assert.equal(tg.collapseButtonLabel, '▲ Hide details')
})

test('formatExportEmail and formatExportTelegram render structured KPI summaries and attachment lists', () => {
  const meta = {
    kind: 'backup' as const,
    trigger: 'scheduled' as const,
    totalRecords: 42,
    suspiciousCount: 12,
    normalCount: 30,
    alertedCount: 5,
    peakRiskPct: 99.1,
    topAttackTypes: [{ type: 'Union-based', count: 7 }],
    topSourceIps: [{ ip: '203.0.113.24', count: 5 }],
    scheduleSummary: 'Daily at 02:00 Tehran',
    files: [
      { filename: 'SQL-Sniffer_2026-12-09_19-30-00.json', format: 'json' as const, sizeBytes: 18432 },
      { filename: 'SQL-Sniffer_2026-12-09_19-30-00.csv', format: 'csv' as const, sizeBytes: 6144 },
    ],
    generatedAt: new Date('2026-12-09T16:00:00Z'),
  }

  const email = formatExportEmail(meta)
  assert.ok(email.subject.includes('Scheduled Records Backup'))
  assert.ok(email.html.includes('SQL-Sniffer_2026-12-09_19-30-00.json'))
  assert.ok(email.html.includes('Daily at 02:00 Tehran'))

  const tg = formatExportTelegram(meta)
  assert.ok(tg.compactHtml.includes('Scheduled Backup'))
  assert.ok(tg.compactHtml.includes('JSON, CSV'))
  assert.ok(tg.expandedHtml.includes('Union-based (7)'))
  assert.ok(tg.expandedHtml.includes('SQL-Sniffer_2026-12-09_19-30-00.csv'))
  assert.equal(escapeHtml('<b>&"</b>'), '&lt;b&gt;&amp;&quot;&lt;/b&gt;')
})

test('email shield brand icon PNG is valid and automatically attached inline for HTML emails', () => {
  const png = getEmailBrandIconPng()
  assert.ok(Buffer.isBuffer(png))
  assert.ok(png.length > 500)
  // Standard PNG file signature: 89 50 4E 47 0D 0A 1A 0A
  assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])

  const cooldown = formatCooldownNoticeEmail({
    channelLabel: 'Email',
    burstCount: 15,
    windowSeconds: 60,
    cooldownSeconds: 300,
    lastSourceIp: '203.0.113.24',
    lastDomain: 'api.example.com',
    triggeredAt: new Date('2026-12-09T16:00:00Z'),
  })
  assert.ok(cooldown.html.includes(`src="cid:${EMAIL_BRAND_ICON_CID}"`))
  assert.ok(!cooldown.html.includes('>S</span>'))

  const withInlineOnly = buildSmtpAttachments(cooldown.html)
  assert.ok(withInlineOnly)
  assert.equal(withInlineOnly.length, 1)
  assert.equal(withInlineOnly[0].filename, EMAIL_BRAND_ICON_FILENAME)
  assert.equal(withInlineOnly[0].cid, EMAIL_BRAND_ICON_CID)
  assert.equal(withInlineOnly[0].contentType, 'image/png')
  assert.equal(withInlineOnly[0].contentDisposition, 'inline')
  assert.equal(withInlineOnly[0].content.equals(png), true)

  const withInlineAndExport = buildSmtpAttachments(cooldown.html, [
    { filename: 'report.csv', format: 'csv', content: Buffer.from('a,b\n1,2\n'), mimeType: 'text/csv' },
  ])
  assert.ok(withInlineAndExport)
  assert.equal(withInlineAndExport.length, 2)
  assert.equal(withInlineAndExport[0].cid, EMAIL_BRAND_ICON_CID)
  assert.equal(withInlineAndExport[1].filename, 'report.csv')
  assert.equal(withInlineAndExport[1].cid, undefined)

  // Plain-text or unrelated HTML should not include the inline shield image
  assert.equal(buildSmtpAttachments(undefined), undefined)
  assert.equal(buildSmtpAttachments('<p>Plain HTML without brand icon</p>'), undefined)
})

