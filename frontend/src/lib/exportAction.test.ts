import assert from 'node:assert/strict'
import test from 'node:test'
import { getExportActionState, toggleExportFormat } from './exportAction.ts'

test('toggleExportFormat adds and removes formats cleanly', () => {
  let formats = toggleExportFormat([], 'csv')
  assert.deepEqual(formats, ['csv'])
  formats = toggleExportFormat(formats, 'pdf')
  assert.deepEqual(formats, ['csv', 'pdf'])
  formats = toggleExportFormat(formats, 'csv')
  assert.deepEqual(formats, ['pdf'])
})

test('getExportActionState disables confirm when no format or no delivery mode is active', () => {
  const noFormat = getExportActionState([], { browser: true, telegram: false, email: false })
  assert.equal(noFormat.disabled, true)
  assert.equal(noFormat.label, 'Download')

  const noMode = getExportActionState(['json'], { browser: false, telegram: false, email: false })
  assert.equal(noMode.disabled, true)
  assert.equal(noMode.label, 'Confirm')

  const neither = getExportActionState([], { browser: false, telegram: false, email: false })
  assert.equal(neither.disabled, true)
  assert.equal(neither.label, 'Confirm')
})

test('getExportActionState maps delivery mode combinations to Download, Send, and Download & Send', () => {
  const browserOnly = getExportActionState(['csv'], { browser: true, telegram: false, email: false })
  assert.equal(browserOnly.disabled, false)
  assert.equal(browserOnly.label, 'Download')

  const telegramOnly = getExportActionState(['pdf'], { browser: false, telegram: true, email: false })
  assert.equal(telegramOnly.disabled, false)
  assert.equal(telegramOnly.label, 'Send')

  const emailOnly = getExportActionState(['json'], { browser: false, telegram: false, email: true })
  assert.equal(emailOnly.disabled, false)
  assert.equal(emailOnly.label, 'Send')

  const telegramAndEmail = getExportActionState(['csv', 'json'], { browser: false, telegram: true, email: true })
  assert.equal(telegramAndEmail.disabled, false)
  assert.equal(telegramAndEmail.label, 'Send')

  const browserAndTelegram = getExportActionState(['pdf'], { browser: true, telegram: true, email: false })
  assert.equal(browserAndTelegram.disabled, false)
  assert.equal(browserAndTelegram.label, 'Download & Send')

  const browserAndEmail = getExportActionState(['csv'], { browser: true, telegram: false, email: true })
  assert.equal(browserAndEmail.disabled, false)
  assert.equal(browserAndEmail.label, 'Download & Send')

  const allModes = getExportActionState(['csv', 'json', 'pdf'], { browser: true, telegram: true, email: true })
  assert.equal(allModes.disabled, false)
  assert.equal(allModes.label, 'Download & Send')
})
