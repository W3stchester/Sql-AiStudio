export type ExportFormat = 'csv' | 'json' | 'pdf'

export interface ExportDeliveryModes {
  browser: boolean
  telegram: boolean
  email: boolean
}

export interface ExportActionState {
  disabled: boolean
  label: 'Confirm' | 'Download' | 'Send' | 'Download & Send'
  busyLabel: 'Preparing…' | 'Downloading…' | 'Sending…' | 'Downloading & Sending…'
  hasBrowser: boolean
  hasSend: boolean
}

export const DEFAULT_DELIVERY_MODES: ExportDeliveryModes = {
  browser: true,
  telegram: false,
  email: false,
}

export function toggleExportFormat(selected: readonly ExportFormat[], format: ExportFormat): ExportFormat[] {
  return selected.includes(format)
    ? selected.filter((item) => item !== format)
    : [...selected, format]
}

export function getExportActionState(
  selectedFormats: readonly ExportFormat[],
  modes: ExportDeliveryModes,
): ExportActionState {
  const hasBrowser = modes.browser
  const hasSend = modes.telegram || modes.email
  const hasAnyMode = hasBrowser || hasSend
  const disabled = selectedFormats.length === 0 || !hasAnyMode

  if (hasBrowser && hasSend) {
    return {
      disabled,
      label: 'Download & Send',
      busyLabel: 'Downloading & Sending…',
      hasBrowser,
      hasSend,
    }
  }
  if (hasSend) {
    return {
      disabled,
      label: 'Send',
      busyLabel: 'Sending…',
      hasBrowser,
      hasSend,
    }
  }
  if (hasBrowser) {
    return {
      disabled,
      label: 'Download',
      busyLabel: 'Downloading…',
      hasBrowser,
      hasSend,
    }
  }
  return {
    disabled: true,
    label: 'Confirm',
    busyLabel: 'Preparing…',
    hasBrowser: false,
    hasSend: false,
  }
}
