import { jsPDF } from 'jspdf'
import autoTable from 'jspdf-autotable'
import regularFont from '../assets/Vazirmatn-Regular.ttf?url'
import type { ScanEvent } from '../types'
import { resolveEventOrigin } from './eventExportData'
import type { EventQuery } from './eventFilters'
import { absoluteTime } from './format'
import { formatPayloadPreview, resolveModelName, summarizeAppliedFilters, summarizeReport } from './reportSummary'

type RGB = [number, number, number]

interface ToneStyle {
  fill: RGB
  border: RGB
  text: RGB
  solid: RGB
}

const C = {
  canvas: [11, 14, 20] as RGB,
  topbar: [14, 18, 26] as RGB,
  panel: [18, 22, 31] as RGB,
  panelAlt: [21, 27, 38] as RGB,
  panelElev: [24, 31, 44] as RGB,
  track: [30, 39, 56] as RGB,
  border: [38, 49, 70] as RGB,
  borderSoft: [29, 38, 55] as RGB,
  text: [241, 245, 249] as RGB,
  textSec: [203, 213, 225] as RGB,
  muted: [139, 149, 167] as RGB,
  dim: [100, 112, 132] as RGB,
}

const TONES: Record<'blue' | 'rose' | 'mint' | 'amber' | 'sky' | 'neutral', ToneStyle> = {
  blue: {
    fill: [21, 37, 64],
    border: [48, 96, 178],
    text: [147, 197, 253],
    solid: [59, 130, 246],
  },
  rose: {
    fill: [44, 20, 31],
    border: [126, 38, 58],
    text: [253, 164, 175],
    solid: [244, 63, 94],
  },
  mint: {
    fill: [15, 40, 35],
    border: [26, 108, 82],
    text: [110, 231, 183],
    solid: [16, 185, 129],
  },
  amber: {
    fill: [44, 34, 17],
    border: [132, 92, 24],
    text: [252, 211, 77],
    solid: [245, 158, 11],
  },
  sky: {
    fill: [17, 37, 54],
    border: [36, 104, 148],
    text: [125, 211, 252],
    solid: [56, 189, 248],
  },
  neutral: {
    fill: [23, 30, 43],
    border: [46, 58, 80],
    text: [203, 213, 225],
    solid: [148, 163, 184],
  },
}

const ATTACK_BAR_TONES: RGB[] = [
  [56, 189, 248],
  [129, 140, 248],
  [245, 158, 11],
  [244, 63, 94],
  [148, 163, 184],
]

function setFill(doc: jsPDF, rgb: RGB) {
  doc.setFillColor(rgb[0], rgb[1], rgb[2])
}

function setStroke(doc: jsPDF, rgb: RGB) {
  doc.setDrawColor(rgb[0], rgb[1], rgb[2])
}

function setText(doc: jsPDF, rgb: RGB) {
  doc.setTextColor(rgb[0], rgb[1], rgb[2])
}

function drawCard(doc: jsPDF, x: number, y: number, w: number, h: number, fill: RGB = C.panel) {
  setFill(doc, fill)
  setStroke(doc, C.border)
  doc.setLineWidth(0.24)
  doc.roundedRect(x, y, w, h, 2.4, 2.4, 'FD')
}

function drawProgressBar(doc: jsPDF, x: number, y: number, w: number, h: number, pct: number, color: RGB) {
  const clamped = Math.max(0, Math.min(100, pct))
  setFill(doc, C.track)
  doc.roundedRect(x, y, w, h, h / 2, h / 2, 'F')
  if (clamped > 0) {
    const fillW = Math.max(h, (w * clamped) / 100)
    setFill(doc, color)
    doc.roundedRect(x, y, Math.min(w, fillW), h, h / 2, h / 2, 'F')
  }
}

function measurePill(doc: jsPDF, text: string, fontSize: number, padX = 2.6, maxW?: number): { text: string; w: number } {
  doc.setFont('Vazirmatn', 'normal').setFontSize(fontSize)
  let out = text
  if (maxW && doc.getTextWidth(out) + padX * 2 > maxW) {
    while (out.length > 2 && doc.getTextWidth(out + '…') + padX * 2 > maxW) {
      out = out.slice(0, -1)
    }
    out = out.trimEnd() + '…'
  }
  const w = doc.getTextWidth(out) + padX * 2
  return { text: out, w }
}

function drawBadge(
  doc: jsPDF,
  x: number,
  y: number,
  label: string,
  tone: ToneStyle,
  opts?: { fontSize?: number; h?: number; padX?: number; maxW?: number; alignRight?: boolean },
): number {
  const fontSize = opts?.fontSize ?? 7.2
  const h = opts?.h ?? 5.2
  const padX = opts?.padX ?? 2.5
  const { text, w } = measurePill(doc, label, fontSize, padX, opts?.maxW)
  const drawX = opts?.alignRight ? x - w : x

  setFill(doc, tone.fill)
  setStroke(doc, tone.border)
  doc.setLineWidth(0.2)
  doc.roundedRect(drawX, y, w, h, 1.3, 1.3, 'FD')

  doc.setFont('Vazirmatn', 'normal').setFontSize(fontSize)
  setText(doc, tone.text)
  doc.text(text, drawX + w / 2, y + h / 2 + fontSize * 0.12, { align: 'center' })
  return w
}

function drawKvChip(
  doc: jsPDF,
  x: number,
  y: number,
  key: string,
  value: string,
  tone: ToneStyle,
  opts?: { h?: number; fontSize?: number },
): number {
  const fontSize = opts?.fontSize ?? 7.0
  const h = opts?.h ?? 5.4
  const padX = 2.4
  const gap = 1.8
  doc.setFont('Vazirmatn', 'normal').setFontSize(fontSize)
  const keyW = doc.getTextWidth(key)
  const valW = doc.getTextWidth(value)
  const totalW = padX * 2 + keyW + gap + valW

  setFill(doc, tone.fill)
  setStroke(doc, tone.border)
  doc.setLineWidth(0.2)
  doc.roundedRect(x, y, totalW, h, 1.3, 1.3, 'FD')

  const baseline = y + h / 2 + fontSize * 0.12
  setText(doc, tone.text)
  doc.text(key, x + padX, baseline)
  setText(doc, C.text)
  doc.text(value, x + padX + keyW + gap, baseline)
  return totalW
}

function riskTone(riskPct: number): ToneStyle {
  if (riskPct >= 90) return TONES.rose
  if (riskPct >= 70) return TONES.amber
  if (riskPct >= 50) return TONES.blue
  return TONES.mint
}

function drawPageChrome(doc: jsPDF, width: number, height: number, totalEvents: number, generated: string) {
  // Full dark obsidian canvas
  setFill(doc, C.canvas)
  doc.rect(0, 0, width, height, 'F')

  // Top header bar
  setFill(doc, C.topbar)
  doc.rect(0, 0, width, 18.5, 'F')
  setStroke(doc, C.border)
  doc.setLineWidth(0.25)
  doc.line(0, 18.5, width, 18.5)

  // Brand emblem (rounded blue shield mark matching topbar)
  setFill(doc, TONES.blue.solid)
  doc.roundedRect(11, 5.4, 7.6, 7.6, 1.8, 1.8, 'F')
  setStroke(doc, [255, 255, 255])
  doc.setLineWidth(0.45)
  // Crisp minimalist shield contour inside emblem
  doc.lines(
    [
      [2.0, 0.7],
      [0, 1.9],
      [-2.0, 1.6],
      [-2.0, -1.6],
      [0, -1.9],
    ],
    14.8,
    7.1,
    [1, 1],
    'S',
    true,
  )

  // Brand title & breadcrumb
  doc.setFont('Vazirmatn', 'normal').setFontSize(12)
  setText(doc, C.text)
  doc.text('SQL', 21.2, 10.6)
  const sqlW = doc.getTextWidth('SQL')
  setText(doc, TONES.blue.text)
  doc.text('-Sniffer', 21.2 + sqlW, 10.6)

  const brandEnd = 21.2 + sqlW + doc.getTextWidth('-Sniffer') + 3.5
  setStroke(doc, C.border)
  doc.setLineWidth(0.28)
  doc.line(brandEnd, 6.4, brandEnd, 12.1)

  doc.setFontSize(8.8)
  setText(doc, C.muted)
  doc.text('Workspace  /', brandEnd + 3.5, 10.3)
  const crumbW = doc.getTextWidth('Workspace  /')
  setText(doc, C.text)
  doc.text('Security Detection Report', brandEnd + 3.5 + crumbW + 1.8, 10.3)

  // Right metadata labels in topbar
  let cursorRight = width - 11
  const genW = drawBadge(doc, cursorRight, 6.6, generated + ' - Tehran', TONES.neutral, {
    fontSize: 7.2,
    h: 5.4,
    padX: 2.6,
    alignRight: true,
  })
  cursorRight -= genW + 2.4
  drawBadge(doc, cursorRight, 6.6, totalEvents.toLocaleString() + ' Events', TONES.blue, {
    fontSize: 7.2,
    h: 5.4,
    padX: 2.6,
    alignRight: true,
  })
}

function fitText(doc: jsPDF, text: string, fontSize: number, maxW: number): string {
  doc.setFont('Vazirmatn', 'normal').setFontSize(fontSize)
  if (doc.getTextWidth(text) <= maxW) return text
  const ellW = doc.getTextWidth('…')
  const targetW = Math.max(0, maxW - ellW)
  let lo = 1
  let hi = text.length - 1
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1
    if (doc.getTextWidth(text.slice(0, mid)) <= targetW) lo = mid
    else hi = mid - 1
  }
  return text.slice(0, lo).trimEnd() + '…'
}

let cachedFontBase64: Promise<string> | null = null
let cachedFlagsModule: Promise<Record<string, string>> | null = null
const flagImageCache = new Map<string, string>()

function loadFontBase64(signal?: AbortSignal): Promise<string> {
  if (!cachedFontBase64) {
    cachedFontBase64 = (async () => {
      const response = await fetch(regularFont)
      if (!response.ok) throw new Error('Could not load the report font')
      const fontBytes = new Uint8Array(await response.arrayBuffer())
      let fontData = ''
      for (let start = 0; start < fontBytes.length; start += 8192) {
        fontData += String.fromCharCode(...fontBytes.subarray(start, start + 8192))
      }
      return btoa(fontData)
    })().catch((err) => {
      cachedFontBase64 = null
      throw err
    })
  }
  if (!signal) return cachedFontBase64
  return new Promise<string>((resolve, reject) => {
    if (signal.aborted) {
      reject(new DOMException('Aborted', 'AbortError'))
      return
    }
    const onAbort = () => reject(new DOMException('Aborted', 'AbortError'))
    signal.addEventListener('abort', onAbort, { once: true })
    cachedFontBase64!.then(
      (val) => {
        signal.removeEventListener('abort', onAbort)
        resolve(val)
      },
      (err) => {
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

function loadFlagsModule(): Promise<Record<string, string>> {
  if (!cachedFlagsModule) {
    cachedFlagsModule = import('country-flag-icons/string/3x2').then(
      (mod) => mod as unknown as Record<string, string>,
    ).catch((err) => {
      cachedFlagsModule = null
      throw err
    })
  }
  return cachedFlagsModule
}

export function preloadReportAssets() {
  void loadFontBase64().catch(() => {})
  void loadFlagsModule().catch(() => {})
}

async function svgToPngDataUrl(svg: string): Promise<string | null> {
  if (typeof document === 'undefined' || typeof Image === 'undefined') return null
  return new Promise((resolve) => {
    let settled = false
    const done = (val: string | null) => {
      if (settled) return
      settled = true
      window.clearTimeout(timer)
      resolve(val)
    }
    const timer = window.setTimeout(() => done(null), 1500)
    const img = new Image()
    img.onload = () => {
      try {
        const canvas = document.createElement('canvas')
        canvas.width = 60
        canvas.height = 40
        const ctx = canvas.getContext('2d')
        if (!ctx) {
          done(null)
          return
        }
        ctx.drawImage(img, 0, 0, 60, 40)
        done(canvas.toDataURL('image/png'))
      } catch {
        done(null)
      }
    }
    img.onerror = () => done(null)
    const sizedSvg = svg.replace(/<svg\b([^>]*)>/i, (full, attrs: string) =>
      /\bwidth=/.test(attrs) && /\bheight=/.test(attrs) ? full : `<svg${attrs} width="60" height="40">`,
    )
    img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(sizedSvg)
  })
}

async function loadFlagImages(events: ScanEvent[]): Promise<Map<string, string>> {
  const needed: string[] = []
  const seen = new Set<string>()
  for (const ev of events) {
    const code = ev.country?.trim().toUpperCase()
    if (code && /^[A-Z]{2}$/.test(code) && code !== 'ZZ' && !seen.has(code)) {
      seen.add(code)
      if (!flagImageCache.has(code)) needed.push(code)
    }
  }
  if (needed.length) {
    try {
      const flags = await loadFlagsModule()
      await Promise.all(
        needed.map(async (code) => {
          const svg = flags[code]
          if (!svg) return
          const png = await svgToPngDataUrl(svg)
          if (png) flagImageCache.set(code, png)
        }),
      )
    } catch {
      // Fallback to vector globe icon if flag assets are unavailable
    }
  }
  return flagImageCache
}

function drawFlagOrGlobe(doc: jsPDF, x: number, y: number, country: string | null | undefined, flagImages: Map<string, string>) {
  const w = 4.4
  const h = 3.0
  const code = country?.trim().toUpperCase() ?? ''
  const png = flagImages.get(code)
  if (png) {
    doc.addImage(png, 'PNG', x, y, w, h, 'flag-' + code, 'FAST')
    setStroke(doc, C.border)
    doc.setLineWidth(0.16)
    doc.rect(x, y, w, h, 'S')
  } else {
    setFill(doc, C.panelElev)
    setStroke(doc, C.border)
    doc.setLineWidth(0.18)
    doc.roundedRect(x, y, w, h, 0.5, 0.5, 'FD')
    setStroke(doc, C.dim)
    doc.setLineWidth(0.18)
    doc.circle(x + w / 2, y + h / 2, 0.95, 'S')
    doc.line(x + w / 2 - 0.9, y + h / 2, x + w / 2 + 0.9, y + h / 2)
  }
}

function drawRoundedContainerFrame(doc: jsPDF, x: number, y: number, w: number, h: number, r = 2.4) {
  // Mask the 4 outer corner triangles outside the rounded arc using exact cubic Bezier cutouts
  const o = 0.25
  const k = 0.55228475 * r
  setFill(doc, C.canvas)
  // Top-left
  doc.lines([[r + o, 0], [0, o], [-k, 0, -r, r - k, -r, r], [-o, 0]], x - o, y - o, [1, 1], 'F', true)
  // Top-right
  doc.lines([[0, r + o], [-o, 0], [0, -k, -(r - k), -r, -r, -r], [0, -o]], x + w + o, y - o, [1, 1], 'F', true)
  // Bottom-right
  doc.lines([[-(r + o), 0], [0, -o], [k, 0, r, -(r - k), r, -r], [o, 0]], x + w + o, y + h + o, [1, 1], 'F', true)
  // Bottom-left
  doc.lines([[0, -(r + o)], [o, 0], [0, k, r - k, r, r, r], [0, o]], x - o, y + h + o, [1, 1], 'F', true)

  // Crisp single outer border matching the rest of the cards
  setStroke(doc, C.border)
  doc.setLineWidth(0.24)
  doc.roundedRect(x, y, w, h, r, r, 'S')
}

export async function eventReport(
  events: ScanEvent[],
  signal?: AbortSignal,
  modelNames?: Record<string, string>,
  filters?: EventQuery,
): Promise<Blob> {
  const [fontBase64, flagImages] = await Promise.all([
    loadFontBase64(signal),
    loadFlagImages(events),
  ])

  const doc = new jsPDF({ orientation: 'landscape', unit: 'mm', format: 'a4', compress: true, putOnlyUsedFonts: true })
  doc.addFileToVFS('Vazirmatn-Regular.ttf', fontBase64)
  doc.addFont('Vazirmatn-Regular.ttf', 'Vazirmatn', 'normal')
  doc.setProperties({
    title: 'SQL-Sniffer | Security Detection Report',
    subject: 'SQL injection detection summary and recorded events',
    creator: 'SQL-Sniffer',
  })

  const width = doc.internal.pageSize.getWidth() // 297mm
  const height = doc.internal.pageSize.getHeight() // 210mm
  const marginX = 11
  const contentW = width - marginX * 2 // 275mm
  const generated = absoluteTime(new Date().toISOString())
  const summary = summarizeReport(events)
  const appliedFilters = summarizeAppliedFilters(filters)

  // ---- Page 1 Chrome & Executive Summary Cards ----
  drawPageChrome(doc, width, height, summary.total, generated)

  // Row 1: 4 Executive KPI Cards (Total records on the far left, no percentage or progress bar)
  const kpiY = 23
  const kpiH = 26
  const gap = 4
  const kpiW = (contentW - gap * 3) / 4

  const kpis: {
    title: string
    value: string
    badge?: string
    sub: string
    sub2?: string
    pct?: number
    tone: ToneStyle
  }[] = [
    {
      title: 'Total records',
      value: summary.total.toLocaleString(),
      sub: summary.topSourceIps.length + ' flagged source IPs - Peak ' + summary.peakRisk.toFixed(0) + '%',
      sub2: summary.suspicious.toLocaleString() + ' flagged - ' + summary.normal.toLocaleString() + ' normal',
      tone: TONES.sky,
    },
    {
      title: 'Flagged requests',
      value: summary.suspicious.toLocaleString(),
      badge: summary.attackRate.toFixed(1) + '%',
      sub: summary.suspicious ? 'Avg risk ' + summary.avgSuspiciousRisk.toFixed(1) + '%' : 'No threats detected',
      pct: summary.attackRate,
      tone: TONES.rose,
    },
    {
      title: 'Normal traffic',
      value: summary.normal.toLocaleString(),
      badge: summary.normalShare.toFixed(1) + '%',
      sub: 'Classified benign',
      pct: summary.normalShare,
      tone: TONES.mint,
    },
    {
      title: 'Alerts dispatched',
      value: summary.alerted.toLocaleString(),
      badge: summary.alertCoverage.toFixed(0) + '% cov',
      sub: 'Of flagged requests',
      pct: summary.alertCoverage,
      tone: TONES.amber,
    },
  ]

  kpis.forEach((kpi, index) => {
    const x = marginX + index * (kpiW + gap)
    drawCard(doc, x, kpiY, kpiW, kpiH)

    doc.setFont('Vazirmatn', 'normal').setFontSize(8)
    setText(doc, C.muted)
    doc.text(kpi.title, x + 4.2, kpiY + 5.8)

    if (kpi.badge) {
      drawBadge(doc, x + kpiW - 4, kpiY + 2.6, kpi.badge, kpi.tone, {
        fontSize: 6.8,
        h: 4.8,
        padX: 2.1,
        alignRight: true,
      })
    }

    doc.setFontSize(16.5)
    setText(doc, kpi.tone.text)
    doc.text(kpi.value, x + 4.2, kpiY + 15.2)

    doc.setFontSize(7.2)
    setText(doc, C.dim)
    doc.text(kpi.sub, x + 4.2, kpiY + 20.1)

    if (kpi.pct !== undefined) {
      drawProgressBar(doc, x + 4.2, kpiY + 22.3, kpiW - 8.4, 1.4, kpi.pct, kpi.tone.solid)
    } else if (kpi.sub2) {
      doc.setFontSize(6.9)
      setText(doc, C.muted)
      doc.text(kpi.sub2, x + 4.2, kpiY + 23.6)
    }
  })

  // Row 2: 2 Side-by-Side Intelligence Cards
  const row2Y = kpiY + kpiH + 4 // 53mm
  const row2H = 44
  const halfW = (contentW - gap) / 2 // 135.5mm

  // Left Card: Attack Breakdown & Risk Severity Labels
  const leftX = marginX
  drawCard(doc, leftX, row2Y, halfW, row2H)
  doc.setFont('Vazirmatn', 'normal').setFontSize(9.2)
  setText(doc, C.text)
  doc.text('Attack breakdown & risk profile', leftX + 4.5, row2Y + 6.4)
  doc.setFontSize(7.2)
  setText(doc, C.muted)
  doc.text(summary.topAttackTypes.length + ' Categories', leftX + halfW - 4.5, row2Y + 6.2, { align: 'right' })

  if (summary.topAttackTypes.length) {
    const shownTypes = summary.topAttackTypes.slice(0, 4)
    shownTypes.forEach((item, idx) => {
      const y = row2Y + 12.8 + idx * 5.6
      const color = ATTACK_BAR_TONES[idx % ATTACK_BAR_TONES.length]

      setFill(doc, color)
      doc.circle(leftX + 5.6, y - 0.9, 1.0, 'F')

      doc.setFontSize(7.6)
      setText(doc, C.textSec)
      const label = fitText(doc, item.type, 7.6, 46)
      doc.text(label, leftX + 8.2, y)

      const barX = leftX + 57
      const barW = 47
      drawProgressBar(doc, barX, y - 1.6, barW, 1.5, item.share, color)

      doc.setFontSize(7.2)
      setText(doc, C.text)
      doc.text(item.count.toLocaleString(), leftX + halfW - 14.5, y, { align: 'right' })
      setText(doc, C.muted)
      doc.text(item.share.toFixed(0) + '%', leftX + halfW - 4.5, y, { align: 'right' })
    })
  } else {
    doc.setFontSize(8)
    setText(doc, C.muted)
    doc.text('No suspicious attack categories recorded in this export.', leftX + 4.5, row2Y + 19)
  }

  // Bottom Severity Strip inside Left Card
  setStroke(doc, C.borderSoft)
  doc.setLineWidth(0.2)
  doc.line(leftX + 4.2, row2Y + 35.0, leftX + halfW - 4.2, row2Y + 35.0)

  let sevX = leftX + 4.2
  const sevY = row2Y + 36.7
  sevX += drawKvChip(doc, sevX, sevY, 'CRIT ≥90%', String(summary.severity.critical), TONES.rose, { h: 5.0, fontSize: 6.7 }) + 2.0
  sevX += drawKvChip(doc, sevX, sevY, 'HIGH 70–89%', String(summary.severity.high), TONES.amber, { h: 5.0, fontSize: 6.7 }) + 2.0
  sevX += drawKvChip(doc, sevX, sevY, 'MED 50–69%', String(summary.severity.moderate), TONES.blue, { h: 5.0, fontSize: 6.7 }) + 2.0
  drawKvChip(doc, sevX, sevY, 'SAFE <50%', String(summary.severity.safe), TONES.mint, { h: 5.0, fontSize: 6.7 })

  // Right Card: Targeted Endpoints & Flagged Source IPs (Clean unboxed rank rows with flags)
  const rightX = marginX + halfW + gap
  drawCard(doc, rightX, row2Y, halfW, row2H)
  doc.setFont('Vazirmatn', 'normal').setFontSize(9.2)
  setText(doc, C.text)
  doc.text('Targeted endpoints & source IPs', rightX + 4.5, row2Y + 6.4)
  if (summary.timeStart && summary.timeEnd) {
    const [startDate, startClock] = summary.timeStart.split(', ')
    const [endDate, endClock] = summary.timeEnd.split(', ')
    const windowLabel =
      summary.timeStart === summary.timeEnd
        ? summary.timeStart
        : startDate && endDate && startDate === endDate && startClock && endClock
          ? `${startDate} - ${startClock.slice(0, 5)} – ${endClock.slice(0, 5)}`
          : `${summary.timeStart} – ${summary.timeEnd}`
    doc.setFontSize(7.1)
    setText(doc, C.muted)
    doc.text(windowLabel, rightX + halfW - 4.5, row2Y + 6.2, { align: 'right' })
  }

  const colGap = 5.5
  const subColW = (halfW - 9 - colGap) / 2
  const epX = rightX + 4.5
  const ipX = epX + subColW + colGap

  // Vertical divider between Endpoints & Source IPs
  setStroke(doc, C.borderSoft)
  doc.setLineWidth(0.2)
  doc.line(ipX - colGap / 2, row2Y + 10.6, ipX - colGap / 2, row2Y + row2H - 3.6)

  doc.setFontSize(7.3)
  setText(doc, C.dim)
  doc.text('Top endpoints', epX, row2Y + 12.2)
  doc.text('Flagged source IPs', ipX, row2Y + 12.2)

  const listStartY = row2Y + 18.2
  const listPitch = 6.7

  if (summary.topEndpoints.length) {
    summary.topEndpoints.forEach((ep, idx) => {
      const baselineY = listStartY + idx * listPitch
      if (idx > 0) {
        setStroke(doc, C.borderSoft)
        doc.setLineWidth(0.18)
        doc.line(epX, baselineY - 4.2, epX + subColW, baselineY - 4.2)
      }
      const countText = ep.suspicious > 0 ? ep.suspicious + ' flagged' : ep.total + ' ok'
      doc.setFont('Vazirmatn', 'normal').setFontSize(7.3)
      const countW = doc.getTextWidth(countText)
      const epLabel = fitText(doc, ep.endpoint, 7.5, subColW - countW - 3.5)

      doc.setFontSize(7.5)
      setText(doc, C.textSec)
      doc.text(epLabel, epX, baselineY)

      doc.setFontSize(7.3)
      setText(doc, ep.suspicious > 0 ? TONES.rose.text : TONES.mint.text)
      doc.text(countText, epX + subColW, baselineY, { align: 'right' })
    })
  } else {
    doc.setFontSize(7.5)
    setText(doc, C.dim)
    doc.text('No endpoint paths captured', epX, row2Y + 21)
  }

  if (summary.topSourceIps.length) {
    summary.topSourceIps.forEach((item, idx) => {
      const baselineY = listStartY + idx * listPitch
      if (idx > 0) {
        setStroke(doc, C.borderSoft)
        doc.setLineWidth(0.18)
        doc.line(ipX, baselineY - 4.2, ipX + subColW, baselineY - 4.2)
      }
      drawFlagOrGlobe(doc, ipX, baselineY - 2.35, item.country, flagImages)

      const countText = item.count + (item.count === 1 ? ' hit' : ' hits')
      doc.setFont('Vazirmatn', 'normal').setFontSize(7.3)
      const countW = doc.getTextWidth(countText)
      const ipLabel = fitText(doc, item.ip, 7.5, subColW - 6.0 - countW - 3.0)

      doc.setFontSize(7.5)
      setText(doc, C.textSec)
      doc.text(ipLabel, ipX + 6.0, baselineY)

      doc.setFontSize(7.3)
      setText(doc, TONES.rose.text)
      doc.text(countText, ipX + subColW, baselineY, { align: 'right' })
    })
  } else {
    doc.setFontSize(7.5)
    setText(doc, C.dim)
    doc.text('No flagged source IPs', ipX, row2Y + 21)
  }

  // ---- Optional Applied Filters Strip (only when filters were active at export time) ----
  let sectionCursorY = row2Y + row2H + 6.5
  if (appliedFilters.length) {
    const filterY = row2Y + row2H + 3.6
    const filterH = 9.4
    drawCard(doc, marginX, filterY, contentW, filterH, C.panelAlt)

    doc.setFont('Vazirmatn', 'normal').setFontSize(7.4)
    setText(doc, C.muted)
    doc.text('Applied filters', marginX + 4.2, filterY + 5.5)

    let chipX = marginX + 26.5
    const chipY = filterY + 2.2
    const maxChipRight = marginX + contentW - 4.0
    for (const filter of appliedFilters) {
      const valueText = fitText(doc, filter.value, 6.8, 48)
      doc.setFont('Vazirmatn', 'normal').setFontSize(6.8)
      const neededW = 4.8 + doc.getTextWidth(filter.label) + 1.8 + doc.getTextWidth(valueText)
      if (chipX + neededW > maxChipRight) break
      chipX += drawKvChip(doc, chipX, chipY, filter.label, valueText, TONES.neutral, { h: 5.0, fontSize: 6.8 }) + 2.2
    }
    sectionCursorY = filterY + filterH + 6.0
  }

  // ---- Event Log Section Header on Page 1 ----
  const tableHeaderY = sectionCursorY
  doc.setFont('Vazirmatn', 'normal').setFontSize(9.8)
  setText(doc, C.text)
  doc.text('Recorded detection events', marginX, tableHeaderY)

  // ---- Event List Table (Rounded Dark Container, Zero Internal Gridlines) ----
  const tableStartY = tableHeaderY + 3.0
  const tablePageBounds = new Map<number, { top: number; bottom: number }>()

  if (!events.length) {
    drawCard(doc, marginX, tableStartY, contentW, 20)
    doc.setFontSize(8.5)
    setText(doc, C.muted)
    doc.text('No detection events matched the selected export criteria.', width / 2, tableStartY + 11, { align: 'center' })
  } else {
    autoTable(doc, {
      startY: tableStartY,
      margin: { top: 23.5, right: marginX, bottom: 14.5, left: marginX },
      head: [['Recorded (Tehran)', 'Verdict', 'Risk', 'Attack type', 'Model', 'Source IP', 'Endpoint & Payload', 'Alert']],
      body: events.map((event) => {
        const endpoint = [event.method, event.path].filter(Boolean).join(' ')
        const payload = formatPayloadPreview(event.query, 120)
        const originMeta = [
          `Origin: ${resolveEventOrigin(event)}`,
          event.domain ? `Domain: ${event.domain}` : '',
          event.log_path ? `Path: ${event.log_path}` : '',
        ].filter(Boolean).join(' - ')
        const lines = [endpoint, payload, originMeta].filter(Boolean)
        return [
          absoluteTime(event.ts),
          '', // dot + verdict text drawn in didDrawCell
          '', // clean colored risk text drawn in didDrawCell
          '', // clean attack type text drawn in didDrawCell
          '', // clean unboxed model name drawn in didDrawCell
          '', // flag + IP text drawn in didDrawCell
          lines.join('\n'),
          '', // dot + alert status drawn in didDrawCell
        ]
      }),
      theme: 'plain',
      styles: {
        font: 'Vazirmatn',
        fontSize: 7.4,
        cellPadding: { top: 3.1, right: 2.2, bottom: 3.1, left: 2.2 },
        textColor: C.textSec,
        fillColor: C.panel,
        lineWidth: 0,
        overflow: 'linebreak',
        valign: 'middle',
        minCellHeight: 9.8,
      },
      headStyles: {
        fillColor: C.panelElev,
        textColor: C.muted,
        fontStyle: 'normal',
        fontSize: 7.3,
        cellPadding: { top: 3.0, right: 2.2, bottom: 3.0, left: 2.2 },
        lineWidth: 0,
      },
      alternateRowStyles: {
        fillColor: C.panelAlt,
      },
      columnStyles: {
        0: { cellWidth: 27, textColor: C.muted, cellPadding: { top: 3.1, right: 2.0, bottom: 3.1, left: 3.0 } },
        1: { cellWidth: 20.5 },
        2: { cellWidth: 13.5 },
        3: { cellWidth: 32 },
        4: { cellWidth: 38 },
        5: { cellWidth: 29 },
        6: { cellWidth: 101, textColor: C.text },
        7: { cellWidth: 14 },
      },
      rowPageBreak: 'avoid',
      willDrawPage: (data) => {
        if (data.pageNumber > 1) {
          drawPageChrome(doc, width, height, summary.total, generated)
        }
      },
      didDrawCell: ({ section, column, row, cell }) => {
        if (column.index === 0) {
          const pageNum = doc.getCurrentPageInfo().pageNumber
          const cellBottom = cell.y + cell.height
          const bounds = tablePageBounds.get(pageNum)
          if (!bounds) {
            tablePageBounds.set(pageNum, { top: cell.y, bottom: cellBottom })
          } else {
            if (cell.y < bounds.top) bounds.top = cell.y
            if (cellBottom > bounds.bottom) bounds.bottom = cellBottom
          }
        }
        if (section !== 'body') return
        const event = events[row.index]
        if (!event) return

        const centerY = cell.y + cell.height / 2
        const textY = centerY + 0.9

        if (column.index === 1) {
          const isSuspicious = event.prediction === 1
          const tone = isSuspicious ? TONES.rose : TONES.mint
          setFill(doc, tone.solid)
          doc.circle(cell.x + 2.6, centerY - 0.1, 0.85, 'F')
          doc.setFont('Vazirmatn', 'normal').setFontSize(7.2)
          setText(doc, tone.text)
          doc.text(isSuspicious ? 'Suspicious' : 'Normal', cell.x + 4.5, textY)
        } else if (column.index === 2) {
          const pct = Math.max(0, Math.min(100, event.confidence * 100))
          doc.setFont('Vazirmatn', 'normal').setFontSize(7.4)
          setText(doc, riskTone(pct).text)
          doc.text(pct.toFixed(1) + '%', cell.x + 1.8, textY)
        } else if (column.index === 3) {
          doc.setFont('Vazirmatn', 'normal').setFontSize(7.2)
          if (event.attack_type) {
            setText(doc, C.textSec)
            doc.text(fitText(doc, event.attack_type, 7.2, cell.width - 3.6), cell.x + 1.8, textY)
          } else {
            setText(doc, C.dim)
            doc.text('-', cell.x + 2.6, textY)
          }
        } else if (column.index === 4) {
          const modelLabel = resolveModelName(event.detector, modelNames)
          doc.setFont('Vazirmatn', 'normal').setFontSize(7.1)
          setText(doc, TONES.blue.text)
          doc.text(fitText(doc, modelLabel, 7.1, cell.width - 3.6), cell.x + 1.8, textY)
        } else if (column.index === 5) {
          if (event.source_ip) {
            drawFlagOrGlobe(doc, cell.x + 1.6, centerY - 1.5, event.country, flagImages)
            doc.setFont('Vazirmatn', 'normal').setFontSize(7.1)
            setText(doc, event.prediction === 1 ? C.text : C.textSec)
            doc.text(fitText(doc, event.source_ip, 7.1, cell.width - 8.2), cell.x + 7.2, textY)
          } else {
            doc.setFont('Vazirmatn', 'normal').setFontSize(7.1)
            setText(doc, C.dim)
            doc.text('Unknown', cell.x + 1.8, textY)
          }
        } else if (column.index === 7) {
          if (event.alerted) {
            setFill(doc, TONES.amber.solid)
            doc.circle(cell.x + 2.4, centerY - 0.1, 0.85, 'F')
            doc.setFont('Vazirmatn', 'normal').setFontSize(7.1)
            setText(doc, TONES.amber.text)
            doc.text('Sent', cell.x + 4.2, textY)
          } else {
            doc.setFont('Vazirmatn', 'normal').setFontSize(7.3)
            setText(doc, C.dim)
            doc.text('-', cell.x + 3.0, textY)
          }
        }
      },
    })

    // Draw clean rounded outer container frame on every page containing table rows
    for (const [pageNum, bounds] of tablePageBounds.entries()) {
      doc.setPage(pageNum)
      drawRoundedContainerFrame(doc, marginX, bounds.top, contentW, bounds.bottom - bounds.top, 2.4)
    }
  }

  // ---- Page Footers on Every Page ----
  const pages = doc.getNumberOfPages()
  for (let page = 1; page <= pages; page++) {
    doc.setPage(page)
    setStroke(doc, C.borderSoft)
    doc.setLineWidth(0.24)
    doc.line(marginX, height - 11.5, width - marginX, height - 11.5)

    doc.setFont('Vazirmatn', 'normal').setFontSize(7.6)
    setText(doc, C.dim)
    doc.text('SQL-Sniffer  -  Intrusion Detection Security Report', marginX, height - 6.2)

    drawBadge(doc, width - marginX, height - 9.4, 'Page ' + page + ' / ' + pages, TONES.neutral, {
      fontSize: 6.8,
      h: 4.8,
      padX: 2.3,
      alignRight: true,
    })
  }

  return doc.output('blob')
}
