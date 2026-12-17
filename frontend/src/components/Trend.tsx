import { Ellipsis } from 'lucide-react'
import { useId, useState } from 'react'
import type { TimeseriesBucket } from '../types'
import { absoluteTime, tehranClock, thousands } from '../lib/format'
import AnimatedNumber from './AnimatedNumber'
import ChoiceMenu from './ChoiceMenu'
import { ChartSkeleton } from './Skeleton'

const ranges = [
  { label: 'Last 24 hours', value: 24 },
  { label: 'Last 12 hours', value: 12 },
  { label: 'Last 6 hours', value: 6 },
]

interface TrendProps {
  title: string
  metric: 'attacks' | 'normal'
  timeseries: TimeseriesBucket[]
  tone: 'mint' | 'red'
  loading: boolean
  animKey?: string
}

export default function Trend({ title, metric, timeseries, tone, loading, animKey }: TrendProps) {
  const [range, setRange] = useState(ranges[0])
  const [hover, setHover] = useState<number | null>(null)
  const gradient = useId()
  const revealClip = useId()
  const rows = timeseries.slice(-range.value)
  const sum = rows.reduce((total, row) => total + row[metric], 0)
  const peak = Math.max(1, ...rows.map((row) => row[metric]))
  const scale = 10 ** Math.floor(Math.log10(peak / 4))
  const step = Math.max(1, Math.ceil(peak / (4 * scale)) * scale)
  const max = step * 4
  const width = 450
  const plot = { left: 34, right: 443, top: 10, bottom: 135 }
  const getX = (index: number) => plot.left + (plot.right - plot.left) * index / Math.max(rows.length - 1, 1)
  const getY = (value: number) => plot.bottom - (plot.bottom - plot.top) * value / max
  const points = rows.map((row, index) => [getX(index), getY(row[metric])])
  const line = points.map(([x, y], index) => (index === 0 ? 'M ' : 'L ') + x + ' ' + y).join(' ')
  const area = points.length ? line + ' L ' + getX(points.length - 1) + ' ' + plot.bottom + ' H ' + plot.left + ' Z' : ''
  const ticks = new Set(Array.from({ length: Math.min(6, rows.length) }, (_, index) => Math.round(index * (rows.length - 1) / Math.max(1, Math.min(6, rows.length) - 1))))
  const hoverRow = hover === null ? undefined : rows[hover]
  const drawKey = `${animKey ?? 'default'}:${range.value}`

  return (
    <section className={'panel trend trend-' + tone} aria-label={title}>
      <div className="trend-head">
        <div>
          <h2>{title}</h2>
          <p>{range.label} - Tehran time</p>
        </div>
        <ChoiceMenu
          label={title + ' time range'}
          value={range.value}
          options={ranges}
          icon={<Ellipsis size={16} aria-hidden="true" />}
          onChange={(value) => {
            setRange(ranges.find((option) => option.value === value) ?? ranges[0])
            setHover(null)
          }}
        />
      </div>
      <div className="trend-metric">
        <strong>
          {loading && !rows.length ? (
            '—'
          ) : (
            <AnimatedNumber
              value={sum}
              format={(n) => thousands(Math.round(n))}
              duration={480}
              resetKey={drawKey}
            />
          )}
        </strong>
        <span className="trend-kind">{metric === 'attacks' ? 'Flagged' : 'Normal'}</span>
      </div>
      <p className="trend-caption">{metric === 'attacks' ? 'Requests flagged by the detector' : 'Requests classified as normal'}</p>
      <div className="plot">
        {loading && !rows.length ? (
          <ChartSkeleton />
        ) : (
          <>
            <svg viewBox={'0 0 ' + width + ' 159'} role="img" aria-label={title + ', ' + thousands(sum) + ' in the ' + range.label.toLowerCase()} onMouseLeave={() => setHover(null)}>
              <defs>
                <linearGradient id={gradient} x1="0" x2="0" y1="0" y2="1">
                  <stop offset="0%" stopColor="currentColor" stopOpacity=".24" />
                  <stop offset="100%" stopColor="currentColor" stopOpacity="0" />
                </linearGradient>
                <clipPath id={revealClip}>
                  <rect
                    key={drawKey}
                    className="plot-reveal"
                    x={plot.left - 6}
                    y={0}
                    width={plot.right - plot.left + 12}
                    height={159}
                  />
                </clipPath>
              </defs>
              {[0, 1, 2, 3, 4].map((tick) => (
                <g key={tick}>
                  <line className="plot-grid" x1={plot.left} x2={plot.right} y1={getY(step * tick)} y2={getY(step * tick)} />
                  <text className="plot-label" x={plot.left - 8} y={getY(step * tick) + 3} textAnchor="end">{step * tick}</text>
                </g>
              ))}
              {!!points.length && (
                <g key={drawKey}>
                  <path className="plot-area" d={area} fill={'url(#' + gradient + ')'} />
                  <path
                    className="plot-line"
                    clipPath={'url(#' + revealClip + ')'}
                    d={line}
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.9"
                    strokeLinejoin="round"
                    strokeLinecap="round"
                    vectorEffect="non-scaling-stroke"
                  />
                </g>
              )}
              {rows.map((row, index) => ticks.has(index) && (
                <text key={row.bucket} className="plot-label" x={getX(index)} y={154} textAnchor={index === 0 ? 'start' : index === rows.length - 1 ? 'end' : 'middle'}>{tehranClock(row.bucket)}</text>
              ))}
              {hover !== null && hoverRow && (
                <g>
                  <line className="plot-cursor" x1={getX(hover)} x2={getX(hover)} y1={plot.top} y2={plot.bottom} />
                  <circle cx={getX(hover)} cy={getY(hoverRow[metric])} r="4" fill="#0b0e14" stroke="currentColor" strokeWidth="2.2" />
                </g>
              )}
              {rows.map((row, index) => {
                const left = index > 0 ? (getX(index - 1) + getX(index)) / 2 : plot.left
                const right = index + 1 < rows.length ? (getX(index) + getX(index + 1)) / 2 : plot.right
                return <rect key={row.bucket} x={left} y={plot.top} width={right - left} height={plot.bottom - plot.top} fill="transparent" onMouseEnter={() => setHover(index)} />
              })}
            </svg>
            {hoverRow && hover !== null && (
              <div className="plot-tooltip" style={{ left: Math.max(18, Math.min(82, (100 * getX(hover)) / width)) + '%' }}>
                {absoluteTime(hoverRow.bucket)} - {hoverRow[metric]}
              </div>
            )}
            {!rows.length && <div className="plot-empty">No traffic data</div>}
          </>
        )}
      </div>
    </section>
  )
}
