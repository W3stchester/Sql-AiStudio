export function SkeletonLine({
  width = '100%',
  height = 14,
  radius,
}: {
  width?: string | number
  height?: number
  radius?: number | string
}) {
  return (
    <span
      className="sk-block"
      style={{ width, height, borderRadius: radius }}
      aria-hidden="true"
    />
  )
}

export function TableSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="sk-table" role="status" aria-label="Loading events">
      {Array.from({ length: rows }, (_, i) => (
        <div className="sk-table-row" key={i}>
          <div className="sk-table-main">
            <span className="sk-block sk-circle" style={{ width: 30, height: 30 }} />
            <div className="sk-stack">
              <SkeletonLine width={i % 2 === 0 ? '68%' : '54%'} height={12} />
              <SkeletonLine width="36%" height={10} />
            </div>
          </div>
          <SkeletonLine width={42} height={12} />
          <SkeletonLine width={68} height={22} />
          <SkeletonLine width={38} height={12} />
        </div>
      ))}
    </div>
  )
}

export function ChartSkeleton() {
  return (
    <div className="sk-chart" role="status" aria-label="Loading chart">
      <div className="sk-chart-bars">
        {[38, 62, 48, 76, 54, 88, 66, 44, 72, 58, 82, 49].map((h, i) => (
          <span key={i} className="sk-block" style={{ height: `${h}%` }} />
        ))}
      </div>
      <div className="sk-chart-axis">
        <SkeletonLine width={36} height={10} />
        <SkeletonLine width={36} height={10} />
        <SkeletonLine width={36} height={10} />
        <SkeletonLine width={36} height={10} />
      </div>
    </div>
  )
}

/** Semicircle gauge placeholder — strictly for Threat Response's Security Posture card. */
export function PostureGaugeSkeleton() {
  return (
    <div className="sk-gauge-wrap" role="status" aria-label="Loading security posture">
      <div className="sk-gauge-arc" aria-hidden="true">
        <span className="sk-block sk-gauge-ring" />
      </div>
      <SkeletonLine width={64} height={22} />
      <SkeletonLine width="74%" height={11} />
    </div>
  )
}

export function DashboardSkeleton() {
  return (
    <div className="dashboard-grid" role="status" aria-label="Loading security dashboard">
      <div className="metrics">
        {/* Flagged requests (donut + legend) */}
        <section className="panel metric-card sk-card">
          <div className="metric-head">
            <SkeletonLine width={118} height={13} />
            <SkeletonLine width={16} height={16} radius={4} />
          </div>
          <div className="metric-value" style={{ marginTop: 10 }}>
            <SkeletonLine width={74} height={30} />
            <SkeletonLine width={44} height={14} />
          </div>
          <SkeletonLine width={150} height={11} />
          <div className="donut-wrap" style={{ marginTop: 12 }}>
            <span className="sk-block sk-circle" style={{ width: 68, height: 68 }} />
            <div className="sk-stack">
              <SkeletonLine width="88%" height={11} />
              <SkeletonLine width="76%" height={11} />
              <SkeletonLine width="82%" height={11} />
              <SkeletonLine width="64%" height={11} />
            </div>
          </div>
        </section>

        {/* Requests analyzed (8 vertical bars) */}
        <section className="panel metric-card sk-card">
          <div className="metric-head">
            <SkeletonLine width={126} height={13} />
            <SkeletonLine width={16} height={16} radius={4} />
          </div>
          <div className="metric-value" style={{ marginTop: 10 }}>
            <SkeletonLine width={92} height={30} />
          </div>
          <SkeletonLine width={140} height={11} />
          <div className="sk-mini-bars" aria-hidden="true">
            {[46, 38, 56, 62, 58, 70, 82, 76].map((h, i) => (
              <span key={i} className="sk-block" style={{ height: `${h}%` }} />
            ))}
          </div>
        </section>

        {/* Normal traffic & Alerts sent (progress track cards) */}
        {[0, 1].map((idx) => (
          <section className="panel metric-card sk-card" key={idx}>
            <div className="metric-head">
              <SkeletonLine width={idx === 0 ? 104 : 84} height={13} />
              <SkeletonLine width={16} height={16} radius={4} />
            </div>
            <div className="metric-value" style={{ marginTop: 10 }}>
              <SkeletonLine width={idx === 0 ? 78 : 54} height={30} />
            </div>
            <SkeletonLine width={164} height={11} />
            <div className="sk-progress-wrap">
              <div className="sk-progress-meta">
                <SkeletonLine width={132} height={11} />
                <SkeletonLine width={32} height={11} />
              </div>
              <SkeletonLine width="100%" height={6} radius={999} />
            </div>
          </section>
        ))}
      </div>

      <section className="panel chart-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={146} height={16} />
            <SkeletonLine width={172} height={11} />
          </div>
          <SkeletonLine width={32} height={32} radius={6} />
        </div>
        <div style={{ marginTop: 14 }}>
          <SkeletonLine width={96} height={28} />
        </div>
        <ChartSkeleton />
      </section>

      <section className="panel events-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={124} height={16} />
            <SkeletonLine width={168} height={11} />
          </div>
          <div className="sk-btn-row">
            <SkeletonLine width={32} height={32} radius={6} />
            <SkeletonLine width={32} height={32} radius={6} />
            <SkeletonLine width={32} height={32} radius={6} />
          </div>
        </div>
        <TableSkeleton rows={5} />
      </section>

      <section className="panel chart-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={174} height={16} />
            <SkeletonLine width={172} height={11} />
          </div>
          <SkeletonLine width={32} height={32} radius={6} />
        </div>
        <div style={{ marginTop: 14 }}>
          <SkeletonLine width={96} height={28} />
        </div>
        <ChartSkeleton />
      </section>
    </div>
  )
}

export function ThreatSkeleton() {
  return (
    <div className="page-stack" role="status" aria-label="Loading threat response">
      <section className="panel extra-panel threat-section sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={148} height={17} />
            <SkeletonLine width={310} height={12} />
          </div>
          <SkeletonLine width={18} height={18} radius={4} />
        </div>
        <div className="threat-grid">
          <div className="threat-cell">
            <SkeletonLine width={124} height={14} />
            <PostureGaugeSkeleton />
          </div>
          <div className="threat-cell">
            <SkeletonLine width={118} height={14} />
            <div className="sk-timeline-list">
              {[0, 1, 2, 3].map((row) => (
                <div className="sk-timeline-row" key={row}>
                  <span className="sk-block sk-circle" style={{ width: 8, height: 8 }} />
                  <div className="sk-stack">
                    <SkeletonLine width={row % 2 === 0 ? '62%' : '52%'} height={12} />
                    <SkeletonLine width="78%" height={10} />
                  </div>
                  <SkeletonLine width={42} height={12} />
                </div>
              ))}
            </div>
          </div>
          <div className="threat-cell threat-cell-wide">
            <SkeletonLine width={140} height={14} />
            <div className="sk-playbook-list">
              {[0, 1, 2, 3].map((row) => (
                <div className="sk-playbook-row" key={row}>
                  <SkeletonLine width={row === 0 ? 172 : row === 1 ? 104 : 138} height={13} />
                  <SkeletonLine width={74} height={12} />
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <div className="secondary-grid">
        {[0, 1].map((col) => (
          <section className="panel extra-panel sk-card" key={col}>
            <div className="section-head">
              <div className="sk-stack">
                <SkeletonLine width={col === 0 ? 124 : 144} height={16} />
                <SkeletonLine width={col === 0 ? 186 : 168} height={11} />
              </div>
              <SkeletonLine width={18} height={18} radius={4} />
            </div>
            <div className="sk-rank-list">
              {[0, 1, 2, 3, 4].map((row) => (
                <div className="sk-rank-row" key={row}>
                  <SkeletonLine width={20} height={14} radius={3} />
                  <SkeletonLine width={col === 0 ? 116 : 104} height={12} />
                  <SkeletonLine width={34} height={12} />
                </div>
              ))}
            </div>
          </section>
        ))}
      </div>
    </div>
  )
}

export function NotificationSkeleton() {
  return (
    <div className="page-stack" role="status" aria-label="Loading external connections">
      <section className="panel extra-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={170} height={16} />
            <SkeletonLine width={280} height={11} />
          </div>
          <SkeletonLine width={22} height={22} radius={4} />
        </div>
        <div className="alerts-toggle-grid" style={{ marginTop: 14 }}>
          {[0, 1].map((row) => (
            <SkeletonLine key={row} width="100%" height={56} radius={8} />
          ))}
        </div>
        <div className="sk-threshold-bar">
          <div className="sk-stack">
            <SkeletonLine width={184} height={13} />
            <SkeletonLine width={296} height={11} />
          </div>
          <div className="sk-btn-row">
            <SkeletonLine width={140} height={8} radius={999} />
            <SkeletonLine width={68} height={34} radius={6} />
            <SkeletonLine width={64} height={34} radius={6} />
          </div>
        </div>
      </section>

      <div className="channel-grid">
        {[0, 1].map((card) => (
          <div className="channel-card sk-card" key={card}>
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
                <div className="sk-stack">
                  <SkeletonLine width={104} height={15} />
                  <SkeletonLine width={160} height={11} />
                </div>
              </div>
              <SkeletonLine width={44} height={24} radius={999} />
            </div>
            <div className="channel-card-body">
              <SkeletonLine width="100%" height={38} />
              <div className="field-row">
                <SkeletonLine width="100%" height={38} />
                <SkeletonLine width="100%" height={38} />
              </div>
              <SkeletonLine width="100%" height={38} />
            </div>
            <div className="channel-card-foot">
              <SkeletonLine width={116} height={38} />
              <SkeletonLine width={112} height={38} />
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

export function BackupSkeleton() {
  return (
    <div className="page-stack" role="status" aria-label="Loading scheduled backups">
      <div className="backup-kpi-grid">
        {[0, 1, 2, 3].map((idx) => (
          <div className="panel backup-kpi-card sk-card" key={idx}>
            <div className="backup-kpi-head">
              <SkeletonLine width={96} height={12} />
              <SkeletonLine width={16} height={16} radius={4} />
            </div>
            <SkeletonLine width={idx === 2 ? 48 : 92} height={24} />
            <SkeletonLine width="78%" height={11} />
          </div>
        ))}
      </div>

      <div className="channel-grid">
        <div className="channel-card sk-card">
          <div className="channel-card-head">
            <div className="channel-title-group">
              <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
              <div className="sk-stack">
                <SkeletonLine width={156} height={15} />
                <SkeletonLine width={205} height={11} />
              </div>
            </div>
          </div>
          <div className="channel-card-body">
            <SkeletonLine width="100%" height={38} />
            {[0, 1, 2].map((row) => (
              <div className="field-row" key={row}>
                <SkeletonLine width="100%" height={38} />
                <SkeletonLine width="100%" height={38} />
              </div>
            ))}
          </div>
          <div className="channel-card-foot">
            <SkeletonLine width={74} height={38} />
          </div>
        </div>

        <div className="channel-card sk-card">
          <div className="channel-card-head">
            <div className="channel-title-group">
              <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
              <div className="sk-stack">
                <SkeletonLine width={150} height={15} />
                <SkeletonLine width={215} height={11} />
              </div>
            </div>
          </div>
          <div className="channel-card-body">
            <div className="export-formats backup-format-grid">
              {[0, 1, 2].map((f) => (
                <SkeletonLine key={f} width="100%" height={78} radius={8} />
              ))}
            </div>
            <div className="export-modes">
              {[0, 1, 2].map((m) => (
                <SkeletonLine key={m} width="100%" height={52} radius={8} />
              ))}
            </div>
          </div>
          <div className="channel-card-foot">
            <SkeletonLine width={84} height={38} />
          </div>
        </div>
      </div>

      <section className="panel extra-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={210} height={17} />
            <SkeletonLine width={300} height={12} />
          </div>
          <SkeletonLine width={18} height={18} radius={4} />
        </div>
        <div style={{ marginTop: 14 }}>
          <TableSkeleton rows={3} />
        </div>
      </section>
    </div>
  )
}

export function ModelLabSkeleton() {
  return (
    <div className="sk-page-stack" role="status" aria-label="Loading Model Lab">
      <div className="lab-grid">
        {[0, 1].map((i) => (
          <div className="lab-card sk-card" key={i}>
            <div className="detector-card-head">
              <div className="detector-card-title">
                <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
                <div className="sk-stack">
                  <SkeletonLine width={162} height={14} />
                  <SkeletonLine width={186} height={11} />
                </div>
              </div>
              {i === 0 && <SkeletonLine width={68} height={24} radius={6} />}
            </div>
            <div className="lab-scores">
              {[0, 1, 2, 3].map((s) => (
                <div className="sk-stat-cell" key={s}>
                  <SkeletonLine width="64%" height={10} />
                  <SkeletonLine width="88%" height={16} />
                </div>
              ))}
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <SkeletonLine width={132} height={34} />
            </div>
          </div>
        ))}
      </div>
      <div className="lab-grid">
        {[0, 1].map((i) => (
          <div className="lab-card sk-card" key={i}>
            <SkeletonLine width="38%" height={16} />
            <SkeletonLine width="100%" height={38} />
            <SkeletonLine width="100%" height={38} />
            <SkeletonLine width={140} height={38} />
          </div>
        ))}
      </div>
    </div>
  )
}

export function SettingsSkeleton() {
  return (
    <div className="page-stack" role="status" aria-label="Loading model and preferences">
      <section className="panel extra-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={162} height={17} />
            <SkeletonLine width={188} height={12} />
          </div>
          <SkeletonLine width={18} height={18} radius={4} />
        </div>
        <div className="model-grid" style={{ marginTop: 14 }}>
          {[0, 1].map((card) => (
            <div className="lab-card sk-card" key={card}>
              <div className="detector-card-head">
                <div className="detector-card-title">
                  <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
                  <div className="sk-stack">
                    <SkeletonLine width={176} height={14} />
                    <SkeletonLine width={148} height={11} />
                  </div>
                </div>
                {card === 0 && <SkeletonLine width={68} height={24} radius={6} />}
              </div>
              <div className="lab-scores">
                {[0, 1, 2, 3].map((s) => (
                  <div className="sk-stat-cell" key={s}>
                    <SkeletonLine width="64%" height={10} />
                    <SkeletonLine width="88%" height={16} />
                  </div>
                ))}
              </div>
              <SkeletonLine width="68%" height={20} />
            </div>
          ))}
        </div>
      </section>

      <section className="panel extra-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={112} height={17} />
            <SkeletonLine width={310} height={12} />
          </div>
          <SkeletonLine width={18} height={18} radius={4} />
        </div>
        <div style={{ marginTop: 14 }}>
          <ModelLabSkeleton />
        </div>
      </section>
    </div>
  )
}

export function LogSourcesSkeleton() {
  return (
    <div className="channel-grid" role="status" aria-label="Loading log sources">
      <div className="channel-card sk-card">
        <div className="channel-card-head">
          <div className="channel-title-group">
            <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
            <div className="sk-stack">
              <SkeletonLine width={174} height={15} />
              <SkeletonLine width={196} height={11} />
            </div>
          </div>
          <SkeletonLine width={86} height={34} radius={6} />
        </div>
        <div className="channel-card-body">
          <div className="collector-stats">
            {[0, 1, 2].map((i) => (
              <div className="collector-stat sk-stat-cell" key={i}>
                <SkeletonLine width={74} height={11} />
                <SkeletonLine width={48} height={20} />
              </div>
            ))}
          </div>
          <SkeletonLine width="100%" height={54} radius={8} />
          <SkeletonLine width="100%" height={54} radius={8} />
          <SkeletonLine width="100%" height={38} />
        </div>
        <div className="channel-card-foot">
          <SkeletonLine width={156} height={38} />
        </div>
      </div>

      <div className="channel-card sk-card">
        <div className="channel-card-head">
          <div className="channel-title-group">
            <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
            <div className="sk-stack">
              <SkeletonLine width={196} height={15} />
              <SkeletonLine width={220} height={11} />
            </div>
          </div>
        </div>
        <div className="channel-card-body">
          <div className="field-row">
            <SkeletonLine width="100%" height={38} />
            <SkeletonLine width="100%" height={38} />
          </div>
          <SkeletonLine width={136} height={36} />
          <div className="sk-guide-divider" />
          <SkeletonLine width="46%" height={13} />
          <SkeletonLine width="94%" height={11} />
          <SkeletonLine width="88%" height={11} />
          <SkeletonLine width="80%" height={11} />
        </div>
        <div className="channel-card-foot">
          <SkeletonLine width={210} height={12} />
        </div>
      </div>
    </div>
  )
}

export function UserTableSkeletonRows({ rows = 3 }: { rows?: number }) {
  return (
    <>
      {Array.from({ length: rows }, (_, i) => (
        <tr key={i} className="sk-card" aria-hidden="true">
          <td data-label="Username">
            <SkeletonLine width={i === 0 ? 94 : 118} height={13} />
          </td>
          <td data-label="Role">
            <SkeletonLine width={i === 0 ? 86 : 64} height={22} radius={6} />
          </td>
          <td data-label="Created">
            <SkeletonLine width={132} height={12} />
          </td>
          <td data-label="Actions">
            <div className="user-row-actions">
              <SkeletonLine width={108} height={30} radius={6} />
              <SkeletonLine width={74} height={30} radius={6} />
            </div>
          </td>
        </tr>
      ))}
    </>
  )
}

export function AccessSkeleton() {
  return (
    <div className="security-sections" role="status" aria-label="Loading access and accounts">
      <section className="panel extra-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={194} height={17} />
            <SkeletonLine width={250} height={12} />
          </div>
          <SkeletonLine width={96} height={26} radius={6} />
        </div>

        <div className="lab-grid">
          <div className="channel-card sk-card">
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
                <div className="sk-stack">
                  <SkeletonLine width={144} height={15} />
                  <SkeletonLine width={200} height={11} />
                </div>
              </div>
            </div>
            <div className="channel-card-body">
              <SkeletonLine width="96%" height={12} />
              <SkeletonLine width="82%" height={12} />
              <SkeletonLine width="68%" height={12} />
            </div>
            <div className="channel-card-foot">
              <SkeletonLine width={146} height={38} />
              <SkeletonLine width={142} height={38} />
            </div>
          </div>

          <div className="channel-card sk-card">
            <div className="channel-card-head">
              <div className="channel-title-group">
                <span className="sk-block" style={{ width: 34, height: 34, borderRadius: 8 }} />
                <div className="sk-stack">
                  <SkeletonLine width={156} height={15} />
                  <SkeletonLine width={218} height={11} />
                </div>
              </div>
            </div>
            <div className="channel-card-body">
              <SkeletonLine width="100%" height={38} />
              <div className="field-row">
                <SkeletonLine width="100%" height={38} />
                <SkeletonLine width="100%" height={38} />
              </div>
            </div>
            <div className="channel-card-foot">
              <SkeletonLine width={132} height={38} />
            </div>
          </div>
        </div>
      </section>

      <section className="panel extra-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={128} height={17} />
            <SkeletonLine width={320} height={12} />
          </div>
          <SkeletonLine width={18} height={18} radius={4} />
        </div>
        <div className="user-create-row" style={{ marginTop: 14 }}>
          <SkeletonLine width="100%" height={38} />
          <SkeletonLine width="100%" height={38} />
          <SkeletonLine width={104} height={38} />
        </div>
        <div className="table-wrap user-table-wrap" style={{ marginTop: 12 }}>
          <table className="event-table user-table">
            <tbody>
              <UserTableSkeletonRows rows={3} />
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}

export function BatchScanSkeleton() {
  return (
    <div className="batch-page" role="status" aria-label="Loading batch CSV scan">
      <div className="batch-workspace-grid">
        {/* Left: Scan Configuration */}
        <section className="panel batch-panel batch-setup-panel sk-card">
          <div className="batch-panel-head">
            <div className="sk-stack">
              <SkeletonLine width={154} height={16} />
              <SkeletonLine width={290} height={12} />
            </div>
            <SkeletonLine width={18} height={18} radius={4} />
          </div>

          <div className="batch-form-body">
            <div className="batch-field">
              <SkeletonLine width={102} height={12} />
              <SkeletonLine width="100%" height={40} radius={6} />
            </div>

            <div className="batch-field">
              <SkeletonLine width={84} height={12} />
              <div className="batch-dropzone sk-batch-dropzone" aria-hidden="true">
                <span className="sk-block sk-circle" style={{ width: 42, height: 42 }} />
                <SkeletonLine width={210} height={13} />
                <SkeletonLine width={174} height={11} />
              </div>
            </div>
          </div>

          <div className="batch-panel-foot">
            <SkeletonLine width={220} height={12} />
            <SkeletonLine width={144} height={38} radius={6} />
          </div>
        </section>

        {/* Right: CSV Format Guide */}
        <section className="panel batch-panel batch-guide-panel sk-card">
          <div className="batch-panel-head">
            <div className="sk-stack">
              <SkeletonLine width={142} height={16} />
              <SkeletonLine width={275} height={12} />
            </div>
            <SkeletonLine width={18} height={18} radius={4} />
          </div>

          <div className="batch-guide-body">
            <div className="batch-guide-section">
              <SkeletonLine width={196} height={13} />
              <SkeletonLine width="100%" height={36} radius={6} />
              <SkeletonLine width="94%" height={11} />
              <SkeletonLine width="78%" height={11} />
            </div>

            <div className="batch-guide-divider" aria-hidden="true" />

            <div className="batch-guide-section">
              <SkeletonLine width={204} height={13} />
              <SkeletonLine width="100%" height={46} radius={6} />
              <SkeletonLine width="88%" height={11} />
            </div>
          </div>

          <div className="batch-panel-foot batch-guide-foot">
            <SkeletonLine width={128} height={34} radius={6} />
            <SkeletonLine width={114} height={34} radius={6} />
            <SkeletonLine width={120} height={34} radius={6} />
          </div>
        </section>
      </div>
    </div>
  )
}

/** Neutral fallback for any future/unmatched route — never reuses Threat Response's semicircle gauge. */
export function GenericPageSkeleton() {
  return (
    <div className="page-stack" role="status" aria-label="Loading page">
      <section className="panel extra-panel sk-card">
        <div className="section-head">
          <div className="sk-stack">
            <SkeletonLine width={176} height={17} />
            <SkeletonLine width={290} height={12} />
          </div>
          <SkeletonLine width={20} height={20} radius={4} />
        </div>
        <div className="channel-grid" style={{ marginTop: 16 }}>
          {[0, 1].map((card) => (
            <div className="channel-card sk-card" key={card}>
              <div className="channel-card-body">
                <SkeletonLine width="56%" height={14} />
                <SkeletonLine width="100%" height={38} />
                <SkeletonLine width="86%" height={12} />
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  )
}

export function PageSkeleton({ page }: { page: string }) {
  switch (page) {
    case 'dashboard':
      return <DashboardSkeleton />
    case 'threats':
      return <ThreatSkeleton />
    case 'settings':
      return <SettingsSkeleton />
    case 'logs':
      return <LogSourcesSkeleton />
    case 'notifications':
      return <NotificationSkeleton />
    case 'backups':
    case 'preferences':
      return <BackupSkeleton />
    case 'access':
      return <AccessSkeleton />
    case 'batch-scan':
      return <BatchScanSkeleton />
    default:
      return <GenericPageSkeleton />
  }
}
