import { useEffect, useState, type FormEvent } from 'react'
import { Copy, Download, Info, Loader2, ShieldBan, Trash2 } from 'lucide-react'
import { deleteBlockedIp, getBlockedIps, getWafRules, postBlockIp } from '../lib/api'
import { absoluteTime } from '../lib/format'
import { toast } from '../lib/toastStore'
import type { BlockedIpEntry, WafRuleBundle } from '../types'

interface MitigationPanelProps {
  readOnly?: boolean
}

export default function MitigationPanel({ readOnly = false }: MitigationPanelProps) {
  const [blocks, setBlocks] = useState<BlockedIpEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [ip, setIp] = useState('')
  const [ttlMinutes, setTtlMinutes] = useState(60)
  const [reason, setReason] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [removingIp, setRemovingIp] = useState<string | null>(null)
  const [wafBundle, setWafBundle] = useState<WafRuleBundle | null>(null)
  const [wafTab, setWafTab] = useState<'nginx' | 'modsecurity'>('nginx')
  const [wafLoading, setWafLoading] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    getBlockedIps(controller.signal)
      .then((res) => setBlocks(res.blocks))
      .catch(() => undefined)
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [])

  async function handleAddBlock(event: FormEvent) {
    event.preventDefault()
    if (!ip.trim()) return
    setSubmitting(true)
    try {
      const res = await postBlockIp({
        ip: ip.trim(),
        ttl_minutes: ttlMinutes,
        reason: reason.trim() || undefined,
      })
      setBlocks(res.blocks)
      setIp('')
      setReason('')
      toast.success('Temporary IP block added', `${res.block.ip} blocked for ${res.block.ttl_minutes} min.`)
      if (wafBundle) {
        const refreshed = await getWafRules().catch(() => null)
        if (refreshed) setWafBundle(refreshed)
      }
    } catch (err) {
      toast.error('Could not block IP', err instanceof Error ? err.message : 'Invalid address.')
    } finally {
      setSubmitting(false)
    }
  }

  async function handleRemove(targetIp: string) {
    setRemovingIp(targetIp)
    try {
      const res = await deleteBlockedIp(targetIp)
      setBlocks(res.blocks)
      toast.success('IP unblocked', `${targetIp} removed from temporary blocklist.`)
      if (wafBundle) {
        const refreshed = await getWafRules().catch(() => null)
        if (refreshed) setWafBundle(refreshed)
      }
    } catch (err) {
      toast.error('Could not unblock IP', err instanceof Error ? err.message : 'Request failed.')
    } finally {
      setRemovingIp(null)
    }
  }

  async function handleLoadWaf() {
    setWafLoading(true)
    try {
      const bundle = await getWafRules()
      setWafBundle(bundle)
    } catch (err) {
      toast.error('Could not generate WAF rules', err instanceof Error ? err.message : 'Request failed.')
    } finally {
      setWafLoading(false)
    }
  }

  function handleCopyRules() {
    if (!wafBundle) return
    const text = wafTab === 'nginx' ? wafBundle.nginx : wafBundle.modsecurity
    navigator.clipboard?.writeText(text).then(
      () => toast.success('Copied', `${wafTab === 'nginx' ? 'Nginx' : 'ModSecurity'} rules copied to clipboard.`),
      () => toast.error('Copy failed', 'Clipboard access was denied.'),
    )
  }

  function handleDownloadRules() {
    if (!wafBundle) return
    const text = wafTab === 'nginx' ? wafBundle.nginx : wafBundle.modsecurity
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = wafTab === 'nginx' ? 'sql-sniffer-nginx.conf' : 'sql-sniffer-modsecurity.conf'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="mitigation-panel">
      <div className="mitigation-prevention-note">
        <Info size={15} aria-hidden="true" />
        <p>
          <strong>Defense-in-depth note:</strong> Temporary IP blocking and WAF rules mitigate repeated probing at the
          perimeter (IDS/IPS). True root-cause prevention of SQL injection requires{' '}
          <strong>parameterized queries / prepared statements</strong> in application code.
        </p>
      </div>

      {!readOnly && (
        <form className="mitigation-form" onSubmit={handleAddBlock}>
          <label className="form-field">
            <span>IP address (IPv4 / IPv6)</span>
            <input
              type="text"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="203.0.113.45"
              required
            />
          </label>
          <label className="form-field mitigation-ttl">
            <span>TTL (min)</span>
            <input
              type="number"
              min={1}
              max={10080}
              value={ttlMinutes}
              onChange={(e) => setTtlMinutes(Number(e.target.value) || 60)}
            />
          </label>
          <label className="form-field mitigation-reason">
            <span>Reason (optional)</span>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Repeated UNION SELECT probes"
              maxLength={180}
            />
          </label>
          <button type="submit" className="primary-button mitigation-submit" disabled={submitting || !ip.trim()}>
            {submitting ? <Loader2 size={14} className="spin-icon" aria-hidden="true" /> : <ShieldBan size={14} aria-hidden="true" />}
            Block IP
          </button>
        </form>
      )}

      <div className="mitigation-list-wrap">
        <div className="mitigation-subhead">
          <h4>Active temporary blocks ({blocks.length})</h4>
          {!readOnly && (
            <button type="button" className="secondary-button" disabled={wafLoading} onClick={() => void handleLoadWaf()}>
              {wafLoading && <Loader2 size={13} className="spin-icon" aria-hidden="true" />}
              {wafBundle ? 'Refresh WAF rules' : 'Export WAF / Nginx rules'}
            </button>
          )}
        </div>

        {loading ? (
          <p className="lab-note">Loading active mitigation rules…</p>
        ) : blocks.length === 0 ? (
          <p className="lab-note">No IP addresses are currently blocked.</p>
        ) : (
          <div className="research-table-wrap">
            <table className="research-table">
              <thead>
                <tr>
                  <th>IP</th>
                  <th>Reason</th>
                  <th>Expires</th>
                  <th>Blocked by</th>
                  {!readOnly && <th className="text-right">Action</th>}
                </tr>
              </thead>
              <tbody>
                {blocks.map((entry) => (
                  <tr key={entry.ip}>
                    <td className="mono">{entry.ip}</td>
                    <td>{entry.reason}</td>
                    <td className="mono">{absoluteTime(entry.expires_at)}</td>
                    <td>{entry.created_by}</td>
                    {!readOnly && (
                      <td className="text-right">
                        <button
                          type="button"
                          className="danger-button"
                          disabled={removingIp === entry.ip}
                          onClick={() => void handleRemove(entry.ip)}
                        >
                          {removingIp === entry.ip ? (
                            <Loader2 size={12} className="spin-icon" aria-hidden="true" />
                          ) : (
                            <Trash2 size={12} aria-hidden="true" />
                          )}
                          Unblock
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {wafBundle && !readOnly && (
        <div className="waf-export-box">
          <div className="waf-export-head">
            <div className="pref-subtabs" role="tablist" aria-label="WAF format">
              <button
                type="button"
                role="tab"
                className="pref-subtab"
                aria-selected={wafTab === 'nginx'}
                data-active={wafTab === 'nginx'}
                onClick={() => setWafTab('nginx')}
              >
                <span>Nginx</span>
              </button>
              <button
                type="button"
                role="tab"
                className="pref-subtab"
                aria-selected={wafTab === 'modsecurity'}
                data-active={wafTab === 'modsecurity'}
                onClick={() => setWafTab('modsecurity')}
              >
                <span>ModSecurity</span>
              </button>
            </div>
            <div className="waf-actions">
              <button type="button" className="secondary-button" onClick={handleCopyRules}>
                <Copy size={13} aria-hidden="true" /> Copy
              </button>
              <button type="button" className="secondary-button" onClick={handleDownloadRules}>
                <Download size={13} aria-hidden="true" /> Download .conf
              </button>
            </div>
          </div>
          <pre className="waf-code mono">{wafTab === 'nginx' ? wafBundle.nginx : wafBundle.modsecurity}</pre>
        </div>
      )}
    </div>
  )
}
