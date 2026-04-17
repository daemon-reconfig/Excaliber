import { useState, useEffect } from 'react'
import { FileText, Download, BarChart3, Shield, Bug, Loader2, ExternalLink, TrendingUp, AlertTriangle, Crosshair, ChevronRight } from 'lucide-react'
import {
  getExecutiveReport, getCampaignReport, getSamplePDFReport,
  exportIoCs, getReportCampaigns, getDashboardOverview, getIoCStats, getSamples,
} from '../services/api'
import { VerdictBadge, StatusBadge } from '../components/common/SeverityBadge'
import toast from 'react-hot-toast'

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = filename; a.click()
  URL.revokeObjectURL(url)
}

const SEV_COLORS = {
  critical: 'text-red-400 bg-red-500/10 border-red-500/20',
  high:     'text-orange-400 bg-orange-500/10 border-orange-500/20',
  medium:   'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
  low:      'text-green-400 bg-green-500/10 border-green-500/20',
}

export default function Reports() {
  const [reportType, setReportType] = useState('executive')
  const [loading, setLoading] = useState(false)
  const [overview, setOverview] = useState(null)
  const [iocStats, setIocStats] = useState(null)
  const [campaigns, setCampaigns] = useState([])
  const [samples, setSamples] = useState([])
  const [selectedCampaign, setSelectedCampaign] = useState('')
  const [execDays, setExecDays] = useState('30')
  const [iocFmt, setIocFmt] = useState('stix')
  const [iocSev, setIocSev] = useState('')
  const [iocHours, setIocHours] = useState('')

  useEffect(() => {
    getDashboardOverview().then(r => setOverview(r.data)).catch(() => {})
    getIoCStats().then(r => setIocStats(r.data)).catch(() => {})
    getReportCampaigns().then(r => {
      setCampaigns(r.data)
      if (r.data.length > 0) setSelectedCampaign(String(r.data[0].id))
    }).catch(() => {})
    getSamples({ page_size: 50 }).then(r => setSamples(r.data)).catch(() => {})
  }, [])

  const handleExecutive = async (fmt) => {
    setLoading(true)
    try {
      const res = await getExecutiveReport(execDays, fmt)
      if (fmt === 'pdf') {
        downloadBlob(res.data, `executive-summary-${execDays}d.pdf`)
        toast.success('PDF downloaded')
      } else {
        const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: 'application/json' })
        downloadBlob(blob, `executive-summary-${execDays}d.json`)
        toast.success('JSON downloaded')
      }
    } catch (e) { toast.error('Report failed: ' + (e.response?.data?.detail || e.message)) }
    finally { setLoading(false) }
  }

  const handleCampaign = async (id) => {
    setLoading(true)
    try {
      const res = await getCampaignReport(id, 'pdf')
      const camp = campaigns.find(c => String(c.id) === String(id))
      downloadBlob(res.data, `campaign-${camp?.name?.replace(/\s+/g, '-') || id}.pdf`)
      toast.success('Campaign report downloaded')
    } catch (e) { toast.error('Report failed: ' + (e.response?.data?.detail || e.message)) }
    finally { setLoading(false) }
  }

  const handleIocExport = async () => {
    setLoading(true)
    try {
      const res = await exportIoCs(iocFmt, iocSev || null, iocHours ? parseInt(iocHours) : null)
      const ext = iocFmt === 'csv' ? 'csv' : 'json'
      downloadBlob(res.data, `itimap-iocs-${iocFmt}.${ext}`)
      toast.success(`${iocFmt.toUpperCase()} export downloaded`)
    } catch (e) { toast.error('Export failed: ' + (e.response?.data?.detail || e.message)) }
    finally { setLoading(false) }
  }

  const handleSampleReport = async (id) => {
    setLoading(true)
    try {
      const res = await getSamplePDFReport(id, 'pdf')
      downloadBlob(res.data, `malware-analysis-${id}.pdf`)
      toast.success('Sample report downloaded')
    } catch (e) { toast.error('Report failed: ' + (e.response?.data?.detail || e.message)) }
    finally { setLoading(false) }
  }

  const sevMap = iocStats?.by_severity || {}
  const totalIocs = iocStats?.total || overview?.total_iocs || 0

  const reportTypes = [
    { id: 'executive', label: 'Executive Summary',   description: 'Full threat landscape overview with stats, top IoCs, campaign activity, and recommendations', icon: TrendingUp,    count: `${execDays}d window` },
    { id: 'campaign',  label: 'Campaign Report',     description: 'Deep-dive into a specific campaign with IoC list and ATT&CK technique mapping',                icon: Crosshair,    count: `${campaigns.length} campaigns` },
    { id: 'ioc',       label: 'IoC Export',          description: 'Export indicators in STIX 2.1, CSV, or JSON for sharing and platform import',                   icon: Shield,       count: `${totalIocs.toLocaleString()} IoCs` },
    { id: 'sample',    label: 'Sample Analysis',     description: 'Full malware report: static analysis, sandbox results, network/process/file activity',           icon: Bug,          count: `${samples.length} analyzed` },
  ]

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-white">Reports &amp; Export</h1>
        <p className="text-gray-400">Generate professional PDF reports and export threat intelligence</p>
      </div>

      {/* Live Platform Snapshot */}
      {overview && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {[
            { label: 'Total IoCs',       value: (overview.total_iocs || 0).toLocaleString(), sub: `+${overview.last_24h?.new_iocs || 0} today`,   color: 'text-primary-400' },
            { label: 'Open Alerts',      value: (overview.open_alerts || 0).toLocaleString(), sub: 'requiring triage',                             color: 'text-red-400' },
            { label: 'Active Campaigns', value: overview.total_campaigns || 0,               sub: 'tracked campaigns',                             color: 'text-orange-400' },
            { label: 'Samples Analyzed', value: overview.total_samples || 0,                 sub: `${overview.total_samples || 0} total submitted`, color: 'text-green-400' },
          ].map(({ label, value, sub, color }) => (
            <div key={label} className="card text-center py-4">
              <p className={`text-3xl font-bold ${color}`}>{value}</p>
              <p className="text-xs text-gray-400 mt-1">{label}</p>
              <p className="text-xs text-gray-600 mt-0.5">{sub}</p>
            </div>
          ))}
        </div>
      )}

      {/* IoC Severity Breakdown */}
      {iocStats && (
        <div className="card">
          <h3 className="text-sm font-semibold text-gray-400 uppercase tracking-wide mb-3">IoC Severity Breakdown</h3>
          <div className="flex gap-3 flex-wrap">
            {['critical','high','medium','low','info'].map(sev => {
              const count = sevMap[sev] || 0
              const pct = totalIocs ? Math.round((count / totalIocs) * 100) : 0
              return (
                <div key={sev} className={`flex-1 min-w-24 px-4 py-3 rounded-lg border ${SEV_COLORS[sev] || 'text-gray-400 bg-dark-800 border-dark-600'}`}>
                  <p className="text-xl font-bold">{count.toLocaleString()}</p>
                  <p className="text-xs font-medium uppercase mt-0.5">{sev}</p>
                  <p className="text-xs opacity-60 mt-0.5">{pct}% of total</p>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Report type selector */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {reportTypes.map(({ id, label, description, icon: Icon, count }) => (
          <button
            key={id}
            onClick={() => setReportType(id)}
            className={`card text-left transition-all ${
              reportType === id
                ? 'border-primary-500/50 bg-primary-600/5 shadow-lg shadow-primary-500/5'
                : 'hover:border-dark-500'
            }`}
          >
            <div className="flex items-start gap-3">
              <div className={`p-2.5 rounded-lg border ${reportType === id ? 'bg-primary-600/20 border-primary-500/30' : 'bg-dark-800 border-dark-600'}`}>
                <Icon className={`w-5 h-5 ${reportType === id ? 'text-primary-400' : 'text-gray-400'}`} />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="font-semibold text-white">{label}</h3>
                  <span className="text-xs text-gray-500 shrink-0">{count}</span>
                </div>
                <p className="text-xs text-gray-400 mt-1 leading-relaxed">{description}</p>
              </div>
              {reportType === id && <ChevronRight className="w-4 h-4 text-primary-400 shrink-0 mt-1" />}
            </div>
          </button>
        ))}
      </div>

      {/* Generate panel */}
      <div className="card">
        {/* ── Executive ── */}
        {reportType === 'executive' && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">Executive Threat Intelligence Summary</h3>
            </div>
            {overview && (
              <div className="grid grid-cols-3 gap-3 p-4 bg-dark-800 rounded-lg border border-dark-600">
                <div className="text-center">
                  <p className="text-2xl font-bold text-primary-400">{(overview.total_iocs || 0).toLocaleString()}</p>
                  <p className="text-xs text-gray-500">Total IoCs</p>
                </div>
                <div className="text-center border-x border-dark-600">
                  <p className="text-2xl font-bold text-red-400">{(overview.open_alerts || 0).toLocaleString()}</p>
                  <p className="text-xs text-gray-500">Open Alerts</p>
                </div>
                <div className="text-center">
                  <p className="text-2xl font-bold text-orange-400">{overview.total_campaigns || 0}</p>
                  <p className="text-xs text-gray-500">Campaigns</p>
                </div>
              </div>
            )}
            <p className="text-sm text-gray-400">
              Generates a full-page PDF with severity breakdown, top critical IoCs, active campaigns,
              critical alert summary, and strategic recommendations.
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <div>
                <label className="text-xs text-gray-500 block mb-1">Time Period</label>
                <select className="input" value={execDays} onChange={e => setExecDays(e.target.value)}>
                  <option value="7">Last 7 days</option>
                  <option value="30">Last 30 days</option>
                  <option value="90">Last 90 days</option>
                  <option value="365">Last 365 days</option>
                </select>
              </div>
              <div className="flex gap-2 mt-4">
                <button onClick={() => handleExecutive('pdf')} disabled={loading} className="btn-primary flex items-center gap-2">
                  {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
                  Download PDF
                </button>
                <button onClick={() => handleExecutive('json')} disabled={loading} className="btn-secondary flex items-center gap-2">
                  <Download className="w-4 h-4" /> JSON
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ── Campaign ── */}
        {reportType === 'campaign' && (
          <div className="space-y-4">
            <h3 className="text-lg font-semibold text-white">Campaign Report</h3>
            <p className="text-sm text-gray-400">Click a campaign to generate its full PDF report with IoC list and ATT&amp;CK mapping.</p>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-gray-500 uppercase border-b border-dark-700">
                    <th className="pb-2 pr-4">Campaign</th>
                    <th className="pb-2 pr-4">Threat Actor</th>
                    <th className="pb-2 pr-4">Status</th>
                    <th className="pb-2 pr-4">Confidence</th>
                    <th className="pb-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-800">
                  {campaigns.map(c => (
                    <tr key={c.id} className="hover:bg-dark-800/40 transition-colors">
                      <td className="py-2.5 pr-4 font-medium text-gray-200">{c.name}</td>
                      <td className="py-2.5 pr-4 text-gray-400">{c.threat_actor || '—'}</td>
                      <td className="py-2.5 pr-4">
                        <span className={`text-xs px-2 py-0.5 rounded-full border font-medium ${
                          c.status === 'active' ? 'text-red-400 bg-red-500/10 border-red-500/20'
                          : c.status === 'monitoring' ? 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20'
                          : 'text-gray-400 bg-dark-800 border-dark-600'
                        }`}>{c.status}</span>
                      </td>
                      <td className="py-2.5 pr-4">
                        <div className="flex items-center gap-2">
                          <div className="w-16 bg-dark-700 rounded-full h-1.5">
                            <div className="bg-primary-500 h-1.5 rounded-full" style={{ width: `${c.confidence || 0}%` }} />
                          </div>
                          <span className="text-gray-400 text-xs">{c.confidence || 0}%</span>
                        </div>
                      </td>
                      <td className="py-2.5">
                        <button
                          onClick={() => handleCampaign(c.id)}
                          disabled={loading}
                          className="flex items-center gap-1.5 text-xs text-primary-400 hover:text-primary-300 font-medium"
                        >
                          {loading ? <Loader2 className="w-3 h-3 animate-spin" /> : <Download className="w-3 h-3" />}
                          PDF
                        </button>
                      </td>
                    </tr>
                  ))}
                  {campaigns.length === 0 && (
                    <tr><td colSpan={5} className="py-8 text-center text-gray-500">No campaigns available</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ── IoC Export ── */}
        {reportType === 'ioc' && (
          <div className="space-y-4">
            <h3 className="text-lg font-semibold text-white">IoC Export</h3>

            {/* Stats row */}
            {iocStats && (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 p-4 bg-dark-800 rounded-lg border border-dark-600">
                {Object.entries(iocStats.by_type || {}).slice(0, 4).map(([type, count]) => (
                  <div key={type} className="text-center">
                    <p className="text-xl font-bold text-primary-400">{count.toLocaleString()}</p>
                    <p className="text-xs text-gray-500 uppercase">{type}</p>
                  </div>
                ))}
              </div>
            )}

            <p className="text-sm text-gray-400">
              STIX 2.1 bundles are directly importable into MISP, OpenCTI, and other threat platforms.
              CSV and JSON are available for spreadsheet tooling and custom integrations.
            </p>
            <div className="flex flex-wrap gap-3 items-end">
              <div>
                <label className="text-xs text-gray-500 block mb-1">Format</label>
                <select className="input" value={iocFmt} onChange={e => setIocFmt(e.target.value)}>
                  <option value="stix">STIX 2.1 JSON</option>
                  <option value="csv">CSV</option>
                  <option value="json">JSON</option>
                </select>
              </div>
              <div>
                <label className="text-xs text-gray-500 block mb-1">Severity</label>
                <select className="input" value={iocSev} onChange={e => setIocSev(e.target.value)}>
                  <option value="">All severities</option>
                  <option value="critical">Critical only</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                </select>
              </div>
              <div>
                <label className="text-xs text-gray-500 block mb-1">Window</label>
                <select className="input" value={iocHours} onChange={e => setIocHours(e.target.value)}>
                  <option value="">All time</option>
                  <option value="24">Last 24h</option>
                  <option value="168">Last 7 days</option>
                  <option value="720">Last 30 days</option>
                </select>
              </div>
              <button onClick={handleIocExport} disabled={loading} className="btn-primary flex items-center gap-2">
                {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
                Export {iocFmt.toUpperCase()}
              </button>
            </div>
          </div>
        )}

        {/* ── Sample ── */}
        {reportType === 'sample' && (
          <div className="space-y-4">
            <h3 className="text-lg font-semibold text-white">Sample Analysis Reports</h3>
            <p className="text-sm text-gray-400">
              Click any completed sample to generate a full PDF report including static analysis,
              sandbox behavioral results, network activity, and threat score breakdown.
            </p>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-gray-500 uppercase border-b border-dark-700">
                    <th className="pb-2 pr-4">Filename</th>
                    <th className="pb-2 pr-4">Type</th>
                    <th className="pb-2 pr-4">Verdict</th>
                    <th className="pb-2 pr-4">Score</th>
                    <th className="pb-2 pr-4">Status</th>
                    <th className="pb-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-800">
                  {samples.filter(s => s.analysis_status === 'completed').map(s => (
                    <tr key={s.id} className="hover:bg-dark-800/40 transition-colors">
                      <td className="py-2.5 pr-4 font-mono text-xs text-gray-300">{s.filename || s.sha256?.slice(0,24) + '…'}</td>
                      <td className="py-2.5 pr-4 text-gray-400">{s.file_type || '—'}</td>
                      <td className="py-2.5 pr-4"><VerdictBadge verdict={s.verdict} /></td>
                      <td className="py-2.5 pr-4">
                        <div className="flex items-center gap-2">
                          <div className="w-14 bg-dark-700 rounded-full h-1.5">
                            <div className={`h-1.5 rounded-full ${s.threat_score >= 80 ? 'bg-red-500' : s.threat_score >= 40 ? 'bg-orange-500' : 'bg-green-500'}`}
                              style={{ width: `${s.threat_score}%` }} />
                          </div>
                          <span className={`text-xs font-bold ${s.threat_score >= 80 ? 'text-red-400' : s.threat_score >= 40 ? 'text-orange-400' : 'text-green-400'}`}>{s.threat_score}</span>
                        </div>
                      </td>
                      <td className="py-2.5 pr-4"><StatusBadge status={s.analysis_status} /></td>
                      <td className="py-2.5">
                        <button
                          onClick={() => handleSampleReport(s.id)}
                          disabled={loading}
                          className="flex items-center gap-1.5 text-xs text-primary-400 hover:text-primary-300 font-medium"
                        >
                          {loading ? <Loader2 className="w-3 h-3 animate-spin" /> : <Download className="w-3 h-3" />}
                          PDF
                        </button>
                      </td>
                    </tr>
                  ))}
                  {samples.filter(s => s.analysis_status === 'completed').length === 0 && (
                    <tr><td colSpan={6} className="py-8 text-center text-gray-500">No completed samples yet</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* ATT&CK Navigator */}
      <div className="card">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="text-lg font-semibold text-white">MITRE ATT&amp;CK Navigator Layer</h3>
            <p className="text-sm text-gray-400 mt-1">
              Export a JSON layer showing which techniques have been observed in your environment.
              Load directly into the official ATT&amp;CK Navigator.
            </p>
          </div>
        </div>
        <div className="flex gap-3 mt-4">
          <a href="https://mitre-attack.github.io/attack-navigator/" target="_blank" rel="noreferrer"
            className="btn-secondary flex items-center gap-2 text-sm">
            <ExternalLink className="w-4 h-4" /> Open Navigator
          </a>
          <a href="/api/v1/attck/navigator-layer" download="itimap-attck-layer.json"
            className="btn-primary flex items-center gap-2 text-sm">
            <Download className="w-4 h-4" /> Download Layer JSON
          </a>
        </div>
      </div>
    </div>
  )
}
