import { useState, useEffect } from 'react'
import { Bell, CheckCircle, Eye, AlertTriangle, CheckCheck, RefreshCw } from 'lucide-react'
import SeverityBadge from '../components/common/SeverityBadge'
import { getAlerts, updateAlert, getAlertStats } from '../services/api'
import toast from 'react-hot-toast'

const SEV_BORDER = {
  critical: 'border-l-red-500',
  high:     'border-l-orange-500',
  medium:   'border-l-yellow-500',
  low:      'border-l-green-500',
}

const ALERT_TYPE_LABELS = {
  correlation_match:    'Correlation',
  new_ioc:             'New IoC',
  high_threat_sample:  'Malware',
  feed_match:          'Feed Match',
}

export default function Alerts() {
  const [alerts, setAlerts]           = useState([])
  const [stats, setStats]             = useState(null)
  const [statusFilter, setStatusFilter]   = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [page, setPage]               = useState(1)
  const [bulkLoading, setBulkLoading] = useState(false)
  const PAGE_SIZE = 50

  const fetchAlerts = async () => {
    const params = { page, page_size: PAGE_SIZE }
    if (statusFilter)   params.status   = statusFilter
    if (severityFilter) params.severity = severityFilter
    try {
      const { data } = await getAlerts(params)
      setAlerts(data)
    } catch { toast.error('Failed to fetch alerts') }
  }

  const fetchStats = () =>
    getAlertStats().then(r => setStats(r.data)).catch(() => {})

  useEffect(() => { fetchAlerts() }, [statusFilter, severityFilter, page])
  useEffect(() => { fetchStats() }, [])

  const handleStatusChange = async (id, status) => {
    try {
      await updateAlert(id, { status })
      fetchAlerts(); fetchStats()
    } catch { toast.error('Failed to update alert') }
  }

  const handleAcknowledgeAll = async () => {
    setBulkLoading(true)
    try {
      const newAlerts = alerts.filter(a => a.status === 'new')
      await Promise.all(newAlerts.map(a => updateAlert(a.id, { status: 'acknowledged' })))
      toast.success(`${newAlerts.length} alerts acknowledged`)
      fetchAlerts(); fetchStats()
    } catch { toast.error('Bulk acknowledge failed') }
    finally { setBulkLoading(false) }
  }

  const newCount = alerts.filter(a => a.status === 'new').length

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Alert Management</h1>
          <p className="text-gray-400">Monitor, triage, and respond to security alerts</p>
        </div>
        <div className="flex items-center gap-2">
          {newCount > 0 && (
            <button onClick={handleAcknowledgeAll} disabled={bulkLoading}
              className="btn-secondary flex items-center gap-2 text-sm">
              {bulkLoading
                ? <RefreshCw className="w-4 h-4 animate-spin" />
                : <CheckCheck className="w-4 h-4" />}
              Acknowledge All ({newCount})
            </button>
          )}
        </div>
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          { label: 'Total Alerts',   value: stats?.total,                    color: 'text-white' },
          { label: 'Open / New',     value: stats?.open,                     color: 'text-red-400' },
          { label: 'Critical',       value: stats?.by_severity?.critical || 0, color: 'text-red-400' },
          { label: 'High',           value: stats?.by_severity?.high || 0,    color: 'text-orange-400' },
        ].map(({ label, value, color }) => (
          <div key={label} className="card text-center py-3">
            <p className={`text-2xl font-bold ${color}`}>{(value || 0).toLocaleString()}</p>
            <p className="text-xs text-gray-500 mt-0.5">{label}</p>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3">
        <select value={statusFilter} onChange={e => { setStatusFilter(e.target.value); setPage(1) }} className="input text-sm">
          <option value="">All Statuses</option>
          {['new','acknowledged','investigating','resolved','false_positive'].map(s => (
            <option key={s} value={s}>{s.replace('_', ' ').replace(/\b\w/g, c => c.toUpperCase())}</option>
          ))}
        </select>
        <select value={severityFilter} onChange={e => { setSeverityFilter(e.target.value); setPage(1) }} className="input text-sm">
          <option value="">All Severities</option>
          {['critical','high','medium','low'].map(s => (
            <option key={s} value={s}>{s.toUpperCase()}</option>
          ))}
        </select>
        {(statusFilter || severityFilter) && (
          <button onClick={() => { setStatusFilter(''); setSeverityFilter(''); setPage(1) }}
            className="btn-secondary text-sm px-3">Clear filters</button>
        )}
        <span className="text-xs text-gray-500 self-center ml-auto">
          Showing {alerts.length} alert{alerts.length !== 1 ? 's' : ''}
          {stats?.total ? ` of ${stats.total.toLocaleString()} total` : ''}
        </span>
      </div>

      {/* Alert list */}
      <div className="space-y-2">
        {alerts.map(alert => (
          <div key={alert.id}
            className={`card border-l-4 ${SEV_BORDER[alert.severity] || 'border-l-gray-600'} py-3 px-4`}>
            <div className="flex items-start justify-between gap-4">
              <div className="flex-1 min-w-0">
                {/* Top row: badges + type */}
                <div className="flex items-center gap-2 mb-1.5 flex-wrap">
                  <SeverityBadge severity={alert.severity} />
                  <span className={`text-xs px-2 py-0.5 rounded border font-medium ${
                    alert.status === 'new'           ? 'text-blue-400 bg-blue-500/10 border-blue-500/20'
                    : alert.status === 'acknowledged'? 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20'
                    : alert.status === 'investigating'? 'text-orange-400 bg-orange-500/10 border-orange-500/20'
                    : alert.status === 'resolved'    ? 'text-green-400 bg-green-500/10 border-green-500/20'
                    : 'text-gray-400 bg-dark-800 border-dark-600'
                  }`}>
                    {alert.status.replace('_', ' ')}
                  </span>
                  {alert.alert_type && (
                    <span className="text-xs text-gray-500 bg-dark-800 border border-dark-600 px-2 py-0.5 rounded">
                      {ALERT_TYPE_LABELS[alert.alert_type] || alert.alert_type.replace('_', ' ')}
                    </span>
                  )}
                  <span className="text-xs text-gray-600 ml-auto">
                    {alert.created_at?.replace('T', ' ').slice(0, 16)}
                  </span>
                </div>

                {/* Title */}
                <h3 className="text-sm font-medium text-white leading-snug">{alert.title}</h3>

                {/* Description */}
                {alert.description && (
                  <p className="text-xs text-gray-500 mt-1 line-clamp-1">{alert.description}</p>
                )}
              </div>

              {/* Actions */}
              <div className="flex gap-1 shrink-0">
                {alert.status === 'new' && (
                  <button onClick={() => handleStatusChange(alert.id, 'acknowledged')}
                    title="Acknowledge"
                    className="p-1.5 rounded hover:bg-dark-700 text-gray-400 hover:text-yellow-400 transition-colors">
                    <Eye className="w-4 h-4" />
                  </button>
                )}
                {['new','acknowledged','investigating'].includes(alert.status) && (
                  <button onClick={() => handleStatusChange(alert.id, 'resolved')}
                    title="Mark resolved"
                    className="p-1.5 rounded hover:bg-dark-700 text-gray-400 hover:text-green-400 transition-colors">
                    <CheckCircle className="w-4 h-4" />
                  </button>
                )}
              </div>
            </div>
          </div>
        ))}
        {!alerts.length && (
          <div className="text-center py-16 text-gray-500">
            <Bell className="w-12 h-12 mx-auto mb-3 opacity-20" />
            <p>No alerts match the current filters</p>
          </div>
        )}
      </div>

      {/* Pagination */}
      {alerts.length >= PAGE_SIZE && (
        <div className="flex items-center justify-center gap-3">
          <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}
            className="btn-secondary text-sm disabled:opacity-40">← Prev</button>
          <span className="text-gray-400 text-sm">Page {page}</span>
          <button onClick={() => setPage(p => p + 1)}
            className="btn-secondary text-sm">Next →</button>
        </div>
      )}
    </div>
  )
}
