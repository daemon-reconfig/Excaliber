import { useState, useEffect } from 'react'
import { Bell, CheckCircle, Eye, AlertTriangle } from 'lucide-react'
import SeverityBadge, { StatusBadge } from '../components/common/SeverityBadge'
import StatCard from '../components/common/StatCard'
import { getAlerts, updateAlert, getAlertStats } from '../services/api'
import toast from 'react-hot-toast'

export default function Alerts() {
  const [alerts, setAlerts] = useState([])
  const [stats, setStats] = useState(null)
  const [statusFilter, setStatusFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')

  const fetchAlerts = async () => {
    const params = {}
    if (statusFilter) params.status = statusFilter
    if (severityFilter) params.severity = severityFilter
    try {
      const { data } = await getAlerts(params)
      setAlerts(data)
    } catch { toast.error('Failed to fetch alerts') }
  }

  useEffect(() => { fetchAlerts() }, [statusFilter, severityFilter])
  useEffect(() => { getAlertStats().then((r) => setStats(r.data)).catch(() => {}) }, [])

  const handleStatusChange = async (id, status) => {
    try {
      await updateAlert(id, { status })
      toast.success(`Alert ${status}`)
      fetchAlerts()
      getAlertStats().then((r) => setStats(r.data))
    } catch { toast.error('Failed to update') }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Alert Management</h1>
        <p className="text-gray-400">Monitor and respond to security alerts</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <StatCard title="Total Alerts" value={stats?.total} icon={Bell} color="primary" />
        <StatCard title="Open Alerts" value={stats?.open} icon={AlertTriangle} color="red" />
        <StatCard title="Critical" value={stats?.by_severity?.critical || 0} icon={AlertTriangle} color="red" />
        <StatCard title="High" value={stats?.by_severity?.high || 0} icon={AlertTriangle} color="orange" />
      </div>

      <div className="flex gap-4">
        <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="input">
          <option value="">All Statuses</option>
          {['new', 'acknowledged', 'investigating', 'resolved', 'false_positive'].map((s) => (
            <option key={s} value={s}>{s.replace('_', ' ').toUpperCase()}</option>
          ))}
        </select>
        <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className="input">
          <option value="">All Severities</option>
          {['critical', 'high', 'medium', 'low'].map((s) => (
            <option key={s} value={s}>{s.toUpperCase()}</option>
          ))}
        </select>
      </div>

      <div className="space-y-3">
        {alerts.map((alert) => (
          <div key={alert.id} className={`card border-l-4 ${alert.severity === 'critical' ? 'border-l-red-500' : alert.severity === 'high' ? 'border-l-orange-500' : alert.severity === 'medium' ? 'border-l-yellow-500' : 'border-l-green-500'}`}>
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <div className="flex items-center gap-3 mb-2">
                  <SeverityBadge severity={alert.severity} />
                  <StatusBadge status={alert.status} />
                  <span className="text-xs text-gray-500">{alert.alert_type?.replace('_', ' ')}</span>
                </div>
                <h3 className="text-white font-medium">{alert.title}</h3>
                {alert.description && <p className="text-sm text-gray-400 mt-1 line-clamp-2">{alert.description}</p>}
                <p className="text-xs text-gray-500 mt-2">{alert.created_at?.replace('T', ' ').slice(0, 19)}</p>
              </div>
              <div className="flex gap-1 ml-4">
                {alert.status === 'new' && (
                  <button onClick={() => handleStatusChange(alert.id, 'acknowledged')} className="btn-secondary p-2 text-xs" title="Acknowledge">
                    <Eye className="w-4 h-4" />
                  </button>
                )}
                {['new', 'acknowledged', 'investigating'].includes(alert.status) && (
                  <button onClick={() => handleStatusChange(alert.id, 'resolved')} className="btn-secondary p-2 text-xs" title="Resolve">
                    <CheckCircle className="w-4 h-4" />
                  </button>
                )}
              </div>
            </div>
          </div>
        ))}
        {!alerts.length && <p className="text-gray-500 text-center py-12">No alerts to display</p>}
      </div>
    </div>
  )
}
