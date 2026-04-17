import { useState, useEffect } from 'react'
import { Shield, Bug, Crosshair, Bell, Rss, Activity } from 'lucide-react'
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell, BarChart, Bar } from 'recharts'
import StatCard from '../components/common/StatCard'
import SeverityBadge, { VerdictBadge } from '../components/common/SeverityBadge'
import { getDashboardOverview, getIoCTimeline, getThreatLandscape } from '../services/api'

const SEVERITY_COLORS = { critical: '#dc2626', high: '#ea580c', medium: '#ca8a04', low: '#16a34a', info: '#2563eb' }

export default function Dashboard() {
  const [overview, setOverview] = useState(null)
  const [timeline, setTimeline] = useState([])
  const [landscape, setLandscape] = useState(null)

  useEffect(() => {
    getDashboardOverview().then((r) => setOverview(r.data)).catch(() => {})
    getIoCTimeline(30).then((r) => setTimeline(r.data)).catch(() => {})
    getThreatLandscape().then((r) => setLandscape(r.data)).catch(() => {})
  }, [])

  const severityData = landscape?.severity_distribution
    ? Object.entries(landscape.severity_distribution).map(([name, value]) => ({ name, value }))
    : []

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Threat Intelligence Dashboard</h1>
        <p className="text-gray-400 mt-1">Real-time overview of your threat landscape</p>
      </div>

      {/* Stat Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        <StatCard title="Total IoCs" value={overview?.total_iocs} icon={Shield} color="primary" trend={overview?.last_24h ? `+${overview.last_24h.new_iocs} today` : null} />
        <StatCard title="Samples Analyzed" value={overview?.total_samples} icon={Bug} color="orange" trend={overview?.last_24h ? `+${overview.last_24h.new_samples} today` : null} />
        <StatCard title="Active Campaigns" value={overview?.total_campaigns} icon={Crosshair} color="red" />
        <StatCard title="Open Alerts" value={overview?.open_alerts} icon={Bell} color="yellow" />
        <StatCard title="Active Feeds" value={overview?.active_feeds} icon={Rss} color="green" />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* IoC Timeline */}
        <div className="card lg:col-span-2">
          <h3 className="text-lg font-semibold text-white mb-4">IoC Ingestion Timeline (30 Days)</h3>
          <ResponsiveContainer width="100%" height={300}>
            <AreaChart data={timeline}>
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
              <XAxis dataKey="date" stroke="#64748b" tick={{ fontSize: 12 }} tickFormatter={(v) => v?.split('T')[0]?.slice(5)} />
              <YAxis stroke="#64748b" tick={{ fontSize: 12 }} />
              <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />
              <Area type="monotone" dataKey="count" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.15} strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Severity Distribution */}
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Severity Distribution</h3>
          <ResponsiveContainer width="100%" height={300}>
            <PieChart>
              <Pie data={severityData} cx="50%" cy="50%" innerRadius={60} outerRadius={100} dataKey="value" nameKey="name" label={({ name, value }) => `${name}: ${value}`}>
                {severityData.map((entry) => (
                  <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#64748b'} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Bottom Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Top IoC Types */}
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Top IoC Types</h3>
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={landscape?.top_ioc_types || []} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
              <XAxis type="number" stroke="#64748b" tick={{ fontSize: 12 }} />
              <YAxis dataKey="type" type="category" stroke="#64748b" tick={{ fontSize: 12 }} width={80} />
              <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />
              <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Recent Threat Samples */}
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Recent Threat Samples</h3>
          <div className="space-y-2">
            {(landscape?.recent_malicious_samples || []).map((s, i) => (
              <div key={i} className="flex items-center justify-between p-3 bg-dark-800 rounded-lg border border-dark-700">
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-mono text-gray-300 truncate">{s.filename || s.sha256?.slice(0, 24) + '...'}</p>
                  <p className="text-xs text-gray-500 mt-0.5">{s.submitted_at?.split('T')[0]}</p>
                </div>
                <div className="flex items-center gap-3 shrink-0 ml-3">
                  <div className="text-right">
                    <p className={`text-sm font-bold ${s.threat_score >= 80 ? 'text-red-400' : s.threat_score >= 40 ? 'text-orange-400' : 'text-green-400'}`}>
                      {s.threat_score}/100
                    </p>
                    <div className="w-16 bg-dark-700 rounded-full h-1 mt-1">
                      <div className={`h-1 rounded-full ${s.threat_score >= 80 ? 'bg-red-500' : s.threat_score >= 40 ? 'bg-orange-500' : 'bg-green-500'}`}
                        style={{ width: `${s.threat_score}%` }} />
                    </div>
                  </div>
                  <VerdictBadge verdict={s.verdict || 'malicious'} />
                </div>
              </div>
            ))}
            {(!landscape?.recent_malicious_samples?.length) && (
              <p className="text-gray-500 text-sm text-center py-8">No threat samples detected yet</p>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
