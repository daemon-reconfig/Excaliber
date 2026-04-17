import { useState, useEffect } from 'react'
import { Search, Plus, ChevronLeft, ChevronRight, Shield, Trash2 } from 'lucide-react'
import SeverityBadge from '../components/common/SeverityBadge'
import { getIoCs, searchIoCs, createIoC, deleteIoC, getIoCStats } from '../services/api'
import toast from 'react-hot-toast'

const TYPE_COLORS = {
  ipv4:    'text-red-400 bg-red-500/10 border-red-500/20',
  ipv6:    'text-red-400 bg-red-500/10 border-red-500/20',
  domain:  'text-orange-400 bg-orange-500/10 border-orange-500/20',
  url:     'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
  md5:     'text-blue-400 bg-blue-500/10 border-blue-500/20',
  sha1:    'text-blue-400 bg-blue-500/10 border-blue-500/20',
  sha256:  'text-primary-400 bg-primary-500/10 border-primary-500/20',
  email:   'text-purple-400 bg-purple-500/10 border-purple-500/20',
  mutex:   'text-gray-400 bg-dark-800 border-dark-600',
  cve:     'text-pink-400 bg-pink-500/10 border-pink-500/20',
}

export default function IoCs() {
  const [iocs, setIoCs]             = useState([])
  const [stats, setStats]           = useState(null)
  const [search, setSearch]         = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [sevFilter, setSevFilter]   = useState('')
  const [page, setPage]             = useState(1)
  const [showCreate, setShowCreate] = useState(false)
  const [newIoC, setNewIoC] = useState({
    type: 'ipv4', value: '', severity: 'medium', confidence: 75, sources: '', tags: '',
  })

  const fetchIoCs = async () => {
    try {
      const params = { page, page_size: 50 }
      if (typeFilter) params.type = typeFilter
      if (sevFilter)  params.severity = sevFilter
      const { data } = search
        ? await searchIoCs(search, params)
        : await getIoCs(params)
      setIoCs(search ? (data.results || []) : data)
    } catch { toast.error('Failed to fetch IoCs') }
  }

  const fetchStats = () =>
    getIoCStats().then(r => setStats(r.data)).catch(() => {})

  useEffect(() => { fetchIoCs() }, [page, typeFilter, sevFilter])
  useEffect(() => { fetchStats() }, [])

  const handleSearch = (e) => {
    e.preventDefault(); setPage(1); fetchIoCs()
  }

  const handleCreate = async (e) => {
    e.preventDefault()
    try {
      await createIoC({
        ...newIoC,
        confidence: Number(newIoC.confidence),
        sources: newIoC.sources ? newIoC.sources.split(',').map(s => s.trim()) : [],
        tags:    newIoC.tags    ? newIoC.tags.split(',').map(s => s.trim())    : [],
      })
      toast.success('IoC created')
      setShowCreate(false)
      setNewIoC({ type:'ipv4', value:'', severity:'medium', confidence:75, sources:'', tags:'' })
      fetchIoCs(); fetchStats()
    } catch { toast.error('Failed to create IoC') }
  }

  const handleDelete = async (id) => {
    if (!window.confirm('Delete this IoC?')) return
    try { await deleteIoC(id); toast.success('Deleted'); fetchIoCs(); fetchStats() }
    catch { toast.error('Failed to delete') }
  }

  const total = stats?.total || 0

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">IoC Management</h1>
          <p className="text-gray-400">Indicators of Compromise tracking and correlation</p>
        </div>
        <button onClick={() => setShowCreate(!showCreate)} className="btn-primary flex items-center gap-2">
          <Plus className="w-4 h-4" /> Add IoC
        </button>
      </div>

      {/* Stats row */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <div className="card text-center py-3">
            <p className="text-2xl font-bold text-white">{total.toLocaleString()}</p>
            <p className="text-xs text-gray-500 mt-0.5">Total IoCs</p>
          </div>
          {['critical','high','medium'].map(sev => (
            <div key={sev} className="card text-center py-3">
              <p className={`text-2xl font-bold ${sev === 'critical' ? 'text-red-400' : sev === 'high' ? 'text-orange-400' : 'text-yellow-400'}`}>
                {(stats.by_severity?.[sev] || 0).toLocaleString()}
              </p>
              <p className="text-xs text-gray-500 mt-0.5 capitalize">{sev}</p>
            </div>
          ))}
        </div>
      )}

      {/* Type breakdown */}
      {stats?.by_type && (
        <div className="flex flex-wrap gap-2">
          {Object.entries(stats.by_type)
            .sort((a, b) => b[1] - a[1])
            .map(([type, count]) => (
              <button
                key={type}
                onClick={() => { setTypeFilter(typeFilter === type ? '' : type); setPage(1) }}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-all ${
                  typeFilter === type
                    ? 'bg-primary-600/20 text-primary-400 border-primary-600/30'
                    : (TYPE_COLORS[type.toLowerCase()] || 'text-gray-400 bg-dark-800 border-dark-600 hover:border-dark-500')
                }`}
              >
                {type.toUpperCase()} <span className="opacity-60 ml-1">{count.toLocaleString()}</span>
              </button>
            ))}
        </div>
      )}

      {/* Create form */}
      {showCreate && (
        <form onSubmit={handleCreate} className="card grid grid-cols-1 md:grid-cols-3 gap-4 border-primary-600/30 bg-primary-600/5">
          <h3 className="md:col-span-3 text-base font-semibold text-white">Add Indicator</h3>
          <select value={newIoC.type} onChange={e => setNewIoC({...newIoC, type: e.target.value})} className="input">
            {['ipv4','ipv6','domain','url','md5','sha1','sha256','email','filename','mutex','cve'].map(t => (
              <option key={t} value={t}>{t.toUpperCase()}</option>
            ))}
          </select>
          <input placeholder="Value *" value={newIoC.value} onChange={e => setNewIoC({...newIoC, value: e.target.value})} className="input" required />
          <select value={newIoC.severity} onChange={e => setNewIoC({...newIoC, severity: e.target.value})} className="input">
            {['critical','high','medium','low','info'].map(s => (
              <option key={s} value={s}>{s.toUpperCase()}</option>
            ))}
          </select>
          <input type="number" placeholder="Confidence (0-100)" value={newIoC.confidence}
            onChange={e => setNewIoC({...newIoC, confidence: e.target.value})} className="input" min="0" max="100" />
          <input placeholder="Sources (comma-separated)" value={newIoC.sources}
            onChange={e => setNewIoC({...newIoC, sources: e.target.value})} className="input" />
          <input placeholder="Tags (comma-separated)" value={newIoC.tags}
            onChange={e => setNewIoC({...newIoC, tags: e.target.value})} className="input" />
          <div className="md:col-span-3 flex gap-2">
            <button type="submit" className="btn-primary">Add IoC</button>
            <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      {/* Filters */}
      <div className="flex flex-wrap gap-3 items-center">
        <form onSubmit={handleSearch} className="flex gap-2 flex-1 min-w-60">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-gray-500" />
            <input value={search} onChange={e => setSearch(e.target.value)}
              placeholder="Search by value, hash, domain..." className="input w-full pl-10" />
          </div>
          <button type="submit" className="btn-primary px-4">Search</button>
        </form>
        <select value={sevFilter} onChange={e => { setSevFilter(e.target.value); setPage(1) }} className="input text-sm">
          <option value="">All Severities</option>
          {['critical','high','medium','low'].map(s => (
            <option key={s} value={s}>{s.toUpperCase()}</option>
          ))}
        </select>
        {(search || typeFilter || sevFilter) && (
          <button onClick={() => { setSearch(''); setTypeFilter(''); setSevFilter(''); setPage(1) }}
            className="btn-secondary text-sm px-3">Clear</button>
        )}
        <span className="text-xs text-gray-500 ml-auto self-center">
          Page {page} · {total.toLocaleString()} total
        </span>
      </div>

      {/* Table */}
      <div className="card overflow-x-auto p-0">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-dark-700">
              {['Type','Value','Severity','Confidence','Sources','Tags','First Seen',''].map(h => (
                <th key={h} className="text-left p-3.5 text-xs font-medium text-gray-500 uppercase tracking-wide">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {iocs.map(ioc => (
              <tr key={ioc.id || ioc.value} className="border-b border-dark-800 hover:bg-dark-800/40 transition-colors group">
                <td className="p-3.5">
                  <span className={`text-xs px-2 py-0.5 rounded border font-medium font-mono ${TYPE_COLORS[ioc.type?.toLowerCase()] || 'text-gray-400 bg-dark-800 border-dark-600'}`}>
                    {ioc.type?.toUpperCase()}
                  </span>
                </td>
                <td className="p-3.5 font-mono text-xs text-gray-300 max-w-xs">
                  <span className="truncate block" title={ioc.value}>{ioc.value}</span>
                </td>
                <td className="p-3.5"><SeverityBadge severity={ioc.severity} /></td>
                <td className="p-3.5">
                  <div className="flex items-center gap-2">
                    <div className="w-14 bg-dark-700 rounded-full h-1.5">
                      <div className={`h-1.5 rounded-full ${ioc.confidence >= 80 ? 'bg-green-500' : ioc.confidence >= 50 ? 'bg-yellow-500' : 'bg-red-500'}`}
                        style={{ width: `${ioc.confidence}%` }} />
                    </div>
                    <span className="text-xs text-gray-400">{Math.round(ioc.confidence)}%</span>
                  </div>
                </td>
                <td className="p-3.5">
                  <div className="flex flex-wrap gap-1">
                    {(ioc.sources || []).slice(0, 2).map(s => (
                      <span key={s} className="text-xs bg-dark-800 text-gray-500 px-1.5 py-0.5 rounded border border-dark-700">{s}</span>
                    ))}
                    {(ioc.sources || []).length > 2 && <span className="text-xs text-gray-600">+{ioc.sources.length - 2}</span>}
                  </div>
                </td>
                <td className="p-3.5">
                  <div className="flex flex-wrap gap-1">
                    {(ioc.tags || []).slice(0, 2).map(t => (
                      <span key={t} className="text-xs bg-primary-500/10 text-primary-400 border border-primary-500/20 px-1.5 py-0.5 rounded">{t}</span>
                    ))}
                    {(ioc.tags || []).length > 2 && <span className="text-xs text-gray-600">+{ioc.tags.length - 2}</span>}
                  </div>
                </td>
                <td className="p-3.5 text-xs text-gray-500 whitespace-nowrap">
                  {(ioc.created_at || ioc.first_seen)?.split('T')[0] || '—'}
                </td>
                <td className="p-3.5 opacity-0 group-hover:opacity-100 transition-opacity">
                  <button onClick={() => handleDelete(ioc.id)}
                    className="text-gray-600 hover:text-red-400 transition-colors p-1 rounded hover:bg-dark-700">
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!iocs.length && (
          <div className="text-center py-16 text-gray-500">
            <Shield className="w-12 h-12 mx-auto mb-3 opacity-20" />
            <p>No IoCs match the current filters</p>
          </div>
        )}
      </div>

      {/* Pagination */}
      <div className="flex items-center justify-center gap-3">
        <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}
          className="btn-secondary flex items-center gap-1 text-sm disabled:opacity-40">
          <ChevronLeft className="w-4 h-4" /> Prev
        </button>
        <span className="text-gray-400 text-sm">Page {page}</span>
        <button onClick={() => setPage(p => p + 1)} disabled={iocs.length < 50}
          className="btn-secondary flex items-center gap-1 text-sm disabled:opacity-40">
          Next <ChevronRight className="w-4 h-4" />
        </button>
      </div>
    </div>
  )
}
