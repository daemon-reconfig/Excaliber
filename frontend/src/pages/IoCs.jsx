import { useState, useEffect } from 'react'
import { Search, Plus, Upload, Filter, ChevronLeft, ChevronRight } from 'lucide-react'
import SeverityBadge from '../components/common/SeverityBadge'
import { getIoCs, searchIoCs, createIoC, deleteIoC } from '../services/api'
import toast from 'react-hot-toast'

export default function IoCs() {
  const [iocs, setIoCs] = useState([])
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [sevFilter, setSevFilter] = useState('')
  const [page, setPage] = useState(1)
  const [showCreate, setShowCreate] = useState(false)
  const [newIoC, setNewIoC] = useState({ type: 'ipv4', value: '', severity: 'medium', confidence: 50, sources: '', tags: '' })

  const fetchIoCs = async () => {
    try {
      const params = { page, page_size: 50 }
      if (typeFilter) params.type = typeFilter
      if (sevFilter) params.severity = sevFilter
      const { data } = search ? await searchIoCs(search, params) : await getIoCs(params)
      setIoCs(search ? data.results || [] : data)
    } catch {
      toast.error('Failed to fetch IoCs')
    }
  }

  useEffect(() => { fetchIoCs() }, [page, typeFilter, sevFilter])

  const handleSearch = (e) => {
    e.preventDefault()
    setPage(1)
    fetchIoCs()
  }

  const handleCreate = async (e) => {
    e.preventDefault()
    try {
      await createIoC({
        ...newIoC,
        confidence: Number(newIoC.confidence),
        sources: newIoC.sources ? newIoC.sources.split(',').map((s) => s.trim()) : [],
        tags: newIoC.tags ? newIoC.tags.split(',').map((s) => s.trim()) : [],
      })
      toast.success('IoC created')
      setShowCreate(false)
      fetchIoCs()
    } catch {
      toast.error('Failed to create IoC')
    }
  }

  const handleDelete = async (id) => {
    if (!confirm('Delete this IoC?')) return
    try {
      await deleteIoC(id)
      toast.success('IoC deleted')
      fetchIoCs()
    } catch {
      toast.error('Failed to delete')
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">IoC Management</h1>
          <p className="text-gray-400">Indicators of Compromise tracking and correlation</p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => setShowCreate(!showCreate)} className="btn-primary flex items-center gap-2">
            <Plus className="w-4 h-4" /> Add IoC
          </button>
        </div>
      </div>

      {/* Create Form */}
      {showCreate && (
        <form onSubmit={handleCreate} className="card grid grid-cols-1 md:grid-cols-3 gap-4">
          <select value={newIoC.type} onChange={(e) => setNewIoC({ ...newIoC, type: e.target.value })} className="input">
            {['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email', 'filename', 'mutex', 'cve'].map((t) => (
              <option key={t} value={t}>{t.toUpperCase()}</option>
            ))}
          </select>
          <input placeholder="Value" value={newIoC.value} onChange={(e) => setNewIoC({ ...newIoC, value: e.target.value })} className="input" required />
          <select value={newIoC.severity} onChange={(e) => setNewIoC({ ...newIoC, severity: e.target.value })} className="input">
            {['critical', 'high', 'medium', 'low', 'info'].map((s) => (
              <option key={s} value={s}>{s.toUpperCase()}</option>
            ))}
          </select>
          <input type="number" placeholder="Confidence (0-100)" value={newIoC.confidence} onChange={(e) => setNewIoC({ ...newIoC, confidence: e.target.value })} className="input" min="0" max="100" />
          <input placeholder="Sources (comma-separated)" value={newIoC.sources} onChange={(e) => setNewIoC({ ...newIoC, sources: e.target.value })} className="input" />
          <input placeholder="Tags (comma-separated)" value={newIoC.tags} onChange={(e) => setNewIoC({ ...newIoC, tags: e.target.value })} className="input" />
          <div className="md:col-span-3 flex gap-2">
            <button type="submit" className="btn-primary">Create</button>
            <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      {/* Filters */}
      <div className="flex flex-wrap gap-4 items-center">
        <form onSubmit={handleSearch} className="flex gap-2 flex-1 min-w-[300px]">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-gray-500" />
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search IoCs..." className="input w-full pl-10" />
          </div>
          <button type="submit" className="btn-primary">Search</button>
        </form>
        <select value={typeFilter} onChange={(e) => { setTypeFilter(e.target.value); setPage(1) }} className="input">
          <option value="">All Types</option>
          {['ipv4', 'domain', 'url', 'md5', 'sha256', 'email'].map((t) => (
            <option key={t} value={t}>{t.toUpperCase()}</option>
          ))}
        </select>
        <select value={sevFilter} onChange={(e) => { setSevFilter(e.target.value); setPage(1) }} className="input">
          <option value="">All Severities</option>
          {['critical', 'high', 'medium', 'low'].map((s) => (
            <option key={s} value={s}>{s.toUpperCase()}</option>
          ))}
        </select>
      </div>

      {/* Table */}
      <div className="card overflow-x-auto p-0">
        <table className="w-full">
          <thead>
            <tr className="border-b border-dark-700">
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Type</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Value</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Severity</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Confidence</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Sources</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Last Seen</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Actions</th>
            </tr>
          </thead>
          <tbody>
            {iocs.map((ioc) => (
              <tr key={ioc.id || ioc.value} className="table-row">
                <td className="p-4"><span className="badge badge-info">{ioc.type?.toUpperCase()}</span></td>
                <td className="p-4 font-mono text-sm text-gray-300 max-w-xs truncate">{ioc.value}</td>
                <td className="p-4"><SeverityBadge severity={ioc.severity} /></td>
                <td className="p-4">
                  <div className="flex items-center gap-2">
                    <div className="w-16 bg-dark-700 rounded-full h-1.5">
                      <div className="bg-primary-500 h-1.5 rounded-full" style={{ width: `${ioc.confidence}%` }} />
                    </div>
                    <span className="text-sm text-gray-400">{ioc.confidence}%</span>
                  </div>
                </td>
                <td className="p-4">
                  <div className="flex flex-wrap gap-1">
                    {(ioc.sources || []).slice(0, 3).map((s) => (
                      <span key={s} className="text-xs bg-dark-800 text-gray-400 px-2 py-0.5 rounded">{s}</span>
                    ))}
                  </div>
                </td>
                <td className="p-4 text-sm text-gray-400">{ioc.last_seen?.split('T')[0]}</td>
                <td className="p-4">
                  <button onClick={() => handleDelete(ioc.id)} className="text-red-400 hover:text-red-300 text-sm">Delete</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!iocs.length && <p className="text-gray-500 text-center py-12">No IoCs found</p>}
      </div>

      {/* Pagination */}
      <div className="flex justify-center gap-2">
        <button onClick={() => setPage(Math.max(1, page - 1))} disabled={page === 1} className="btn-secondary flex items-center gap-1">
          <ChevronLeft className="w-4 h-4" /> Prev
        </button>
        <span className="px-4 py-2 text-gray-400">Page {page}</span>
        <button onClick={() => setPage(page + 1)} disabled={iocs.length < 50} className="btn-secondary flex items-center gap-1">
          Next <ChevronRight className="w-4 h-4" />
        </button>
      </div>
    </div>
  )
}
