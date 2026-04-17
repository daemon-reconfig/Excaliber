import { useState, useEffect } from 'react'
import { Shield, Download, ExternalLink, Search, ChevronDown, ChevronRight } from 'lucide-react'
import { getATTCKCoverage, getATTCKTechniques, getNavigatorLayer } from '../services/api'
import toast from 'react-hot-toast'

const TACTIC_LABELS = {
  'reconnaissance':         'Reconnaissance',
  'resource-development':   'Resource Development',
  'initial-access':         'Initial Access',
  'execution':              'Execution',
  'persistence':            'Persistence',
  'privilege-escalation':   'Privilege Escalation',
  'defense-evasion':        'Defense Evasion',
  'credential-access':      'Credential Access',
  'discovery':              'Discovery',
  'lateral-movement':       'Lateral Movement',
  'collection':             'Collection',
  'command-and-control':    'Command & Control',
  'exfiltration':           'Exfiltration',
  'impact':                 'Impact',
}

const TACTIC_COLORS = {
  'reconnaissance':       'bg-purple-500',
  'resource-development': 'bg-indigo-500',
  'initial-access':       'bg-red-500',
  'execution':            'bg-orange-500',
  'persistence':          'bg-yellow-500',
  'privilege-escalation': 'bg-amber-500',
  'defense-evasion':      'bg-lime-500',
  'credential-access':    'bg-green-500',
  'discovery':            'bg-teal-500',
  'lateral-movement':     'bg-cyan-500',
  'collection':           'bg-sky-500',
  'command-and-control':  'bg-blue-500',
  'exfiltration':         'bg-violet-500',
  'impact':               'bg-rose-500',
}

export default function ATTCKCoverage() {
  const [coverage, setCoverage]     = useState(null)
  const [techniques, setTechniques] = useState([])
  const [loading, setLoading]       = useState(true)
  const [search, setSearch]         = useState('')
  const [filterTactic, setFilterTactic] = useState('')
  const [expanded, setExpanded]     = useState({})
  const [page, setPage]             = useState(1)
  const PAGE_SIZE = 50

  useEffect(() => {
    Promise.all([
      getATTCKCoverage(),
      getATTCKTechniques({ limit: 700 }),
    ]).then(([covRes, techRes]) => {
      setCoverage(covRes.data)
      setTechniques(techRes.data)
    }).catch(() => toast.error('Failed to load ATT&CK data'))
     .finally(() => setLoading(false))
  }, [])

  const handleExportNavigator = async () => {
    try {
      const { data } = await getNavigatorLayer()
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a'); a.href = url
      a.download = 'itimap-attck-navigator-layer.json'; a.click()
      URL.revokeObjectURL(url)
      toast.success('Navigator layer exported')
    } catch { toast.error('Export failed') }
  }

  const filtered = techniques.filter(t => {
    const matchSearch = !search ||
      t.technique_id.toLowerCase().includes(search.toLowerCase()) ||
      t.name.toLowerCase().includes(search.toLowerCase())
    const matchTactic = !filterTactic || t.tactic === filterTactic
    return matchSearch && matchTactic
  })

  const paginated = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)
  const totalPages = Math.ceil(filtered.length / PAGE_SIZE)

  // Group by tactic for the heatmap section
  const byTactic = {}
  techniques.forEach(t => {
    if (!byTactic[t.tactic]) byTactic[t.tactic] = []
    byTactic[t.tactic].push(t)
  })

  const tacticOrder = Object.keys(TACTIC_LABELS)

  if (loading) return (
    <div className="flex items-center justify-center h-64">
      <div className="animate-spin w-8 h-8 border-2 border-primary-500 border-t-transparent rounded-full" />
    </div>
  )

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">MITRE ATT&CK Coverage</h1>
          <p className="text-gray-400">Technique coverage mapped from ingested IoCs and malware analysis</p>
        </div>
        <div className="flex gap-3">
          <a
            href="https://mitre-attack.github.io/attack-navigator/"
            target="_blank" rel="noreferrer"
            className="btn-secondary flex items-center gap-2 text-sm"
          >
            <ExternalLink className="w-4 h-4" /> ATT&CK Navigator
          </a>
          <button onClick={handleExportNavigator} className="btn-primary flex items-center gap-2 text-sm">
            <Download className="w-4 h-4" /> Export Layer JSON
          </button>
        </div>
      </div>

      {/* Coverage stat cards */}
      {coverage && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="card text-center">
            <p className="text-4xl font-bold text-primary-400">{coverage.total_techniques_in_db}</p>
            <p className="text-gray-400 mt-1 text-sm">Techniques in Database</p>
          </div>
          <div className="card text-center">
            <p className="text-4xl font-bold text-green-400">{coverage.techniques_with_iocs}</p>
            <p className="text-gray-400 mt-1 text-sm">Techniques with IoC Hits</p>
          </div>
          <div className="card text-center">
            <div className="relative inline-flex items-center justify-center mb-1">
              <p className="text-4xl font-bold text-yellow-400">{coverage.coverage_percentage?.toFixed(1)}%</p>
            </div>
            <p className="text-gray-400 text-sm">Coverage</p>
            <div className="w-full bg-dark-700 rounded-full h-2 mt-2">
              <div
                className="bg-yellow-400 h-2 rounded-full transition-all"
                style={{ width: `${Math.max(coverage.coverage_percentage || 0, 1)}%` }}
              />
            </div>
          </div>
        </div>
      )}

      {/* Tactic breakdown heatmap */}
      <div className="card">
        <h2 className="text-lg font-semibold text-white mb-4">Tactic Breakdown</h2>
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
          {tacticOrder.map(tactic => {
            const techs = byTactic[tactic] || []
            const covered = coverage?.by_tactic?.[tactic] || 0
            const total = techs.length
            const pct = total ? Math.round((covered / total) * 100) : 0
            const color = TACTIC_COLORS[tactic] || 'bg-gray-500'
            return (
              <button
                key={tactic}
                onClick={() => setFilterTactic(filterTactic === tactic ? '' : tactic)}
                className={`p-3 rounded-lg border text-left transition-all ${
                  filterTactic === tactic
                    ? 'border-primary-500 bg-primary-600/10'
                    : 'border-dark-600 bg-dark-800 hover:border-dark-500'
                }`}
              >
                <div className={`w-3 h-3 rounded-full ${color} mb-2`} />
                <p className="text-xs font-medium text-white leading-tight">{TACTIC_LABELS[tactic]}</p>
                <p className="text-xs text-gray-500 mt-1">{total} techniques</p>
                <div className="w-full bg-dark-700 rounded-full h-1 mt-2">
                  <div className={`${color} h-1 rounded-full`} style={{ width: `${pct}%` }} />
                </div>
              </button>
            )
          })}
        </div>
      </div>

      {/* Technique table */}
      <div className="card">
        <div className="flex items-center justify-between mb-4 flex-wrap gap-3">
          <h2 className="text-lg font-semibold text-white">
            Techniques
            {filterTactic && <span className="ml-2 text-sm text-primary-400">({TACTIC_LABELS[filterTactic]})</span>}
          </h2>
          <div className="flex gap-3 flex-wrap">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" />
              <input
                placeholder="Search technique..."
                value={search}
                onChange={e => { setSearch(e.target.value); setPage(1) }}
                className="input pl-9 w-56"
              />
            </div>
            <select
              value={filterTactic}
              onChange={e => { setFilterTactic(e.target.value); setPage(1) }}
              className="input"
            >
              <option value="">All Tactics</option>
              {tacticOrder.map(t => (
                <option key={t} value={t}>{TACTIC_LABELS[t]}</option>
              ))}
            </select>
            {(search || filterTactic) && (
              <button
                onClick={() => { setSearch(''); setFilterTactic(''); setPage(1) }}
                className="btn-secondary text-sm px-3"
              >Clear</button>
            )}
          </div>
        </div>

        <div className="text-sm text-gray-500 mb-3">
          Showing {filtered.length} of {techniques.length} techniques
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-gray-500 border-b border-dark-700">
                <th className="pb-3 pr-4 font-medium w-28">ID</th>
                <th className="pb-3 pr-4 font-medium">Name</th>
                <th className="pb-3 pr-4 font-medium">Tactic</th>
                <th className="pb-3 pr-4 font-medium">Platforms</th>
                <th className="pb-3 font-medium w-16 text-center">Sub</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-dark-800">
              {paginated.map(tech => (
                <tr key={tech.id} className="hover:bg-dark-800/50 transition-colors">
                  <td className="py-2.5 pr-4">
                    <a
                      href={tech.url} target="_blank" rel="noreferrer"
                      className="font-mono text-primary-400 hover:text-primary-300 text-xs"
                    >
                      {tech.technique_id}
                    </a>
                  </td>
                  <td className="py-2.5 pr-4 text-gray-200">{tech.name}</td>
                  <td className="py-2.5 pr-4">
                    <span className={`inline-block px-2 py-0.5 rounded text-xs text-white ${TACTIC_COLORS[tech.tactic] || 'bg-gray-500'}`}>
                      {TACTIC_LABELS[tech.tactic] || tech.tactic}
                    </span>
                  </td>
                  <td className="py-2.5 pr-4 text-gray-500 text-xs">
                    {(tech.platforms || []).slice(0, 3).join(', ')}
                    {(tech.platforms || []).length > 3 && ` +${tech.platforms.length - 3}`}
                  </td>
                  <td className="py-2.5 text-center text-gray-500 text-xs">
                    {tech.is_subtechnique ? '✓' : ''}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {totalPages > 1 && (
          <div className="flex items-center justify-between mt-4 pt-4 border-t border-dark-700">
            <button
              onClick={() => setPage(p => Math.max(1, p - 1))}
              disabled={page === 1}
              className="btn-secondary text-sm disabled:opacity-40"
            >← Prev</button>
            <span className="text-gray-400 text-sm">Page {page} of {totalPages}</span>
            <button
              onClick={() => setPage(p => Math.min(totalPages, p + 1))}
              disabled={page === totalPages}
              className="btn-secondary text-sm disabled:opacity-40"
            >Next →</button>
          </div>
        )}
      </div>
    </div>
  )
}
