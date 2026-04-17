import { useState, useEffect } from 'react'
import { Plus, Play, Trash2, RefreshCw, Rss, CheckCircle, XCircle, Clock } from 'lucide-react'
import { getFeeds, createFeed, updateFeed, triggerFeedPoll, deleteFeed } from '../services/api'
import toast from 'react-hot-toast'

const FEED_TYPES = [
  { id: 'urlhaus',       label: 'URLhaus',        note: 'No key required' },
  { id: 'malwarebazaar', label: 'MalwareBazaar',  note: 'No key required' },
  { id: 'threatfox',     label: 'ThreatFox',      note: 'No key required' },
  { id: 'feodotracker',  label: 'Feodo Tracker',  note: 'No key required' },
  { id: 'openphish',     label: 'OpenPhish',      note: 'No key required' },
  { id: 'abuseipdb',     label: 'AbuseIPDB',      note: 'Free key @ abuseipdb.com' },
  { id: 'virustotal',    label: 'VirusTotal',     note: 'Free key @ virustotal.com' },
  { id: 'otx',           label: 'AlienVault OTX', note: 'Free key @ otx.alienvault.com' },
  { id: 'misp',          label: 'MISP',           note: 'Self-hosted MISP instance' },
]

function fmtInterval(secs) {
  if (!secs) return '—'
  if (secs < 60)   return `${secs}s`
  if (secs < 3600) return `${Math.round(secs/60)}m`
  return `${Math.round(secs/3600)}h`
}

function timeAgo(iso) {
  if (!iso) return 'Never'
  const diff = Date.now() - new Date(iso).getTime()
  const m = Math.floor(diff / 60000)
  if (m < 1)   return 'Just now'
  if (m < 60)  return `${m}m ago`
  if (m < 1440) return `${Math.floor(m/60)}h ago`
  return `${Math.floor(m/1440)}d ago`
}

export default function Feeds() {
  const [feeds, setFeeds]         = useState([])
  const [showCreate, setShowCreate] = useState(false)
  const [pollingId, setPollingId]  = useState(null)
  const [form, setForm] = useState({
    name: '', feed_type: 'urlhaus', url: '', poll_interval: 3600, description: '',
  })

  const fetchFeeds = () => getFeeds().then(r => setFeeds(r.data)).catch(() => {})
  useEffect(() => { fetchFeeds() }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    try {
      await createFeed({ ...form, poll_interval: Number(form.poll_interval) })
      toast.success('Feed created')
      setShowCreate(false)
      fetchFeeds()
    } catch { toast.error('Failed to create feed') }
  }

  const handlePoll = async (id) => {
    setPollingId(id)
    try {
      await triggerFeedPoll(id)
      toast.success('Poll triggered — IoCs will appear shortly')
    } catch { toast.error('Failed to trigger poll') }
    finally { setPollingId(null) }
  }

  const handleToggle = async (feed) => {
    try {
      await updateFeed(feed.id, { is_enabled: !feed.is_enabled })
      toast.success(feed.is_enabled ? 'Feed disabled' : 'Feed enabled')
      fetchFeeds()
    } catch { toast.error('Failed to update feed') }
  }

  const handleDelete = async (id) => {
    if (!window.confirm('Delete this feed?')) return
    try { await deleteFeed(id); toast.success('Feed deleted'); fetchFeeds() }
    catch { toast.error('Failed to delete feed') }
  }

  const totalIoCs  = feeds.reduce((s, f) => s + (f.iocs_fetched_total || 0), 0)
  const activeFeeds = feeds.filter(f => f.is_enabled).length

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Feed Management</h1>
          <p className="text-gray-400">Configure and monitor external threat intelligence sources</p>
        </div>
        <button onClick={() => setShowCreate(!showCreate)} className="btn-primary flex items-center gap-2">
          <Plus className="w-4 h-4" /> Add Feed
        </button>
      </div>

      {/* Stats strip */}
      <div className="grid grid-cols-3 gap-3">
        <div className="card text-center py-3">
          <p className="text-2xl font-bold text-white">{feeds.length}</p>
          <p className="text-xs text-gray-500 mt-0.5">Total Feeds</p>
        </div>
        <div className="card text-center py-3">
          <p className="text-2xl font-bold text-green-400">{activeFeeds}</p>
          <p className="text-xs text-gray-500 mt-0.5">Active</p>
        </div>
        <div className="card text-center py-3">
          <p className="text-2xl font-bold text-primary-400">{totalIoCs.toLocaleString()}</p>
          <p className="text-xs text-gray-500 mt-0.5">Total IoCs Ingested</p>
        </div>
      </div>

      {/* Create form */}
      {showCreate && (
        <form onSubmit={handleCreate} className="card grid grid-cols-1 md:grid-cols-3 gap-4 border-primary-600/30 bg-primary-600/5">
          <h3 className="md:col-span-3 text-base font-semibold text-white">Add New Feed</h3>
          <input placeholder="Feed Name *" value={form.name} onChange={e => setForm({...form, name: e.target.value})} className="input" required />
          <div>
            <select value={form.feed_type} onChange={e => setForm({...form, feed_type: e.target.value})} className="input w-full">
              {FEED_TYPES.map(t => <option key={t.id} value={t.id}>{t.label}</option>)}
            </select>
            <p className="text-xs text-gray-500 mt-1">
              {FEED_TYPES.find(t => t.id === form.feed_type)?.note}
            </p>
          </div>
          <input placeholder="Poll interval (seconds)" type="number" value={form.poll_interval}
            onChange={e => setForm({...form, poll_interval: e.target.value})} className="input" />
          <input placeholder="Custom URL (optional)" value={form.url}
            onChange={e => setForm({...form, url: e.target.value})} className="input md:col-span-2" />
          <textarea placeholder="Description (optional)" value={form.description}
            onChange={e => setForm({...form, description: e.target.value})} className="input md:col-span-3" rows={2} />
          <div className="md:col-span-3 flex gap-2">
            <button type="submit" className="btn-primary">Create Feed</button>
            <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      {/* Feed list */}
      <div className="space-y-3">
        {feeds.map(feed => {
          const isSuccess = feed.last_poll_status === 'success'
          const isError   = feed.last_poll_status && feed.last_poll_status !== 'success'
          return (
            <div key={feed.id}
              className={`card transition-all ${feed.is_enabled ? '' : 'opacity-60'}`}>
              <div className="flex items-center gap-4">
                {/* Status dot */}
                <div className={`w-3 h-3 rounded-full shrink-0 ${feed.is_enabled ? 'bg-green-500 shadow-lg shadow-green-500/30' : 'bg-gray-600'}`} />

                {/* Icon */}
                <div className="p-2 bg-dark-800 border border-dark-600 rounded-lg shrink-0">
                  <Rss className="w-4 h-4 text-primary-400" />
                </div>

                {/* Info */}
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h3 className="font-semibold text-white">{feed.name}</h3>
                    <span className="text-xs bg-dark-800 border border-dark-600 text-gray-400 px-2 py-0.5 rounded font-mono">
                      {feed.feed_type?.toUpperCase()}
                    </span>
                    {isSuccess && <CheckCircle className="w-3.5 h-3.5 text-green-400" />}
                    {isError   && <XCircle className="w-3.5 h-3.5 text-red-400" />}
                  </div>

                  <div className="flex items-center gap-4 mt-1 text-xs text-gray-500 flex-wrap">
                    <span className="flex items-center gap-1">
                      <Clock className="w-3 h-3" />
                      Last polled: {timeAgo(feed.last_poll)}
                    </span>
                    <span>Interval: {fmtInterval(feed.poll_interval)}</span>
                    {(feed.iocs_fetched_total || 0) > 0 && (
                      <span className="text-primary-400 font-medium">
                        {feed.iocs_fetched_total?.toLocaleString()} IoCs ingested
                      </span>
                    )}
                    {isError && (
                      <span className="text-red-400 truncate max-w-xs" title={feed.last_poll_status}>
                        Error: {feed.last_poll_status?.slice(0, 60)}
                      </span>
                    )}
                  </div>
                </div>

                {/* Actions */}
                <div className="flex items-center gap-1.5 shrink-0">
                  <button onClick={() => handlePoll(feed.id)} disabled={pollingId === feed.id}
                    title="Poll now"
                    className="p-2 rounded hover:bg-dark-700 text-gray-400 hover:text-green-400 transition-colors">
                    {pollingId === feed.id
                      ? <RefreshCw className="w-4 h-4 animate-spin" />
                      : <Play className="w-4 h-4" />}
                  </button>
                  <button onClick={() => handleToggle(feed)}
                    title={feed.is_enabled ? 'Disable' : 'Enable'}
                    className={`p-2 rounded hover:bg-dark-700 transition-colors ${feed.is_enabled ? 'text-green-400' : 'text-gray-600 hover:text-gray-400'}`}>
                    <RefreshCw className="w-4 h-4" />
                  </button>
                  <button onClick={() => handleDelete(feed.id)}
                    title="Delete"
                    className="p-2 rounded hover:bg-dark-700 text-gray-600 hover:text-red-400 transition-colors">
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            </div>
          )
        })}
        {!feeds.length && (
          <div className="text-center py-16 text-gray-500">
            <Rss className="w-12 h-12 mx-auto mb-3 opacity-20" />
            <p>No feeds configured. Add one to start ingesting threat intelligence.</p>
          </div>
        )}
      </div>
    </div>
  )
}
