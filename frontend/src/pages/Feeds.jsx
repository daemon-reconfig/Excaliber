import { useState, useEffect } from 'react'
import { Plus, Play, Trash2, RefreshCw } from 'lucide-react'
import { StatusBadge } from '../components/common/SeverityBadge'
import { getFeeds, createFeed, updateFeed, triggerFeedPoll, deleteFeed } from '../services/api'
import toast from 'react-hot-toast'

const FEED_TYPES = [
  // No API key needed
  { id: 'urlhaus',      label: 'URLhaus',       note: 'No key required' },
  { id: 'malwarebazaar',label: 'MalwareBazaar', note: 'No key required' },
  { id: 'threatfox',    label: 'ThreatFox',     note: 'No key required' },
  { id: 'feodotracker', label: 'Feodo Tracker', note: 'No key required' },
  { id: 'openphish',    label: 'OpenPhish',     note: 'No key required' },
  // Free API key needed
  { id: 'abuseipdb',    label: 'AbuseIPDB',     note: 'Free key @ abuseipdb.com' },
  { id: 'pulsedive',    label: 'Pulsedive',     note: 'Free key @ pulsedive.com' },
  { id: 'greynoise',    label: 'GreyNoise',     note: 'Free key @ greynoise.io' },
  { id: 'virustotal',   label: 'VirusTotal',    note: 'Free key @ virustotal.com' },
  { id: 'otx',          label: 'AlienVault OTX',note: 'Free key @ otx.alienvault.com' },
  // Requires self-hosted instance
  { id: 'misp',         label: 'MISP',          note: 'Self-hosted MISP instance' },
]

export default function Feeds() {
  const [feeds, setFeeds] = useState([])
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState({ name: '', feed_type: 'otx', url: '', poll_interval: 3600, description: '' })

  const fetchFeeds = () => getFeeds().then((r) => setFeeds(r.data)).catch(() => {})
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
    try {
      await triggerFeedPoll(id)
      toast.success('Poll triggered')
    } catch { toast.error('Failed to trigger poll') }
  }

  const handleToggle = async (feed) => {
    try {
      await updateFeed(feed.id, { is_enabled: !feed.is_enabled })
      toast.success(feed.is_enabled ? 'Feed disabled' : 'Feed enabled')
      fetchFeeds()
    } catch { toast.error('Failed to update') }
  }

  const handleDelete = async (id) => {
    if (!confirm('Delete this feed?')) return
    try { await deleteFeed(id); toast.success('Feed deleted'); fetchFeeds() } catch { toast.error('Failed to delete') }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Feed Management</h1>
          <p className="text-gray-400">Configure and monitor external threat intelligence feeds</p>
        </div>
        <button onClick={() => setShowCreate(!showCreate)} className="btn-primary flex items-center gap-2">
          <Plus className="w-4 h-4" /> Add Feed
        </button>
      </div>

      {showCreate && (
        <form onSubmit={handleCreate} className="card grid grid-cols-1 md:grid-cols-3 gap-4">
          <input placeholder="Feed Name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="input" required />
          <div>
            <select
              value={form.feed_type}
              onChange={(e) => setForm({ ...form, feed_type: e.target.value })}
              className="input w-full"
            >
              {FEED_TYPES.map((t) => (
                <option key={t.id} value={t.id}>{t.label}</option>
              ))}
            </select>
            {form.feed_type && (
              <p className="text-xs text-gray-500 mt-1 ml-1">
                {FEED_TYPES.find(t => t.id === form.feed_type)?.note}
              </p>
            )}
          </div>
          <input placeholder="URL (optional)" value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} className="input" />
          <input type="number" placeholder="Poll interval (seconds)" value={form.poll_interval} onChange={(e) => setForm({ ...form, poll_interval: e.target.value })} className="input" />
          <textarea placeholder="Description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className="input md:col-span-2" />
          <div className="md:col-span-3 flex gap-2">
            <button type="submit" className="btn-primary">Create</button>
            <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      <div className="space-y-4">
        {feeds.map((feed) => (
          <div key={feed.id} className="card flex items-center justify-between">
            <div className="flex items-center gap-4">
              <div className={`w-3 h-3 rounded-full ${feed.is_enabled ? 'bg-green-500' : 'bg-gray-600'}`} />
              <div>
                <h3 className="text-lg font-semibold text-white">{feed.name}</h3>
                <div className="flex items-center gap-3 mt-1">
                  <span className="badge badge-info">{feed.feed_type?.toUpperCase()}</span>
                  <span className="text-xs text-gray-500">Last poll: {feed.last_poll?.split('T')[0] || 'Never'}</span>
                  <span className="text-xs text-gray-500">Total IoCs: {feed.iocs_fetched_total?.toLocaleString()}</span>
                  {feed.last_poll_status && (
                    <span className={`text-xs ${feed.last_poll_status === 'success' ? 'text-green-400' : 'text-red-400'}`}>
                      {feed.last_poll_status}
                    </span>
                  )}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => handlePoll(feed.id)} className="btn-secondary p-2" title="Trigger poll"><Play className="w-4 h-4" /></button>
              <button onClick={() => handleToggle(feed)} className="btn-secondary p-2" title={feed.is_enabled ? 'Disable' : 'Enable'}>
                <RefreshCw className={`w-4 h-4 ${feed.is_enabled ? 'text-green-400' : 'text-gray-500'}`} />
              </button>
              <button onClick={() => handleDelete(feed.id)} className="btn-secondary p-2 hover:text-red-400" title="Delete"><Trash2 className="w-4 h-4" /></button>
            </div>
          </div>
        ))}
        {!feeds.length && <p className="text-gray-500 text-center py-12">No feeds configured. Add one to start ingesting threat intelligence.</p>}
      </div>
    </div>
  )
}
