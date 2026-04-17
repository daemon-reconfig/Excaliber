import { useState, useEffect } from 'react'
import { Plus, Crosshair, Users } from 'lucide-react'
import { getCampaigns, createCampaign } from '../services/api'
import toast from 'react-hot-toast'

const STATUS_STYLES = {
  active:     'text-red-400 bg-red-500/10 border-red-500/20',
  monitoring: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
  inactive:   'text-gray-400 bg-dark-800 border-dark-600',
}

const MOTIVATION_ICONS = {
  financial: '💰', espionage: '🕵️', hacktivism: '✊', destruction: '💥', unknown: '❓',
}

export default function Campaigns() {
  const [campaigns, setCampaigns] = useState([])
  const [showCreate, setShowCreate] = useState(false)
  const [filterStatus, setFilterStatus] = useState('')
  const [form, setForm] = useState({
    name: '', description: '', threat_actor: '',
    motivation: '', target_sectors: '', target_countries: '',
  })

  const fetchCampaigns = () =>
    getCampaigns(filterStatus ? { status: filterStatus } : {})
      .then(r => setCampaigns(r.data)).catch(() => {})

  useEffect(() => { fetchCampaigns() }, [filterStatus])

  const handleCreate = async (e) => {
    e.preventDefault()
    try {
      await createCampaign({
        ...form,
        target_sectors:   form.target_sectors  ? form.target_sectors.split(',').map(s => s.trim())  : [],
        target_countries: form.target_countries ? form.target_countries.split(',').map(s => s.trim()) : [],
      })
      toast.success('Campaign created')
      setShowCreate(false)
      setForm({ name:'', description:'', threat_actor:'', motivation:'', target_sectors:'', target_countries:'' })
      fetchCampaigns()
    } catch { toast.error('Failed to create campaign') }
  }

  const active     = campaigns.filter(c => c.status === 'active').length
  const monitoring = campaigns.filter(c => c.status === 'monitoring').length

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Campaign Tracking</h1>
          <p className="text-gray-400">Track threat campaigns, group related IoCs, and map adversary TTPs</p>
        </div>
        <button onClick={() => setShowCreate(!showCreate)} className="btn-primary flex items-center gap-2">
          <Plus className="w-4 h-4" /> New Campaign
        </button>
      </div>

      <div className="grid grid-cols-3 gap-3">
        <div className="card py-3 text-center">
          <p className="text-2xl font-bold text-white">{campaigns.length}</p>
          <p className="text-xs text-gray-500 mt-0.5">Total Campaigns</p>
        </div>
        <div className="card py-3 text-center">
          <p className="text-2xl font-bold text-red-400">{active}</p>
          <p className="text-xs text-gray-500 mt-0.5">Active</p>
        </div>
        <div className="card py-3 text-center">
          <p className="text-2xl font-bold text-yellow-400">{monitoring}</p>
          <p className="text-xs text-gray-500 mt-0.5">Monitoring</p>
        </div>
      </div>

      {showCreate && (
        <form onSubmit={handleCreate} className="card grid grid-cols-1 md:grid-cols-2 gap-4 border-primary-600/30 bg-primary-600/5">
          <h3 className="md:col-span-2 text-base font-semibold text-white">Create New Campaign</h3>
          <input placeholder="Campaign Name *" value={form.name} onChange={e => setForm({...form, name: e.target.value})} className="input" required />
          <input placeholder="Threat Actor" value={form.threat_actor} onChange={e => setForm({...form, threat_actor: e.target.value})} className="input" />
          <select value={form.motivation} onChange={e => setForm({...form, motivation: e.target.value})} className="input">
            <option value="">Motivation</option>
            {['financial','espionage','hacktivism','destruction','unknown'].map(m => <option key={m} value={m}>{m}</option>)}
          </select>
          <input placeholder="Target Sectors (comma-separated)" value={form.target_sectors} onChange={e => setForm({...form, target_sectors: e.target.value})} className="input" />
          <input placeholder="Target Countries (comma-separated)" value={form.target_countries} onChange={e => setForm({...form, target_countries: e.target.value})} className="input" />
          <textarea placeholder="Description" value={form.description} onChange={e => setForm({...form, description: e.target.value})} className="input md:col-span-2" rows={3} />
          <div className="md:col-span-2 flex gap-2">
            <button type="submit" className="btn-primary">Create Campaign</button>
            <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      <div className="flex gap-2">
        {['', 'active', 'monitoring', 'inactive'].map(s => (
          <button key={s} onClick={() => setFilterStatus(s)}
            className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors border ${
              filterStatus === s
                ? 'bg-primary-600/20 text-primary-400 border-primary-600/30'
                : 'text-gray-400 border-dark-600 hover:border-dark-500 hover:text-gray-200'
            }`}>
            {s === '' ? 'All' : s.charAt(0).toUpperCase() + s.slice(1)}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {campaigns.map(c => (
          <div key={c.id} className="card hover:border-dark-500 transition-all flex flex-col gap-2.5">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2.5 min-w-0">
                <div className="p-2 bg-primary-600/10 border border-primary-600/20 rounded-lg shrink-0">
                  <Crosshair className="w-4 h-4 text-primary-400" />
                </div>
                <h3 className="font-semibold text-white text-sm leading-tight line-clamp-2">{c.name}</h3>
              </div>
              <span className={`text-xs px-2 py-0.5 rounded-full border font-medium shrink-0 ${STATUS_STYLES[c.status] || STATUS_STYLES.inactive}`}>
                {c.status}
              </span>
            </div>

            {c.threat_actor && (
              <div className="flex items-center gap-1.5">
                <Users className="w-3.5 h-3.5 text-gray-500 shrink-0" />
                <span className="text-sm text-primary-400 font-medium truncate">{c.threat_actor}</span>
                {c.motivation && <span className="text-sm ml-auto">{MOTIVATION_ICONS[c.motivation] || ''}</span>}
              </div>
            )}

            {c.description && (
              <p className="text-xs text-gray-400 line-clamp-2 leading-relaxed">{c.description}</p>
            )}

            {(c.target_sectors || []).length > 0 && (
              <div className="flex flex-wrap gap-1">
                {c.target_sectors.slice(0, 4).map(s => (
                  <span key={s} className="text-xs bg-dark-800 text-gray-400 px-2 py-0.5 rounded border border-dark-600">{s}</span>
                ))}
                {c.target_sectors.length > 4 && <span className="text-xs text-gray-600">+{c.target_sectors.length - 4}</span>}
              </div>
            )}

            <div className="mt-auto pt-2.5 border-t border-dark-700 flex items-center justify-between text-xs text-gray-500">
              <div className="flex items-center gap-1.5">
                <div className="w-12 bg-dark-700 rounded-full h-1">
                  <div className="bg-primary-500 h-1 rounded-full" style={{ width: `${c.confidence}%` }} />
                </div>
                <span>{c.confidence}% conf.</span>
              </div>
              <span>{c.first_seen?.split('T')[0] || c.created_at?.split('T')[0] || '—'}</span>
            </div>
          </div>
        ))}
        {!campaigns.length && (
          <div className="col-span-full text-center py-16 text-gray-500">
            <Crosshair className="w-12 h-12 mx-auto mb-3 opacity-20" />
            <p>No campaigns match the current filter</p>
          </div>
        )}
      </div>
    </div>
  )
}
