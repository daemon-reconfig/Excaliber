import { useState, useEffect } from 'react'
import { Plus } from 'lucide-react'
import { StatusBadge } from '../components/common/SeverityBadge'
import { getCampaigns, createCampaign } from '../services/api'
import toast from 'react-hot-toast'

export default function Campaigns() {
  const [campaigns, setCampaigns] = useState([])
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState({ name: '', description: '', threat_actor: '', motivation: '', target_sectors: '', target_countries: '' })

  useEffect(() => { getCampaigns().then((r) => setCampaigns(r.data)).catch(() => {}) }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    try {
      await createCampaign({
        ...form,
        target_sectors: form.target_sectors ? form.target_sectors.split(',').map((s) => s.trim()) : [],
        target_countries: form.target_countries ? form.target_countries.split(',').map((s) => s.trim()) : [],
      })
      toast.success('Campaign created')
      setShowCreate(false)
      getCampaigns().then((r) => setCampaigns(r.data))
    } catch { toast.error('Failed to create') }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Campaign Tracking</h1>
          <p className="text-gray-400">Track threat campaigns and group related IoCs</p>
        </div>
        <button onClick={() => setShowCreate(!showCreate)} className="btn-primary flex items-center gap-2">
          <Plus className="w-4 h-4" /> New Campaign
        </button>
      </div>

      {showCreate && (
        <form onSubmit={handleCreate} className="card grid grid-cols-1 md:grid-cols-2 gap-4">
          <input placeholder="Campaign Name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="input" required />
          <input placeholder="Threat Actor" value={form.threat_actor} onChange={(e) => setForm({ ...form, threat_actor: e.target.value })} className="input" />
          <input placeholder="Motivation (e.g., financial, espionage)" value={form.motivation} onChange={(e) => setForm({ ...form, motivation: e.target.value })} className="input" />
          <input placeholder="Target Sectors (comma-separated)" value={form.target_sectors} onChange={(e) => setForm({ ...form, target_sectors: e.target.value })} className="input" />
          <input placeholder="Target Countries (comma-separated)" value={form.target_countries} onChange={(e) => setForm({ ...form, target_countries: e.target.value })} className="input" />
          <textarea placeholder="Description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className="input md:col-span-2" rows={3} />
          <div className="md:col-span-2 flex gap-2">
            <button type="submit" className="btn-primary">Create</button>
            <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {campaigns.map((c) => (
          <div key={c.id} className="card hover:border-primary-600/30 transition-colors cursor-pointer">
            <div className="flex items-start justify-between mb-3">
              <h3 className="text-lg font-semibold text-white">{c.name}</h3>
              <StatusBadge status={c.status} />
            </div>
            {c.threat_actor && <p className="text-sm text-primary-400 mb-2">Actor: {c.threat_actor}</p>}
            {c.description && <p className="text-sm text-gray-400 mb-3 line-clamp-2">{c.description}</p>}
            <div className="flex flex-wrap gap-1 mb-3">
              {(c.target_sectors || []).map((s) => <span key={s} className="text-xs bg-dark-800 text-gray-400 px-2 py-0.5 rounded">{s}</span>)}
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-gray-500">Confidence: {c.confidence}%</span>
              <span className="text-gray-500">{c.first_seen?.split('T')[0] || 'N/A'}</span>
            </div>
          </div>
        ))}
        {!campaigns.length && <p className="text-gray-500 col-span-full text-center py-12">No campaigns tracked yet</p>}
      </div>
    </div>
  )
}
