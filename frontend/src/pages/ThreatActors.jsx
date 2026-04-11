import { useState, useEffect } from 'react'
import { Plus, Users } from 'lucide-react'
import { getThreatActors, createThreatActor } from '../services/api'
import toast from 'react-hot-toast'

export default function ThreatActors() {
  const [actors, setActors] = useState([])
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState({
    name: '', aliases: '', description: '', motivation: '', sophistication: 'practitioner',
    resource_level: 'team', origin_country: '', target_sectors: '', known_tools: '', ttps: '',
  })

  useEffect(() => { getThreatActors().then((r) => setActors(r.data)).catch(() => {}) }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    const splitField = (v) => v ? v.split(',').map((s) => s.trim()) : []
    try {
      await createThreatActor({
        ...form,
        aliases: splitField(form.aliases),
        target_sectors: splitField(form.target_sectors),
        known_tools: splitField(form.known_tools),
        ttps: splitField(form.ttps),
      })
      toast.success('Threat actor created')
      setShowCreate(false)
      getThreatActors().then((r) => setActors(r.data))
    } catch { toast.error('Failed to create') }
  }

  const sophLevels = ['novice', 'practitioner', 'expert', 'innovator']
  const resourceLevels = ['individual', 'club', 'contest', 'team', 'organization', 'government']

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Actor Profiles</h1>
          <p className="text-gray-400">Track adversary groups, capabilities, and TTPs</p>
        </div>
        <button onClick={() => setShowCreate(!showCreate)} className="btn-primary flex items-center gap-2">
          <Plus className="w-4 h-4" /> Add Actor
        </button>
      </div>

      {showCreate && (
        <form onSubmit={handleCreate} className="card grid grid-cols-1 md:grid-cols-3 gap-4">
          <input placeholder="Name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="input" required />
          <input placeholder="Aliases (comma-separated)" value={form.aliases} onChange={(e) => setForm({ ...form, aliases: e.target.value })} className="input" />
          <input placeholder="Origin Country" value={form.origin_country} onChange={(e) => setForm({ ...form, origin_country: e.target.value })} className="input" />
          <select value={form.motivation} onChange={(e) => setForm({ ...form, motivation: e.target.value })} className="input">
            <option value="">Motivation</option>
            {['financial', 'espionage', 'hacktivism', 'destruction', 'unknown'].map((m) => <option key={m} value={m}>{m}</option>)}
          </select>
          <select value={form.sophistication} onChange={(e) => setForm({ ...form, sophistication: e.target.value })} className="input">
            {sophLevels.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={form.resource_level} onChange={(e) => setForm({ ...form, resource_level: e.target.value })} className="input">
            {resourceLevels.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <input placeholder="Target Sectors (comma-separated)" value={form.target_sectors} onChange={(e) => setForm({ ...form, target_sectors: e.target.value })} className="input" />
          <input placeholder="Known Tools (comma-separated)" value={form.known_tools} onChange={(e) => setForm({ ...form, known_tools: e.target.value })} className="input" />
          <input placeholder="ATT&CK TTPs (comma-separated)" value={form.ttps} onChange={(e) => setForm({ ...form, ttps: e.target.value })} className="input" />
          <textarea placeholder="Description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className="input md:col-span-3" rows={3} />
          <div className="md:col-span-3 flex gap-2">
            <button type="submit" className="btn-primary">Create</button>
            <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {actors.map((a) => (
          <div key={a.id} className="card">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-red-600/10 border border-red-600/20 rounded-lg">
                  <Users className="w-5 h-5 text-red-400" />
                </div>
                <div>
                  <h3 className="text-lg font-semibold text-white">{a.name}</h3>
                  {a.aliases?.length > 0 && <p className="text-xs text-gray-500">aka: {a.aliases.join(', ')}</p>}
                </div>
              </div>
              <span className="badge badge-info">{a.sophistication || 'unknown'}</span>
            </div>
            {a.description && <p className="text-sm text-gray-400 mb-3 line-clamp-3">{a.description}</p>}
            <div className="grid grid-cols-2 gap-2 text-sm">
              <div><span className="text-gray-500">Motivation: </span><span className="text-gray-300">{a.motivation || '—'}</span></div>
              <div><span className="text-gray-500">Resources: </span><span className="text-gray-300">{a.resource_level || '—'}</span></div>
              <div><span className="text-gray-500">Origin: </span><span className="text-gray-300">{a.origin_country || '—'}</span></div>
              <div><span className="text-gray-500">TTPs: </span><span className="text-gray-300">{a.ttps?.length || 0}</span></div>
            </div>
            {a.known_tools?.length > 0 && (
              <div className="flex flex-wrap gap-1 mt-3">
                {a.known_tools.map((t) => <span key={t} className="text-xs bg-dark-800 text-gray-400 px-2 py-0.5 rounded">{t}</span>)}
              </div>
            )}
          </div>
        ))}
        {!actors.length && <p className="text-gray-500 col-span-full text-center py-12">No threat actors profiled yet</p>}
      </div>
    </div>
  )
}
