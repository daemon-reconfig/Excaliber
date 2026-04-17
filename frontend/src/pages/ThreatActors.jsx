import { useState, useEffect } from 'react'
import { Plus, Users, Globe, Wrench, Target } from 'lucide-react'
import { getThreatActors, createThreatActor } from '../services/api'
import toast from 'react-hot-toast'

const SOPH_STYLES = {
  novice:       'text-green-400 bg-green-500/10 border-green-500/20',
  practitioner: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20',
  expert:       'text-orange-400 bg-orange-500/10 border-orange-500/20',
  innovator:    'text-red-400 bg-red-500/10 border-red-500/20',
}

const MOTIVATION_STYLES = {
  financial:   'text-emerald-400 bg-emerald-500/10',
  espionage:   'text-blue-400 bg-blue-500/10',
  hacktivism:  'text-purple-400 bg-purple-500/10',
  destruction: 'text-red-400 bg-red-500/10',
  unknown:     'text-gray-400 bg-dark-800',
}

const SOPHLEVELS  = ['novice','practitioner','expert','innovator']
const RESLEVELS   = ['individual','club','contest','team','organization','government']

export default function ThreatActors() {
  const [actors, setActors]       = useState([])
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState({
    name:'', aliases:'', description:'', motivation:'', sophistication:'practitioner',
    resource_level:'team', origin_country:'', target_sectors:'', known_tools:'', ttps:'',
  })

  const fetchActors = () =>
    getThreatActors().then(r => setActors(r.data)).catch(() => {})

  useEffect(() => { fetchActors() }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    const split = v => v ? v.split(',').map(s => s.trim()).filter(Boolean) : []
    try {
      await createThreatActor({
        ...form,
        aliases:        split(form.aliases),
        target_sectors: split(form.target_sectors),
        known_tools:    split(form.known_tools),
        ttps:           split(form.ttps),
      })
      toast.success('Threat actor created')
      setShowCreate(false)
      fetchActors()
    } catch { toast.error('Failed to create threat actor') }
  }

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

      {/* Stats */}
      <div className="grid grid-cols-4 gap-3">
        {['expert','innovator','practitioner','novice'].map(s => {
          const count = actors.filter(a => a.sophistication === s).length
          return (
            <div key={s} className={`card text-center py-3 border ${SOPH_STYLES[s] || ''}`}>
              <p className="text-2xl font-bold">{count}</p>
              <p className="text-xs mt-0.5 opacity-80 capitalize">{s}</p>
            </div>
          )
        })}
      </div>

      {showCreate && (
        <form onSubmit={handleCreate} className="card grid grid-cols-1 md:grid-cols-3 gap-4 border-primary-600/30 bg-primary-600/5">
          <h3 className="md:col-span-3 text-base font-semibold text-white">Add Threat Actor</h3>
          <input placeholder="Name *" value={form.name} onChange={e => setForm({...form, name: e.target.value})} className="input" required />
          <input placeholder="Aliases (comma-separated)" value={form.aliases} onChange={e => setForm({...form, aliases: e.target.value})} className="input" />
          <input placeholder="Origin Country" value={form.origin_country} onChange={e => setForm({...form, origin_country: e.target.value})} className="input" />
          <select value={form.motivation} onChange={e => setForm({...form, motivation: e.target.value})} className="input">
            <option value="">Motivation</option>
            {['financial','espionage','hacktivism','destruction','unknown'].map(m => <option key={m} value={m}>{m}</option>)}
          </select>
          <select value={form.sophistication} onChange={e => setForm({...form, sophistication: e.target.value})} className="input">
            {SOPHLEVELS.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={form.resource_level} onChange={e => setForm({...form, resource_level: e.target.value})} className="input">
            {RESLEVELS.map(r => <option key={r} value={r}>{r}</option>)}
          </select>
          <input placeholder="Target Sectors (comma-separated)" value={form.target_sectors} onChange={e => setForm({...form, target_sectors: e.target.value})} className="input" />
          <input placeholder="Known Tools (comma-separated)" value={form.known_tools} onChange={e => setForm({...form, known_tools: e.target.value})} className="input" />
          <input placeholder="ATT&CK TTPs (comma-separated)" value={form.ttps} onChange={e => setForm({...form, ttps: e.target.value})} className="input" />
          <textarea placeholder="Description" value={form.description} onChange={e => setForm({...form, description: e.target.value})} className="input md:col-span-3" rows={3} />
          <div className="md:col-span-3 flex gap-2">
            <button type="submit" className="btn-primary">Create</button>
            <button type="button" onClick={() => setShowCreate(false)} className="btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {actors.map(a => (
          <div key={a.id} className="card flex flex-col gap-3">
            {/* Header */}
            <div className="flex items-start justify-between">
              <div className="flex items-center gap-3">
                <div className="p-2.5 bg-red-600/10 border border-red-600/20 rounded-xl">
                  <Users className="w-5 h-5 text-red-400" />
                </div>
                <div>
                  <h3 className="text-lg font-bold text-white">{a.name}</h3>
                  {a.aliases?.length > 0 && (
                    <p className="text-xs text-gray-500">aka: {a.aliases.join(' · ')}</p>
                  )}
                </div>
              </div>
              <div className="flex flex-col items-end gap-1.5">
                {a.sophistication && (
                  <span className={`text-xs px-2 py-0.5 rounded-full border font-medium ${SOPH_STYLES[a.sophistication] || ''}`}>
                    {a.sophistication}
                  </span>
                )}
                {a.motivation && (
                  <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${MOTIVATION_STYLES[a.motivation] || ''}`}>
                    {a.motivation}
                  </span>
                )}
              </div>
            </div>

            {/* Description */}
            {a.description && (
              <p className="text-sm text-gray-400 line-clamp-2 leading-relaxed">{a.description}</p>
            )}

            {/* Meta grid */}
            <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-sm">
              {a.origin_country && (
                <div className="flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5 text-gray-600 shrink-0" />
                  <span className="text-gray-300">{a.origin_country}</span>
                </div>
              )}
              {a.resource_level && (
                <div className="flex items-center gap-1.5">
                  <Target className="w-3.5 h-3.5 text-gray-600 shrink-0" />
                  <span className="text-gray-400 capitalize">{a.resource_level}</span>
                </div>
              )}
            </div>

            {/* Target sectors */}
            {(a.target_sectors || []).length > 0 && (
              <div className="flex flex-wrap gap-1">
                <span className="text-xs text-gray-600 self-center">Targets:</span>
                {a.target_sectors.map(s => (
                  <span key={s} className="text-xs bg-dark-800 text-gray-400 px-2 py-0.5 rounded border border-dark-600">{s}</span>
                ))}
              </div>
            )}

            {/* Known tools */}
            {(a.known_tools || []).length > 0 && (
              <div className="flex flex-wrap gap-1 pt-2 border-t border-dark-700">
                <Wrench className="w-3.5 h-3.5 text-gray-600 self-center shrink-0" />
                {a.known_tools.map(t => (
                  <span key={t} className="text-xs bg-orange-500/10 text-orange-400 border border-orange-500/20 px-2 py-0.5 rounded font-mono">{t}</span>
                ))}
              </div>
            )}

            {/* TTPs */}
            {(a.ttps || []).length > 0 && (
              <div className="flex flex-wrap gap-1">
                <span className="text-xs text-gray-600 self-center">TTPs:</span>
                {a.ttps.slice(0, 8).map(t => (
                  <span key={t} className="text-xs bg-blue-500/10 text-blue-400 border border-blue-500/20 px-1.5 py-0.5 rounded font-mono">{t}</span>
                ))}
                {a.ttps.length > 8 && <span className="text-xs text-gray-600">+{a.ttps.length - 8}</span>}
              </div>
            )}
          </div>
        ))}
        {!actors.length && (
          <div className="col-span-full text-center py-16 text-gray-500">
            <Users className="w-12 h-12 mx-auto mb-3 opacity-20" />
            <p>No threat actors profiled yet</p>
          </div>
        )}
      </div>
    </div>
  )
}
