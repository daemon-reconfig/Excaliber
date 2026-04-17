import { useState, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { Upload, Search, RefreshCw } from 'lucide-react'
import { VerdictBadge, StatusBadge } from '../components/common/SeverityBadge'
import { getSamples, submitSample } from '../services/api'
import toast from 'react-hot-toast'

export default function Samples() {
  const [samples, setSamples] = useState([])
  const [uploading, setUploading] = useState(false)
  const [statusFilter, setStatusFilter] = useState('')
  const [verdictFilter, setVerdictFilter] = useState('')
  const fileRef = useRef()
  const navigate = useNavigate()

  const fetchSamples = async () => {
    try {
      const params = {}
      if (statusFilter) params.status = statusFilter
      if (verdictFilter) params.verdict = verdictFilter
      const { data } = await getSamples(params)
      setSamples(data)
    } catch {
      toast.error('Failed to fetch samples')
    }
  }

  useEffect(() => { fetchSamples() }, [statusFilter, verdictFilter])

  const handleUpload = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    setUploading(true)
    try {
      const { data } = await submitSample(file)
      toast.success(`Sample submitted: ${data.sha256?.slice(0, 16)}...`)
      fetchSamples()
    } catch {
      toast.error('Upload failed')
    } finally {
      setUploading(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Malware Analysis</h1>
          <p className="text-gray-400">Submit and analyze suspicious samples</p>
        </div>
        <div className="flex gap-2">
          <input type="file" ref={fileRef} onChange={handleUpload} className="hidden" />
          <button onClick={() => fileRef.current?.click()} disabled={uploading} className="btn-primary flex items-center gap-2">
            <Upload className="w-4 h-4" /> {uploading ? 'Uploading...' : 'Submit Sample'}
          </button>
          <button onClick={fetchSamples} className="btn-secondary"><RefreshCw className="w-4 h-4" /></button>
        </div>
      </div>

      <div className="flex gap-4">
        <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="input">
          <option value="">All Statuses</option>
          {['pending', 'processing', 'completed', 'failed'].map((s) => (
            <option key={s} value={s}>{s.toUpperCase()}</option>
          ))}
        </select>
        <select value={verdictFilter} onChange={(e) => setVerdictFilter(e.target.value)} className="input">
          <option value="">All Verdicts</option>
          {['malicious', 'suspicious', 'benign', 'unknown'].map((v) => (
            <option key={v} value={v}>{v.toUpperCase()}</option>
          ))}
        </select>
      </div>

      <div className="card overflow-x-auto p-0">
        <table className="w-full">
          <thead>
            <tr className="border-b border-dark-700">
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Filename</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">SHA256</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Type</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Size</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Status</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Verdict</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">YARA Hits</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Threat Score</th>
              <th className="text-left p-4 text-xs font-medium text-gray-400 uppercase">Submitted</th>
            </tr>
          </thead>
          <tbody>
            {samples.map((s) => (
              <tr key={s.id} className="table-row cursor-pointer" onClick={() => navigate(`/samples/${s.id}`)}>
                <td className="p-4 text-sm text-gray-300">{s.filename || '—'}</td>
                <td className="p-4 font-mono text-xs text-gray-400">{s.sha256?.slice(0, 24)}...</td>
                <td className="p-4 text-sm text-gray-400">{s.file_type || '—'}</td>
                <td className="p-4 text-sm text-gray-400">{s.file_size ? `${(s.file_size / 1024).toFixed(1)} KB` : '—'}</td>
                <td className="p-4"><StatusBadge status={s.analysis_status} /></td>
                <td className="p-4"><VerdictBadge verdict={s.verdict} /></td>
                <td className="p-4">
                  {s.yara_matches?.length > 0
                    ? <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-red-900/30 text-red-400 border border-red-800/40">{s.yara_matches.length} rules</span>
                    : <span className="text-gray-600 text-xs">—</span>
                  }
                </td>
                <td className="p-4">
                  <div className="flex items-center gap-2">
                    <div className="w-16 bg-dark-700 rounded-full h-2">
                      <div
                        className={`h-2 rounded-full ${s.threat_score >= 80 ? 'bg-red-500' : s.threat_score >= 40 ? 'bg-orange-500' : 'bg-green-500'}`}
                        style={{ width: `${s.threat_score}%` }}
                      />
                    </div>
                    <span className="text-sm text-gray-400">{s.threat_score}</span>
                  </div>
                </td>
                <td className="p-4 text-sm text-gray-400">{s.submitted_at?.split('T')[0]}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!samples.length && <p className="text-gray-500 text-center py-12">No samples found. Upload one to get started.</p>}
      </div>
    </div>
  )
}
