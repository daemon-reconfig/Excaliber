import { useState, useEffect } from 'react'
import { useParams } from 'react-router-dom'
import { RefreshCw, FileText, Network, HardDrive, Monitor, Shield } from 'lucide-react'
import { VerdictBadge, StatusBadge } from '../components/common/SeverityBadge'
import { getSample, reanalyzeSample } from '../services/api'
import toast from 'react-hot-toast'

export default function SampleDetail() {
  const { id } = useParams()
  const [sample, setSample] = useState(null)
  const [activeTab, setActiveTab] = useState('overview')

  useEffect(() => {
    getSample(id).then((r) => setSample(r.data)).catch(() => toast.error('Failed to load sample'))
  }, [id])

  const handleReanalyze = async () => {
    try {
      await reanalyzeSample(id)
      toast.success('Reanalysis queued')
    } catch {
      toast.error('Failed to queue reanalysis')
    }
  }

  if (!sample) return <div className="flex items-center justify-center h-64"><div className="animate-spin w-8 h-8 border-2 border-primary-500 border-t-transparent rounded-full" /></div>

  const tabs = [
    { id: 'overview', label: 'Overview', icon: FileText },
    { id: 'static', label: 'Static Analysis', icon: Shield },
    { id: 'dynamic', label: 'Dynamic Analysis', icon: Monitor },
    { id: 'network', label: 'Network', icon: Network },
    { id: 'files', label: 'File Activity', icon: HardDrive },
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">{sample.filename || 'Unknown Sample'}</h1>
          <p className="text-gray-400 font-mono text-sm mt-1">{sample.sha256}</p>
        </div>
        <button onClick={handleReanalyze} className="btn-secondary flex items-center gap-2">
          <RefreshCw className="w-4 h-4" /> Reanalyze
        </button>
      </div>

      {/* Status Bar */}
      <div className="card flex flex-wrap items-center gap-6">
        <div><span className="text-gray-400 text-sm">Status: </span><StatusBadge status={sample.analysis_status} /></div>
        <div><span className="text-gray-400 text-sm">Verdict: </span><VerdictBadge verdict={sample.verdict} /></div>
        <div>
          <span className="text-gray-400 text-sm">Threat Score: </span>
          <span className={`text-lg font-bold ${sample.threat_score >= 80 ? 'text-red-400' : sample.threat_score >= 40 ? 'text-orange-400' : 'text-green-400'}`}>
            {sample.threat_score}/100
          </span>
        </div>
        <div><span className="text-gray-400 text-sm">Type: </span><span className="text-gray-200">{sample.file_type || '—'}</span></div>
        <div><span className="text-gray-400 text-sm">Size: </span><span className="text-gray-200">{sample.file_size ? `${(sample.file_size / 1024).toFixed(1)} KB` : '—'}</span></div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 bg-dark-900 p-1 rounded-lg border border-dark-700">
        {tabs.map(({ id: tabId, label, icon: Icon }) => (
          <button key={tabId} onClick={() => setActiveTab(tabId)} className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${activeTab === tabId ? 'bg-primary-600/20 text-primary-400' : 'text-gray-400 hover:text-gray-200'}`}>
            <Icon className="w-4 h-4" /> {label}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="card">
            <h3 className="text-lg font-semibold text-white mb-3">File Hashes</h3>
            <dl className="space-y-2">
              {[['SHA256', sample.sha256], ['SHA1', sample.sha1], ['MD5', sample.md5], ['SSDeep', sample.ssdeep]].map(([label, val]) => (
                <div key={label}>
                  <dt className="text-xs text-gray-500">{label}</dt>
                  <dd className="font-mono text-sm text-gray-300 break-all">{val || '—'}</dd>
                </div>
              ))}
            </dl>
          </div>
          <div className="card">
            <h3 className="text-lg font-semibold text-white mb-3">YARA Matches</h3>
            {sample.yara_matches?.length ? (
              <div className="space-y-2">{sample.yara_matches.map((y) => <div key={y} className="bg-red-900/20 border border-red-800/30 text-red-300 px-3 py-2 rounded text-sm">{y}</div>)}</div>
            ) : <p className="text-gray-500 text-sm">No YARA matches</p>}
          </div>
        </div>
      )}

      {activeTab === 'static' && (
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Static Analysis Results</h3>
          <div className="space-y-4">
            {sample.pe_info && Object.keys(sample.pe_info).length > 0 && (
              <div>
                <h4 className="text-sm font-medium text-gray-300 mb-2">PE Information</h4>
                <pre className="bg-dark-800 p-4 rounded-lg text-sm text-gray-300 overflow-auto max-h-64">{JSON.stringify(sample.pe_info, null, 2)}</pre>
              </div>
            )}
            {sample.strings_extracted && Object.keys(sample.strings_extracted).length > 0 && (
              <div>
                <h4 className="text-sm font-medium text-gray-300 mb-2">Extracted Strings Summary</h4>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  {Object.entries(sample.strings_extracted).filter(([k]) => k !== 'interesting').map(([key, val]) => (
                    <div key={key} className="bg-dark-800 p-3 rounded-lg">
                      <p className="text-xs text-gray-500 capitalize">{key.replace('_', ' ')}</p>
                      <p className="text-lg font-bold text-gray-200">{Array.isArray(val) ? val.length : val}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'dynamic' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="card">
            <h3 className="text-lg font-semibold text-white mb-3">Process Activity</h3>
            <pre className="bg-dark-800 p-4 rounded-lg text-sm text-gray-300 overflow-auto max-h-64">{JSON.stringify(sample.process_activity, null, 2)}</pre>
          </div>
          <div className="card">
            <h3 className="text-lg font-semibold text-white mb-3">Registry Activity</h3>
            <pre className="bg-dark-800 p-4 rounded-lg text-sm text-gray-300 overflow-auto max-h-64">{JSON.stringify(sample.registry_activity, null, 2)}</pre>
          </div>
        </div>
      )}

      {activeTab === 'network' && (
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-3">Network Activity</h3>
          <pre className="bg-dark-800 p-4 rounded-lg text-sm text-gray-300 overflow-auto max-h-96">{JSON.stringify(sample.network_activity, null, 2)}</pre>
        </div>
      )}

      {activeTab === 'files' && (
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-3">File System Activity</h3>
          <pre className="bg-dark-800 p-4 rounded-lg text-sm text-gray-300 overflow-auto max-h-96">{JSON.stringify(sample.file_activity, null, 2)}</pre>
        </div>
      )}
    </div>
  )
}
