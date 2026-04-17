import { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import {
  RefreshCw, FileText, Network, HardDrive, Monitor, Shield,
  ArrowLeft, Clock, CheckCircle, AlertTriangle, Globe,
  Terminal, Database, Cpu, Activity
} from 'lucide-react'
import { VerdictBadge, StatusBadge } from '../components/common/SeverityBadge'
import { getSample, reanalyzeSample } from '../services/api'
import toast from 'react-hot-toast'

// ── helpers ────────────────────────────────────────────────────────────────────
const SIG_META = {
  C2_COMMUNICATION_DETECTED:    { label: 'C2 Communication',        color: 'bg-red-900/40 text-red-300 border-red-700/50',    icon: '📡' },
  DATA_EXFILTRATION_SUSPECTED:  { label: 'Data Exfiltration',       color: 'bg-red-900/40 text-red-300 border-red-700/50',    icon: '📤' },
  SERVICE_CREATED:              { label: 'Persistence (Service)',    color: 'bg-orange-900/40 text-orange-300 border-orange-700/50', icon: '⚙️' },
  REGISTRY_MODIFIED:            { label: 'Registry Modified',       color: 'bg-orange-900/40 text-orange-300 border-orange-700/50', icon: '🔑' },
  PROCESS_INJECTED:             { label: 'Process Injection',       color: 'bg-red-900/40 text-red-300 border-red-700/50',    icon: '💉' },
  RANSOMWARE_BEHAVIOR:          { label: 'Ransomware Behavior',     color: 'bg-red-900/40 text-red-300 border-red-700/50',    icon: '🔒' },
  LATERAL_MOVEMENT:             { label: 'Lateral Movement',        color: 'bg-purple-900/40 text-purple-300 border-purple-700/50', icon: '↔️' },
}

const METHOD_COLOR = {
  GET:    'bg-blue-900/40 text-blue-300',
  POST:   'bg-orange-900/40 text-orange-300',
  PUT:    'bg-yellow-900/40 text-yellow-300',
  DELETE: 'bg-red-900/40 text-red-300',
}

const YARA_SEVERITY = {
  Suspicious_PowerShell_Dropper:  { sev: 'HIGH',     color: 'border-orange-700/50 text-orange-300 bg-orange-900/20' },
  Process_Injection_API:          { sev: 'CRITICAL',  color: 'border-red-700/50 text-red-300 bg-red-900/20' },
  C2_HTTP_Indicators:             { sev: 'HIGH',     color: 'border-orange-700/50 text-orange-300 bg-orange-900/20' },
  Registry_RunKey_Persistence:    { sev: 'HIGH',     color: 'border-orange-700/50 text-orange-300 bg-orange-900/20' },
  Service_Creation_Persistence:   { sev: 'MEDIUM',   color: 'border-yellow-700/50 text-yellow-300 bg-yellow-900/20' },
}

function Section({ title, icon: Icon, children, accent }) {
  return (
    <div className={`card border ${accent || 'border-dark-700'}`}>
      <h3 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
        {Icon && <Icon className="w-4 h-4 text-primary-400" />}
        {title}
      </h3>
      {children}
    </div>
  )
}

function KVRow({ label, value, mono }) {
  return (
    <div className="flex justify-between items-start py-1.5 border-b border-dark-700 last:border-0">
      <span className="text-xs text-gray-500 shrink-0 mr-3 pt-0.5">{label}</span>
      <span className={`text-sm text-right break-all ${mono ? 'font-mono text-gray-300' : 'text-gray-200'}`}>{value ?? '—'}</span>
    </div>
  )
}

function Pill({ children, className }) {
  return <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium border ${className}`}>{children}</span>
}

function EmptyState({ msg }) {
  return <p className="text-gray-500 text-sm italic">{msg}</p>
}

// ── sub-tabs ───────────────────────────────────────────────────────────────────

function OverviewTab({ sample }) {
  const da = sample.dynamic_analysis || {}
  const sigs = da.signatures || []
  const yaraHits = sample.yara_matches || []
  const strings = sample.strings_extracted || {}

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Hashes */}
      <Section title="File Hashes" icon={FileText}>
        {[['SHA-256', sample.sha256], ['SHA-1', sample.sha1], ['MD5', sample.md5], ['SSDeep', sample.ssdeep]].map(([l, v]) => (
          <KVRow key={l} label={l} value={v} mono />
        ))}
      </Section>

      {/* YARA matches */}
      <Section title="YARA Rule Matches" icon={Shield}>
        {yaraHits.length === 0 ? <EmptyState msg="No YARA rules matched" /> : (
          <div className="space-y-2">
            {yaraHits.map(y => {
              const m = YARA_SEVERITY[y] || { sev: 'INFO', color: 'border-dark-600 text-gray-300 bg-dark-800' }
              return (
                <div key={y} className={`flex items-center justify-between px-3 py-2 rounded-lg border ${m.color}`}>
                  <span className="text-sm font-mono">{y}</span>
                  <span className="text-xs font-bold opacity-70">{m.sev}</span>
                </div>
              )
            })}
          </div>
        )}
      </Section>

      {/* Behavioral signatures */}
      {sigs.length > 0 && (
        <Section title="Behavioral Signatures" icon={Activity} accent="border-red-900/40">
          <div className="flex flex-wrap gap-2">
            {sigs.map(s => {
              const m = SIG_META[s] || { label: s, color: 'bg-gray-800 text-gray-300 border-gray-700', icon: '⚠️' }
              return (
                <div key={s} className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-sm font-medium ${m.color}`}>
                  <span>{m.icon}</span> {m.label}
                </div>
              )
            })}
          </div>
        </Section>
      )}

      {/* Interesting strings */}
      {strings.interesting?.length > 0 && (
        <Section title="Interesting Strings" icon={Database}>
          <div className="flex flex-wrap gap-1.5">
            {strings.interesting.map(s => (
              <Pill key={s} className="border-primary-700/50 text-primary-300 bg-primary-900/20 font-mono">{s}</Pill>
            ))}
          </div>
        </Section>
      )}

      {/* Extracted URLs / IPs */}
      {(strings.urls?.length > 0 || strings.ips?.length > 0) && (
        <Section title="Network Indicators" icon={Globe}>
          {strings.urls?.length > 0 && (
            <div className="mb-3">
              <p className="text-xs text-gray-500 mb-1">URLs</p>
              {strings.urls.map(u => (
                <p key={u} className="font-mono text-xs text-red-300 break-all">{u}</p>
              ))}
            </div>
          )}
          {strings.ips?.length > 0 && (
            <div>
              <p className="text-xs text-gray-500 mb-1">IP Addresses</p>
              <div className="flex flex-wrap gap-1.5">
                {strings.ips.map(ip => (
                  <Pill key={ip} className="border-red-700/50 text-red-300 bg-red-900/20 font-mono">{ip}</Pill>
                ))}
              </div>
            </div>
          )}
        </Section>
      )}
    </div>
  )
}

function StaticTab({ sample }) {
  const pe = sample.pe_info || {}
  const stat = sample.static_analysis || {}

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <Section title="PE Information" icon={Cpu}>
        {Object.keys(pe).length === 0 ? <EmptyState msg="No PE info available" /> : (
          <>
            <KVRow label="Is PE"            value={pe.is_pe ? 'Yes' : 'No'} />
            <KVRow label="Architecture"     value={pe.is_64bit ? 'x86-64' : 'x86 (32-bit)'} />
            <KVRow label="Machine"          value={pe.machine} />
            <KVRow label="Sections"         value={pe.num_sections} />
            <KVRow label="Imports"          value={pe.import_count} />
            <KVRow label="Subsystem"        value={pe.subsystem} />
            <KVRow label="Possibly Packed"  value={pe.possibly_packed ? '⚠️ Yes' : 'No'} />
            <KVRow label="Compile Time"     value={pe.compile_timestamp} mono />
          </>
        )}
      </Section>

      <Section title="Analysis Metadata" icon={Activity}>
        <KVRow label="Entropy"    value={stat.entropy?.toFixed(4)} />
        <KVRow label="MIME Type"  value={sample.mime_type} />
        <KVRow label="File Size"  value={sample.file_size ? `${(sample.file_size/1024).toFixed(2)} KB` : null} />
        <KVRow label="Submitted"  value={sample.submitted_at ? new Date(sample.submitted_at).toLocaleString() : null} />
        <KVRow label="Completed"  value={sample.analysis_completed_at ? new Date(sample.analysis_completed_at).toLocaleString() : null} />
      </Section>

      {/* Sections table */}
      {pe.sections?.length > 0 && (
        <div className="card lg:col-span-2">
          <h3 className="text-base font-semibold text-white mb-3">PE Sections</h3>
          <table className="w-full text-sm">
            <thead><tr className="text-left text-gray-500 text-xs border-b border-dark-700">
              {['Name','VSize','RawSize','Entropy','Flags'].map(h => <th key={h} className="pb-2 pr-4">{h}</th>)}
            </tr></thead>
            <tbody>
              {pe.sections.map((s, i) => (
                <tr key={i} className="border-b border-dark-800 text-gray-300">
                  <td className="py-2 pr-4 font-mono">{s.name}</td>
                  <td className="py-2 pr-4">{s.virtual_size}</td>
                  <td className="py-2 pr-4">{s.raw_size}</td>
                  <td className="py-2 pr-4">{s.entropy?.toFixed(2)}</td>
                  <td className="py-2 pr-4">{s.flags}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* String counts */}
      {sample.strings_extracted && (
        <div className="card">
          <h3 className="text-base font-semibold text-white mb-3">Extracted Strings</h3>
          <div className="grid grid-cols-2 gap-3">
            {[
              ['IPs',        sample.strings_extracted.ips?.length],
              ['URLs',       sample.strings_extracted.urls?.length],
              ['Emails',     sample.strings_extracted.emails?.length],
              ['File Paths', sample.strings_extracted.file_paths?.length],
              ['Interesting',sample.strings_extracted.interesting?.length],
            ].map(([l,v]) => (
              <div key={l} className="bg-dark-800 p-3 rounded-lg">
                <p className="text-xs text-gray-500">{l}</p>
                <p className="text-2xl font-bold text-gray-100 mt-1">{v ?? 0}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

function DynamicTab({ sample }) {
  const da = sample.dynamic_analysis || {}
  const procs = da.processes?.created || []
  const sigs  = da.signatures || []
  const mutexes = da.mutexes || []
  const tasks = da.scheduled_tasks || []
  const svcs  = da.services_created || []
  const reg   = da.registry || {}
  const files = da.files || {}

  return (
    <div className="space-y-6">
      {/* Behavioral signatures banner */}
      {sigs.length > 0 && (
        <div className="card border border-red-900/50 bg-red-950/10">
          <h3 className="text-sm font-semibold text-red-400 mb-3 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4" /> Behavioral Signatures Triggered
          </h3>
          <div className="flex flex-wrap gap-2">
            {sigs.map(s => {
              const m = SIG_META[s] || { label: s, color: 'bg-gray-800 text-gray-300 border-gray-700', icon: '⚠️' }
              return (
                <div key={s} className={`flex items-center gap-1.5 px-3 py-2 rounded-lg border text-sm font-semibold ${m.color}`}>
                  <span>{m.icon}</span>{m.label}
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Execution stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          ['Processes', procs.length, 'text-blue-400'],
          ['Signatures', sigs.length, 'text-red-400'],
          ['Mutexes', mutexes.length, 'text-orange-400'],
          ['Exec Time', da.execution_time ? `${da.execution_time}s` : '—', 'text-green-400'],
        ].map(([l, v, c]) => (
          <div key={l} className="card text-center">
            <p className={`text-2xl font-bold ${c}`}>{v}</p>
            <p className="text-xs text-gray-500 mt-1">{l}</p>
          </div>
        ))}
      </div>

      {/* Processes */}
      <Section title="Processes Created" icon={Terminal}>
        {procs.length === 0 ? <EmptyState msg="No child processes observed" /> : (
          <div className="space-y-2">
            {procs.map((p, i) => (
              <div key={i} className="bg-dark-800 rounded-lg p-3 font-mono text-sm">
                <div className="flex items-center gap-3 mb-1">
                  <span className="text-primary-400 font-bold">{p.name}</span>
                  <span className="text-gray-500 text-xs">PID: {p.pid}</span>
                </div>
                <p className="text-gray-400 text-xs break-all">{p.cmdline}</p>
              </div>
            ))}
          </div>
        )}
      </Section>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Mutexes */}
        <Section title="Mutexes Created" icon={Database}>
          {mutexes.length === 0 ? <EmptyState msg="None" /> : (
            <div className="space-y-1">
              {mutexes.map((m, i) => (
                <p key={i} className="font-mono text-xs text-yellow-300 bg-dark-800 px-3 py-1.5 rounded">{m}</p>
              ))}
            </div>
          )}
        </Section>

        {/* Scheduled Tasks */}
        <Section title="Scheduled Tasks" icon={Clock}>
          {tasks.length === 0 ? <EmptyState msg="None" /> : (
            <div className="space-y-1">
              {tasks.map((t, i) => (
                <p key={i} className="font-mono text-xs text-orange-300 bg-dark-800 px-3 py-1.5 rounded">{t}</p>
              ))}
            </div>
          )}
        </Section>

        {/* Services */}
        <Section title="Services Created" icon={Activity}>
          {svcs.length === 0 ? <EmptyState msg="None" /> : (
            <div className="space-y-1">
              {svcs.map((s, i) => (
                <p key={i} className="font-mono text-xs text-red-300 bg-dark-800 px-3 py-1.5 rounded">{typeof s === 'object' ? JSON.stringify(s) : s}</p>
              ))}
            </div>
          )}
        </Section>

        {/* Registry */}
        <Section title="Registry Activity" icon={Database}>
          {[['Created', reg.created, 'text-green-400'], ['Modified', reg.modified, 'text-yellow-400'], ['Deleted', reg.deleted, 'text-red-400']].map(([l, arr, c]) =>
            arr?.length > 0 ? (
              <div key={l} className="mb-3">
                <p className={`text-xs font-semibold ${c} mb-1`}>{l}</p>
                {arr.map((r, i) => (
                  <p key={i} className="font-mono text-xs text-gray-400 bg-dark-800 px-2 py-1 rounded mb-1 break-all">
                    {typeof r === 'object' ? `${r.key} → ${r.value}` : r}
                  </p>
                ))}
              </div>
            ) : null
          )}
          {(!reg.created?.length && !reg.modified?.length && !reg.deleted?.length) && <EmptyState msg="No registry changes observed" />}
        </Section>
      </div>
    </div>
  )
}

function NetworkTab({ sample }) {
  const da = sample.dynamic_analysis || {}
  const net = da.network || sample.network_activity || {}
  const dns  = net.dns_queries || []
  const http = net.http_requests || []
  const tcp  = net.tcp_connections || []
  const dnsSvr = net.dns_servers_contacted || []

  return (
    <div className="space-y-6">
      {/* Summary */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          ['DNS Queries',   dns.length,   'text-blue-400'],
          ['HTTP Requests', http.length,  'text-orange-400'],
          ['TCP Connections', tcp.length, 'text-red-400'],
          ['DNS Servers',   dnsSvr.length,'text-purple-400'],
        ].map(([l, v, c]) => (
          <div key={l} className="card text-center">
            <p className={`text-2xl font-bold ${c}`}>{v}</p>
            <p className="text-xs text-gray-500 mt-1">{l}</p>
          </div>
        ))}
      </div>

      {/* DNS queries */}
      <Section title="DNS Queries" icon={Globe}>
        {dns.length === 0 ? <EmptyState msg="No DNS queries observed" /> : (
          <div className="flex flex-wrap gap-2">
            {dns.map((d, i) => (
              <Pill key={i} className="border-red-700/50 text-red-300 bg-red-900/20 font-mono">{d}</Pill>
            ))}
          </div>
        )}
      </Section>

      {/* HTTP requests */}
      <Section title="HTTP Requests" icon={Network}>
        {http.length === 0 ? <EmptyState msg="No HTTP traffic observed" /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-gray-500 text-xs border-b border-dark-700">
                {['Method','URL','Status','Bytes'].map(h => <th key={h} className="pb-2 pr-4 font-medium">{h}</th>)}
              </tr></thead>
              <tbody>
                {http.map((r, i) => (
                  <tr key={i} className="border-b border-dark-800 text-gray-300">
                    <td className="py-2 pr-4">
                      <span className={`px-2 py-0.5 rounded text-xs font-bold ${METHOD_COLOR[r.method] || 'bg-gray-700 text-gray-300'}`}>{r.method}</span>
                    </td>
                    <td className="py-2 pr-4 font-mono text-xs text-red-300 max-w-xs truncate">{r.url}</td>
                    <td className="py-2 pr-4">
                      <span className={`text-xs font-bold ${r.response_code >= 400 ? 'text-red-400' : r.response_code >= 300 ? 'text-yellow-400' : 'text-green-400'}`}>{r.response_code}</span>
                    </td>
                    <td className="py-2 pr-4 text-gray-400 text-xs">{r.bytes ? `${r.bytes.toLocaleString()} B` : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      {/* TCP connections */}
      <Section title="TCP Connections" icon={Activity}>
        {tcp.length === 0 ? <EmptyState msg="No TCP connections observed" /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-gray-500 text-xs border-b border-dark-700">
                {['Destination IP','Port','Protocol'].map(h => <th key={h} className="pb-2 pr-4 font-medium">{h}</th>)}
              </tr></thead>
              <tbody>
                {tcp.map((c, i) => (
                  <tr key={i} className="border-b border-dark-800 text-gray-300">
                    <td className="py-2 pr-4 font-mono text-red-300">{c.ip}</td>
                    <td className="py-2 pr-4">{c.port}</td>
                    <td className="py-2 pr-4">
                      <Pill className={c.protocol === 'TLS' ? 'border-green-700/50 text-green-300 bg-green-900/20' : 'border-blue-700/50 text-blue-300 bg-blue-900/20'}>{c.protocol}</Pill>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </div>
  )
}

function FilesTab({ sample }) {
  const da    = sample.dynamic_analysis || {}
  const files = da.files || sample.file_activity || {}
  const created  = files.created  || []
  const modified = files.modified || []
  const deleted  = files.deleted  || []
  const read     = files.read     || []

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          ['Created',  created.length,  'text-green-400'],
          ['Modified', modified.length, 'text-yellow-400'],
          ['Deleted',  deleted.length,  'text-red-400'],
          ['Read',     read.length,     'text-blue-400'],
        ].map(([l,v,c]) => (
          <div key={l} className="card text-center">
            <p className={`text-2xl font-bold ${c}`}>{v}</p>
            <p className="text-xs text-gray-500 mt-1">{l}</p>
          </div>
        ))}
      </div>

      {[
        ['Files Created',  created,  'text-green-400',  'border-green-900/40'],
        ['Files Modified', modified, 'text-yellow-400', 'border-yellow-900/40'],
        ['Files Deleted',  deleted,  'text-red-400',    'border-red-900/40'],
        ['Files Read',     read,     'text-blue-400',   'border-blue-900/40'],
      ].map(([title, list, textCol, borderCol]) =>
        list.length > 0 ? (
          <div key={title} className={`card border ${borderCol}`}>
            <h3 className={`text-sm font-semibold mb-3 ${textCol}`}>{title}</h3>
            <div className="space-y-1">
              {list.map((f, i) => (
                <p key={i} className="font-mono text-xs text-gray-400 bg-dark-800 px-3 py-1.5 rounded break-all">{f}</p>
              ))}
            </div>
          </div>
        ) : null
      )}

      {!created.length && !modified.length && !deleted.length && !read.length && (
        <EmptyState msg="No file system activity observed" />
      )}
    </div>
  )
}

// ── main component ─────────────────────────────────────────────────────────────
export default function SampleDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [sample, setSample]       = useState(null)
  const [activeTab, setActiveTab] = useState('overview')
  const [reanalyzing, setReanalyzing] = useState(false)

  useEffect(() => {
    getSample(id)
      .then(r => setSample(r.data))
      .catch(() => toast.error('Failed to load sample'))
  }, [id])

  const handleReanalyze = async () => {
    setReanalyzing(true)
    try {
      await reanalyzeSample(id)
      toast.success('Reanalysis queued — refresh in ~30 s')
    } catch {
      toast.error('Failed to queue reanalysis')
    } finally {
      setReanalyzing(false)
    }
  }

  if (!sample) return (
    <div className="flex items-center justify-center h-64">
      <div className="animate-spin w-8 h-8 border-2 border-primary-500 border-t-transparent rounded-full" />
    </div>
  )

  const tabs = [
    { id: 'overview', label: 'Overview',        icon: FileText },
    { id: 'static',   label: 'Static Analysis', icon: Shield },
    { id: 'dynamic',  label: 'Dynamic Analysis',icon: Monitor },
    { id: 'network',  label: 'Network',          icon: Network },
    { id: 'files',    label: 'File Activity',    icon: HardDrive },
  ]

  const scoreColor = sample.threat_score >= 75 ? 'text-red-400' : sample.threat_score >= 40 ? 'text-orange-400' : 'text-green-400'
  const scoreBg    = sample.threat_score >= 75 ? 'bg-red-500'   : sample.threat_score >= 40 ? 'bg-orange-500'   : 'bg-green-500'

  return (
    <div className="space-y-6">

      {/* Back + Header */}
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <button onClick={() => navigate(-1)} className="flex items-center gap-1 text-gray-400 hover:text-gray-200 text-sm mb-2">
            <ArrowLeft className="w-4 h-4" /> Back
          </button>
          <h1 className="text-2xl font-bold text-white font-mono">{sample.filename || 'Unknown Sample'}</h1>
          <p className="text-gray-500 font-mono text-xs mt-1 break-all">{sample.sha256}</p>
        </div>
        <button
          onClick={handleReanalyze}
          disabled={reanalyzing}
          className="btn-secondary flex items-center gap-2"
        >
          <RefreshCw className={`w-4 h-4 ${reanalyzing ? 'animate-spin' : ''}`} />
          {reanalyzing ? 'Queued…' : 'Reanalyze'}
        </button>
      </div>

      {/* Status strip */}
      <div className="card flex flex-wrap items-center gap-6">
        <div className="flex items-center gap-2">
          <span className="text-gray-400 text-sm">Status</span>
          <StatusBadge status={sample.analysis_status} />
        </div>
        <div className="flex items-center gap-2">
          <span className="text-gray-400 text-sm">Verdict</span>
          <VerdictBadge verdict={sample.verdict} />
        </div>
        <div>
          <span className="text-gray-400 text-sm mr-2">Threat Score</span>
          <span className={`text-xl font-bold ${scoreColor}`}>{sample.threat_score}</span>
          <span className="text-gray-500 text-sm">/100</span>
        </div>
        {/* Score bar */}
        <div className="flex-1 min-w-32 max-w-xs">
          <div className="h-2 bg-dark-700 rounded-full overflow-hidden">
            <div className={`h-2 rounded-full ${scoreBg}`} style={{ width: `${sample.threat_score}%` }} />
          </div>
        </div>
        <div><span className="text-gray-400 text-sm">Type </span><span className="text-gray-200 ml-1">{sample.file_type || '—'}</span></div>
        <div><span className="text-gray-400 text-sm">Size </span><span className="text-gray-200 ml-1">{sample.file_size ? `${(sample.file_size/1024).toFixed(1)} KB` : '—'}</span></div>
        <div><span className="text-gray-400 text-sm">YARA Hits </span>
          <span className={`ml-1 font-bold ${sample.yara_matches?.length ? 'text-red-400' : 'text-green-400'}`}>
            {sample.yara_matches?.length ?? 0}
          </span>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 bg-dark-900 p-1 rounded-lg border border-dark-700 overflow-x-auto">
        {tabs.map(({ id: tabId, label, icon: Icon }) => (
          <button
            key={tabId}
            onClick={() => setActiveTab(tabId)}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors whitespace-nowrap
              ${activeTab === tabId ? 'bg-primary-600/20 text-primary-400' : 'text-gray-400 hover:text-gray-200'}`}
          >
            <Icon className="w-4 h-4" /> {label}
          </button>
        ))}
      </div>

      {/* Tab content */}
      {activeTab === 'overview' && <OverviewTab sample={sample} />}
      {activeTab === 'static'   && <StaticTab   sample={sample} />}
      {activeTab === 'dynamic'  && <DynamicTab  sample={sample} />}
      {activeTab === 'network'  && <NetworkTab  sample={sample} />}
      {activeTab === 'files'    && <FilesTab    sample={sample} />}
    </div>
  )
}
