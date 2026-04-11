import { useState } from 'react'
import { FileText, Download, BarChart3 } from 'lucide-react'

export default function Reports() {
  const [reportType, setReportType] = useState('executive')

  const reportTypes = [
    { id: 'executive', label: 'Executive Summary', description: 'High-level threat overview for leadership', icon: BarChart3 },
    { id: 'campaign', label: 'Campaign Report', description: 'Detailed analysis of a specific threat campaign', icon: FileText },
    { id: 'ioc', label: 'IoC Export', description: 'Export indicators in STIX 2.1 format for sharing', icon: Download },
    { id: 'sample', label: 'Sample Analysis', description: 'Detailed malware analysis report with ATT&CK mapping', icon: FileText },
  ]

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Reports & Export</h1>
        <p className="text-gray-400">Generate reports and export threat intelligence</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {reportTypes.map(({ id, label, description, icon: Icon }) => (
          <button
            key={id}
            onClick={() => setReportType(id)}
            className={`card text-left transition-colors ${reportType === id ? 'border-primary-600/50 bg-primary-600/5' : 'hover:border-dark-600'}`}
          >
            <div className="flex items-start gap-4">
              <div className="p-3 bg-primary-600/10 border border-primary-600/20 rounded-xl">
                <Icon className="w-6 h-6 text-primary-400" />
              </div>
              <div>
                <h3 className="text-lg font-semibold text-white">{label}</h3>
                <p className="text-sm text-gray-400 mt-1">{description}</p>
              </div>
            </div>
          </button>
        ))}
      </div>

      <div className="card">
        <h3 className="text-lg font-semibold text-white mb-4">Generate Report</h3>
        <div className="space-y-4">
          {reportType === 'executive' && (
            <div className="space-y-3">
              <p className="text-gray-400 text-sm">Generates a comprehensive threat landscape summary including top threats, active campaigns, and key metrics.</p>
              <div className="flex gap-4">
                <select className="input"><option>Last 7 days</option><option>Last 30 days</option><option>Last 90 days</option></select>
                <button className="btn-primary flex items-center gap-2"><Download className="w-4 h-4" /> Generate PDF</button>
                <button className="btn-secondary flex items-center gap-2"><Download className="w-4 h-4" /> Generate JSON</button>
              </div>
            </div>
          )}
          {reportType === 'campaign' && (
            <div className="space-y-3">
              <p className="text-gray-400 text-sm">Select a campaign to generate a detailed report with IoC list, ATT&CK heatmap, and timeline.</p>
              <div className="flex gap-4">
                <select className="input flex-1"><option>Select campaign...</option></select>
                <button className="btn-primary flex items-center gap-2"><Download className="w-4 h-4" /> Generate Report</button>
              </div>
            </div>
          )}
          {reportType === 'ioc' && (
            <div className="space-y-3">
              <p className="text-gray-400 text-sm">Export IoCs in STIX 2.1 bundle format for sharing with partners or importing into other platforms.</p>
              <div className="flex gap-4">
                <select className="input"><option>All IoCs</option><option>Critical only</option><option>Last 24 hours</option><option>Last 7 days</option></select>
                <select className="input"><option>STIX 2.1 JSON</option><option>CSV</option><option>MISP Format</option></select>
                <button className="btn-primary flex items-center gap-2"><Download className="w-4 h-4" /> Export</button>
              </div>
            </div>
          )}
          {reportType === 'sample' && (
            <div className="space-y-3">
              <p className="text-gray-400 text-sm">Generate a detailed malware analysis report with static/dynamic analysis, IoC extraction, and MITRE ATT&CK mapping.</p>
              <div className="flex gap-4">
                <input placeholder="Enter SHA256 hash..." className="input flex-1" />
                <button className="btn-primary flex items-center gap-2"><Download className="w-4 h-4" /> Generate Report</button>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* ATT&CK Navigator Placeholder */}
      <div className="card">
        <h3 className="text-lg font-semibold text-white mb-4">MITRE ATT&CK Coverage</h3>
        <div className="bg-dark-800 rounded-lg p-8 text-center">
          <BarChart3 className="w-12 h-12 text-gray-600 mx-auto mb-3" />
          <p className="text-gray-400">ATT&CK Navigator heatmap renders here based on detected techniques</p>
          <p className="text-gray-500 text-sm mt-1">Exportable as JSON layer for the official ATT&CK Navigator</p>
        </div>
      </div>
    </div>
  )
}
