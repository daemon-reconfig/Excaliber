const severityConfig = {
  critical: { class: 'badge-critical', label: 'CRITICAL' },
  high: { class: 'badge-high', label: 'HIGH' },
  medium: { class: 'badge-medium', label: 'MEDIUM' },
  low: { class: 'badge-low', label: 'LOW' },
  info: { class: 'badge-info', label: 'INFO' },
}

export default function SeverityBadge({ severity }) {
  const config = severityConfig[severity] || severityConfig.info
  return <span className={`badge ${config.class}`}>{config.label}</span>
}

export function VerdictBadge({ verdict }) {
  const map = {
    malicious: 'badge-critical',
    suspicious: 'badge-high',
    benign: 'badge-low',
    unknown: 'badge-info',
  }
  return <span className={`badge ${map[verdict] || 'badge-info'}`}>{verdict?.toUpperCase()}</span>
}

export function StatusBadge({ status }) {
  const map = {
    new: 'badge-critical',
    acknowledged: 'badge-high',
    investigating: 'badge-medium',
    resolved: 'badge-low',
    false_positive: 'badge-info',
    active: 'badge-high',
    monitoring: 'badge-medium',
    inactive: 'badge-info',
    completed: 'badge-low',
    pending: 'badge-medium',
    processing: 'badge-high',
    failed: 'badge-critical',
  }
  return <span className={`badge ${map[status] || 'badge-info'}`}>{status?.replace('_', ' ').toUpperCase()}</span>
}
