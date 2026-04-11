export default function StatCard({ title, value, icon: Icon, trend, color = 'primary' }) {
  const colorMap = {
    primary: 'text-primary-400 bg-primary-600/10 border-primary-600/20',
    red: 'text-red-400 bg-red-600/10 border-red-600/20',
    orange: 'text-orange-400 bg-orange-600/10 border-orange-600/20',
    green: 'text-green-400 bg-green-600/10 border-green-600/20',
    yellow: 'text-yellow-400 bg-yellow-600/10 border-yellow-600/20',
  }

  return (
    <div className="card flex items-center gap-4">
      <div className={`p-3 rounded-xl border ${colorMap[color]}`}>
        <Icon className="w-6 h-6" />
      </div>
      <div>
        <p className="text-sm text-gray-400">{title}</p>
        <p className="text-2xl font-bold text-white">{value?.toLocaleString() ?? '—'}</p>
        {trend && <p className="text-xs text-gray-500 mt-0.5">{trend}</p>}
      </div>
    </div>
  )
}
