import { NavLink } from 'react-router-dom'
import {
  LayoutDashboard, Shield, Bug, Crosshair, Rss,
  Bell, Users, FileText, LogOut, ChevronLeft, ChevronRight, Sword,
} from 'lucide-react'
import { useState } from 'react'
import { useAuth } from '../../store/AuthContext'

const navItems = [
  { path: '/', icon: LayoutDashboard, label: 'Dashboard' },
  { path: '/iocs', icon: Shield, label: 'IoC Management' },
  { path: '/samples', icon: Bug, label: 'Malware Analysis' },
  { path: '/campaigns', icon: Crosshair, label: 'Campaigns' },
  { path: '/feeds', icon: Rss, label: 'Threat Feeds' },
  { path: '/alerts', icon: Bell, label: 'Alerts' },
  { path: '/actors', icon: Users, label: 'Threat Actors' },
  { path: '/attck', icon: Sword, label: 'ATT\u0026CK Matrix' },
  { path: '/reports', icon: FileText, label: 'Reports' },
]

export default function Sidebar() {
  const [collapsed, setCollapsed] = useState(false)
  const { user, logout } = useAuth()

  return (
    <aside className={`${collapsed ? 'w-16' : 'w-64'} bg-dark-900 border-r border-dark-700 flex flex-col transition-all duration-300 h-screen sticky top-0`}>
      <div className="p-4 border-b border-dark-700 flex items-center justify-between">
        {!collapsed && (
          <div className="flex items-center gap-2">
            <Shield className="w-8 h-8 text-primary-500" />
            <span className="text-lg font-bold text-white">ITIMAP</span>
          </div>
        )}
        <button onClick={() => setCollapsed(!collapsed)} className="p-1 hover:bg-dark-800 rounded">
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
      </div>

      <nav className="flex-1 p-2 space-y-1 overflow-y-auto">
        {navItems.map(({ path, icon: Icon, label }) => (
          <NavLink
            key={path}
            to={path}
            end={path === '/'}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                isActive
                  ? 'bg-primary-600/20 text-primary-400 border border-primary-600/30'
                  : 'text-gray-400 hover:text-gray-200 hover:bg-dark-800'
              }`
            }
          >
            <Icon className="w-5 h-5 flex-shrink-0" />
            {!collapsed && <span>{label}</span>}
          </NavLink>
        ))}
      </nav>

      <div className="p-4 border-t border-dark-700">
        {!collapsed && user && (
          <div className="mb-3">
            <p className="text-sm font-medium text-gray-300">{user.full_name || user.username}</p>
            <p className="text-xs text-gray-500">{user.role}</p>
          </div>
        )}
        <button onClick={logout} className="flex items-center gap-2 text-gray-400 hover:text-red-400 text-sm transition-colors">
          <LogOut className="w-4 h-4" />
          {!collapsed && <span>Logout</span>}
        </button>
      </div>
    </aside>
  )
}
