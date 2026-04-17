import { Routes, Route, Navigate } from 'react-router-dom'
import { AuthProvider, useAuth } from './store/AuthContext'
import Sidebar from './components/common/Sidebar'
import Dashboard from './pages/Dashboard'
import IoCs from './pages/IoCs'
import Samples from './pages/Samples'
import SampleDetail from './pages/SampleDetail'
import Campaigns from './pages/Campaigns'
import Feeds from './pages/Feeds'
import Alerts from './pages/Alerts'
import ThreatActors from './pages/ThreatActors'
import ATTCKCoverage from './pages/ATTCKCoverage'
import Reports from './pages/Reports'
import Login from './pages/Login'

function ProtectedLayout() {
  const { user, loading } = useAuth()

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen bg-dark-950">
        <div className="animate-spin w-8 h-8 border-2 border-primary-500 border-t-transparent rounded-full" />
      </div>
    )
  }

  if (!user) return <Navigate to="/login" />

  return (
    <div className="flex min-h-screen">
      <Sidebar />
      <main className="flex-1 p-6 overflow-auto">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/iocs" element={<IoCs />} />
          <Route path="/samples" element={<Samples />} />
          <Route path="/samples/:id" element={<SampleDetail />} />
          <Route path="/campaigns" element={<Campaigns />} />
          <Route path="/feeds" element={<Feeds />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/actors" element={<ThreatActors />} />
          <Route path="/attck" element={<ATTCKCoverage />} />
          <Route path="/reports" element={<Reports />} />
        </Routes>
      </main>
    </div>
  )
}

export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/*" element={<ProtectedLayout />} />
      </Routes>
    </AuthProvider>
  )
}
