import axios from 'axios'

const api = axios.create({
  baseURL: '/api/v1',
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/login'
    }
    return Promise.reject(err)
  }
)

// Auth
export const login = (data) => api.post('/auth/login', data)
export const register = (data) => api.post('/auth/register', data)
export const getMe = () => api.get('/auth/me')

// Dashboard
export const getDashboardOverview = () => api.get('/dashboard/overview')
export const getIoCTimeline = (days = 30) => api.get(`/dashboard/ioc-timeline?days=${days}`)
export const getThreatLandscape = () => api.get('/dashboard/threat-landscape')

// IoCs
export const getIoCs = (params) => api.get('/iocs/', { params })
export const getIoC = (id) => api.get(`/iocs/${id}`)
export const createIoC = (data) => api.post('/iocs/', data)
export const updateIoC = (id, data) => api.patch(`/iocs/${id}`, data)
export const deleteIoC = (id) => api.delete(`/iocs/${id}`)
export const searchIoCs = (q, params) => api.get('/iocs/search', { params: { q, ...params } })
export const bulkImportIoCs = (data) => api.post('/iocs/bulk', data)
export const getIoCStats = () => api.get('/iocs/stats/overview')

// Samples
export const submitSample = (file) => {
  const form = new FormData()
  form.append('file', file)
  return api.post('/samples/submit', form, { headers: { 'Content-Type': 'multipart/form-data' } })
}
export const getSamples = (params) => api.get('/samples/', { params })
export const getSample = (id) => api.get(`/samples/${id}`)
export const getSampleReport = (id, type = 'full') => api.get(`/samples/${id}/report?report_type=${type}`)
export const reanalyzeSample = (id) => api.post(`/samples/${id}/reanalyze`)
export const getSampleStats = () => api.get('/samples/stats/overview')

// Campaigns
export const getCampaigns = (params) => api.get('/campaigns/', { params })
export const getCampaign = (id) => api.get(`/campaigns/${id}`)
export const createCampaign = (data) => api.post('/campaigns/', data)
export const updateCampaign = (id, data) => api.patch(`/campaigns/${id}`, data)
export const getCampaignIoCs = (id) => api.get(`/campaigns/${id}/iocs`)

// Feeds
export const getFeeds = () => api.get('/feeds/')
export const createFeed = (data) => api.post('/feeds/', data)
export const updateFeed = (id, data) => api.patch(`/feeds/${id}`, data)
export const triggerFeedPoll = (id) => api.post(`/feeds/${id}/poll`)
export const deleteFeed = (id) => api.delete(`/feeds/${id}`)

// Alerts
export const getAlerts = (params) => api.get('/alerts/', { params })
export const getAlert = (id) => api.get(`/alerts/${id}`)
export const updateAlert = (id, data) => api.patch(`/alerts/${id}`, data)
export const getAlertStats = () => api.get('/alerts/stats')
export const getAlertRules = () => api.get('/alerts/rules')
export const createAlertRule = (data) => api.post('/alerts/rules', data)

// Threat Actors
export const getThreatActors = (params) => api.get('/campaigns/actors', { params })
export const createThreatActor = (data) => api.post('/campaigns/actors', data)

// ATT&CK
export const getATTCKTechniques = (params) => api.get('/attck/techniques', { params })
export const getATTCKCoverage   = ()       => api.get('/attck/coverage')
export const getNavigatorLayer  = ()       => api.get('/attck/navigator-layer')
export const syncATTCK          = ()       => api.post('/attck/sync')

// Reports
export const getExecutiveReport  = (days, fmt = 'pdf') =>
  api.get('/reports/executive', { params: { days, fmt }, responseType: fmt === 'pdf' ? 'blob' : 'json' })
export const getCampaignReport   = (id, fmt = 'pdf') =>
  api.get(`/reports/campaign/${id}`, { params: { fmt }, responseType: fmt === 'pdf' ? 'blob' : 'json' })
export const getSamplePDFReport  = (id, fmt = 'pdf') =>
  api.get(`/reports/sample/${id}`, { params: { fmt }, responseType: fmt === 'pdf' ? 'blob' : 'json' })
export const exportIoCs          = (fmt = 'stix', severity = null, hours = null) =>
  api.get('/reports/iocs/export', { params: { fmt, severity: severity || undefined, hours: hours || undefined }, responseType: 'blob' })
export const getReportCampaigns  = () => api.get('/reports/campaigns/list')

export default api
