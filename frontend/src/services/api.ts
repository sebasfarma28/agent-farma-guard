import axios from 'axios'
import type {
  Organization,
  Repository,
  Scan,
  Finding,
  FindingStatus,
  PullRequest,
  AuditLog,
  SlackConfig,
  Policy,
  PaginatedResponse,
} from '../types'

const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_URL || '/api/v1',
  headers: {
    'Content-Type': 'application/json',
  },
})

apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/login'
    }
    const message = error.response?.data?.detail || error.message || 'Error desconocido'
    return Promise.reject(new Error(message))
  }
)

export default apiClient

// Organizations
export const organizationsApi = {
  getAll: () => apiClient.get<Organization[]>('/organizations').then((r) => r.data),
  getById: (id: number) => apiClient.get<Organization>(`/organizations/${id}`).then((r) => r.data),
}

// Repositories
export const repositoriesApi = {
  getAll: (filters?: { search?: string; only_critical?: boolean; only_allowed?: boolean }) =>
    apiClient.get<Repository[]>('/repositories', { params: filters }).then((r) => r.data),
  getById: (id: number) => apiClient.get<Repository>(`/repositories/${id}`).then((r) => r.data),
  triggerScan: (id: number, scanType?: string, branch?: string) =>
    apiClient
      .post<Scan>(`/repositories/${id}/scan`, { scan_type: scanType, branch })
      .then((r) => r.data),
  getAllowedOnly: () =>
    apiClient.get<Repository[]>('/repositories', { params: { only_allowed: true } }).then((r) => r.data),
  getScans: (id: number) =>
    apiClient.get<Scan[]>(`/repositories/${id}/scans`).then((r) => r.data),
  getPullRequests: (id: number) =>
    apiClient.get<PullRequest[]>(`/repositories/${id}/pull-requests`).then((r) => r.data),
}

// Scans
export const scansApi = {
  getById: (id: number) => apiClient.get<Scan>(`/scans/${id}`).then((r) => r.data),
  getFindings: (id: number) =>
    apiClient.get<Finding[]>(`/scans/${id}/findings`).then((r) => r.data),
}

// Findings
export const findingsApi = {
  getAll: (filters?: {
    severity?: string
    status?: string
    repo_id?: number
    category?: string
    page?: number
    per_page?: number
    date_from?: string
    date_to?: string
  }) =>
    apiClient
      .get<PaginatedResponse<Finding>>('/findings', { params: filters })
      .then((r) => r.data),
  getById: (id: number) => apiClient.get<Finding>(`/findings/${id}`).then((r) => r.data),
  updateStatus: (id: number, status: FindingStatus, reason?: string) =>
    apiClient
      .patch<Finding>(`/findings/${id}/status`, { status, reason })
      .then((r) => r.data),
  approveRemediation: (id: number) =>
    apiClient.post<Finding>(`/findings/${id}/approve-remediation`).then((r) => r.data),
  getAuditLogs: (id: number) =>
    apiClient.get<AuditLog[]>(`/findings/${id}/audit-logs`).then((r) => r.data),
}

// Pull Requests
export const pullRequestsApi = {
  getAll: (filters?: { status?: string; severity?: string; repo_id?: number }) =>
    apiClient.get<PullRequest[]>('/pull-requests', { params: filters }).then((r) => r.data),
  getById: (id: number) => apiClient.get<PullRequest>(`/pull-requests/${id}`).then((r) => r.data),
}

// Audit
export const auditApi = {
  getLogs: (filters?: {
    agent?: string
    action?: string
    result?: string
    date_from?: string
    date_to?: string
    page?: number
    per_page?: number
  }) =>
    apiClient
      .get<PaginatedResponse<AuditLog>>('/audit-logs', { params: filters })
      .then((r) => r.data),
  exportCsv: (filters?: Record<string, unknown>) =>
    apiClient
      .get('/audit-logs/export', { params: filters, responseType: 'blob' })
      .then((r) => r.data),
}

// Slack
export const slackApi = {
  getConfig: () => apiClient.get<SlackConfig>('/config/slack').then((r) => r.data),
  updateConfig: (config: Partial<SlackConfig>) =>
    apiClient.put<SlackConfig>('/config/slack', config).then((r) => r.data),
  test: () => apiClient.post<{ success: boolean; message: string }>('/config/slack/test').then((r) => r.data),
}

// Policies
export const policiesApi = {
  getAll: () => apiClient.get<Policy[]>('/policies').then((r) => r.data),
  getById: (id: number) => apiClient.get<Policy>(`/policies/${id}`).then((r) => r.data),
  create: (data: Partial<Policy>) =>
    apiClient.post<Policy>('/policies', data).then((r) => r.data),
  update: (id: number, data: Partial<Policy>) =>
    apiClient.put<Policy>(`/policies/${id}`, data).then((r) => r.data),
}

// Auth
export const authApi = {
  login: (email: string, password: string) =>
    apiClient
      .post<{ access_token: string; token_type: string }>('/auth/login', { email, password })
      .then((r) => r.data),
  logout: () => apiClient.post('/auth/logout').then((r) => r.data),
}
