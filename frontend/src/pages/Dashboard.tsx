import { useQuery } from '@tanstack/react-query'
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts'
import { Shield, GitBranch, GitPullRequest, AlertTriangle, Info, ExternalLink } from 'lucide-react'
import { format, parseISO } from 'date-fns'
import { es } from 'date-fns/locale'
import StatsCard from '../components/StatsCard'
import SeverityBadge from '../components/SeverityBadge'
import StatusBadge from '../components/StatusBadge'
import { findingsApi, pullRequestsApi, repositoriesApi } from '../services/api'

const CHART_COLORS = {
  critical: '#dc2626',
  high: '#f97316',
  medium: '#eab308',
  low: '#3b82f6',
  info: '#9ca3af',
}

const mockChartData = [
  { date: '19 May', critical: 3, high: 5, medium: 8, low: 12, info: 2 },
  { date: '20 May', critical: 2, high: 4, medium: 6, low: 10, info: 1 },
  { date: '21 May', critical: 5, high: 7, medium: 9, low: 15, info: 3 },
  { date: '22 May', critical: 1, high: 3, medium: 5, low: 8, info: 2 },
  { date: '23 May', critical: 4, high: 6, medium: 7, low: 11, info: 4 },
  { date: '24 May', critical: 2, high: 5, medium: 8, low: 9, info: 1 },
  { date: '25 May', critical: 3, high: 4, medium: 6, low: 14, info: 2 },
]

export default function Dashboard() {
  const { data: findingsData, isLoading: findingsLoading } = useQuery({
    queryKey: ['findings', { severity: 'critical', per_page: 10 }],
    queryFn: () => findingsApi.getAll({ severity: 'critical', per_page: 10 }),
    staleTime: 30_000,
  })

  const { data: recentFindings, isLoading: recentLoading } = useQuery({
    queryKey: ['findings', { per_page: 5 }],
    queryFn: () => findingsApi.getAll({ per_page: 5 }),
    staleTime: 30_000,
  })

  const { data: pullRequests, isLoading: prsLoading } = useQuery({
    queryKey: ['pull-requests', { status: 'open' }],
    queryFn: () => pullRequestsApi.getAll({ status: 'open' }),
    staleTime: 30_000,
  })

  const { data: repositories } = useQuery({
    queryKey: ['repositories'],
    queryFn: () => repositoriesApi.getAll(),
    staleTime: 30_000,
  })

  const criticalCount = findingsData?.total ?? 0
  const reposCount = repositories?.length ?? 0
  const openPRs = pullRequests?.length ?? 0
  const pendingMerge = pullRequests?.filter((pr) => pr.retest_passed === true).length ?? 0

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Dashboard</h1>
        <p className="text-sm text-gray-500 mt-1">Resumen de seguridad de tu organizacion</p>
      </div>

      {/* Banner informativo */}
      <div className="flex items-start gap-3 p-4 bg-blue-50 border border-blue-200 rounded-lg">
        <Info className="w-5 h-5 text-blue-600 flex-shrink-0 mt-0.5" />
        <p className="text-sm text-blue-800">
          <strong>Aviso importante:</strong> Los PRs generados por SecureGuard requieren revision y
          merge humano en GitHub. El sistema nunca realiza merges automaticos.
        </p>
      </div>

      {/* Stats row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatsCard
          title="Hallazgos Criticos"
          value={findingsLoading ? '...' : criticalCount}
          subtitle="Requieren atencion inmediata"
          icon={<AlertTriangle className="w-6 h-6" />}
          colorClass="text-red-600 bg-red-50"
        />
        <StatsCard
          title="Repos Escaneados"
          value={reposCount}
          subtitle="Repositorios activos"
          icon={<GitBranch className="w-6 h-6" />}
          colorClass="text-indigo-600 bg-indigo-50"
        />
        <StatsCard
          title="PRs Abiertos"
          value={prsLoading ? '...' : openPRs}
          subtitle="Pendientes de revision"
          icon={<GitPullRequest className="w-6 h-6" />}
          colorClass="text-orange-600 bg-orange-50"
        />
        <StatsCard
          title="PRs Listos para Merge"
          value={prsLoading ? '...' : pendingMerge}
          subtitle="Retest superado"
          icon={<Shield className="w-6 h-6" />}
          colorClass="text-green-600 bg-green-50"
        />
      </div>

      {/* Chart + PRs pendientes */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* BarChart hallazgos */}
        <div className="xl:col-span-2 bg-white rounded-xl shadow-sm border border-gray-100 p-6">
          <h2 className="text-base font-semibold text-gray-800 mb-4">
            Hallazgos por severidad — ultimos 7 dias
          </h2>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={mockChartData} margin={{ top: 4, right: 16, left: 0, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" />
              <XAxis dataKey="date" tick={{ fontSize: 12 }} />
              <YAxis tick={{ fontSize: 12 }} />
              <Tooltip />
              <Legend />
              {(Object.entries(CHART_COLORS) as [string, string][]).map(([key, color]) => (
                <Bar key={key} dataKey={key} stackId="a" fill={color} name={key} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* PRs pendientes de revision */}
        <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
          <h2 className="text-base font-semibold text-gray-800 mb-4">
            PRs pendientes de revision
          </h2>
          {prsLoading ? (
            <div className="flex items-center justify-center h-40">
              <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-indigo-600" />
            </div>
          ) : !pullRequests || pullRequests.length === 0 ? (
            <p className="text-sm text-gray-400 text-center py-8">No hay PRs abiertos</p>
          ) : (
            <ul className="space-y-3">
              {pullRequests.slice(0, 6).map((pr) => (
                <li
                  key={pr.id}
                  className="flex items-start justify-between gap-2 p-3 bg-gray-50 rounded-lg"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-gray-800 truncate">{pr.title}</p>
                    <span className="text-xs text-amber-600 font-medium">
                      Requiere merge humano
                    </span>
                  </div>
                  <a
                    href={pr.github_pr_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex-shrink-0 text-indigo-600 hover:text-indigo-800"
                  >
                    <ExternalLink className="w-4 h-4" />
                  </a>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Hallazgos recientes */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100">
        <div className="px-6 py-4 border-b border-gray-100">
          <h2 className="text-base font-semibold text-gray-800">Hallazgos recientes</h2>
        </div>
        {recentLoading ? (
          <div className="flex items-center justify-center h-32">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-indigo-600" />
          </div>
        ) : !recentFindings?.items || recentFindings.items.length === 0 ? (
          <p className="text-sm text-gray-400 text-center py-10">No hay hallazgos registrados</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-gray-50 text-left">
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Severidad
                  </th>
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Titulo
                  </th>
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Repo
                  </th>
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Estado
                  </th>
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Fecha
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {recentFindings.items.map((finding) => (
                  <tr key={finding.id} className="hover:bg-gray-50 transition-colors">
                    <td className="px-6 py-3">
                      <SeverityBadge severity={finding.severity} size="sm" />
                    </td>
                    <td className="px-6 py-3 font-medium text-gray-900 max-w-xs truncate">
                      {finding.title}
                    </td>
                    <td className="px-6 py-3 text-gray-500">
                      Repo #{finding.repo_id}
                    </td>
                    <td className="px-6 py-3">
                      <StatusBadge status={finding.status} size="sm" />
                    </td>
                    <td className="px-6 py-3 text-gray-400">
                      {format(parseISO(finding.created_at), 'dd MMM yyyy', { locale: es })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
