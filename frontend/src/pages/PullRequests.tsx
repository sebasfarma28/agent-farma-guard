import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, ExternalLink } from 'lucide-react'
import { format, parseISO } from 'date-fns'
import { es } from 'date-fns/locale'
import StatusBadge from '../components/StatusBadge'
import { pullRequestsApi, repositoriesApi } from '../services/api'
import type { PRStatus } from '../types'
import clsx from 'clsx'

const PR_STATUSES: PRStatus[] = ['open', 'closed', 'merged']

export default function PullRequests() {
  const [filterStatus, setFilterStatus] = useState('')
  const [filterRepo, setFilterRepo] = useState<number | undefined>()

  const { data: pullRequests, isLoading } = useQuery({
    queryKey: ['pull-requests', { status: filterStatus, repo_id: filterRepo }],
    queryFn: () =>
      pullRequestsApi.getAll({
        status: filterStatus || undefined,
        repo_id: filterRepo,
      }),
    staleTime: 30_000,
  })

  const { data: repositories } = useQuery({
    queryKey: ['repositories'],
    queryFn: () => repositoriesApi.getAll(),
    staleTime: 60_000,
  })

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Pull Requests</h1>
        <p className="text-sm text-gray-500 mt-1">PRs generados automaticamente por SecureGuard</p>
      </div>

      {/* Banner informativo destacado */}
      <div className="flex items-start gap-3 p-4 bg-amber-50 border-2 border-amber-300 rounded-xl">
        <AlertTriangle className="w-5 h-5 text-amber-600 flex-shrink-0 mt-0.5" />
        <div>
          <p className="text-sm font-semibold text-amber-800">Accion requerida por humano</p>
          <p className="text-sm text-amber-700 mt-0.5">
            Todos estos PRs fueron generados automaticamente por SecureGuard y{' '}
            <strong>requieren revision y merge humano en GitHub</strong>. El sistema no realiza
            merges automaticos bajo ninguna circunstancia.
          </p>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-col sm:flex-row gap-3">
        <select
          value={filterStatus}
          onChange={(e) => setFilterStatus(e.target.value)}
          className="text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
        >
          <option value="">Todos los estados</option>
          {PR_STATUSES.map((s) => (
            <option key={s} value={s}>
              {s.charAt(0).toUpperCase() + s.slice(1)}
            </option>
          ))}
        </select>

        <select
          value={filterRepo ?? ''}
          onChange={(e) => setFilterRepo(e.target.value ? Number(e.target.value) : undefined)}
          className="text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
        >
          <option value="">Todos los repos</option>
          {repositories?.map((r) => (
            <option key={r.id} value={r.id}>
              {r.name}
            </option>
          ))}
        </select>
      </div>

      {/* Table */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 overflow-hidden">
        {isLoading ? (
          <div className="flex items-center justify-center h-48">
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-indigo-600" />
          </div>
        ) : !pullRequests || pullRequests.length === 0 ? (
          <p className="text-center text-gray-400 py-16 text-sm">No hay pull requests</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-gray-50 border-b border-gray-100 text-left">
                  {[
                    'Repo',
                    'Titulo',
                    'Estado',
                    'Retest',
                    'Fecha',
                    'GitHub',
                  ].map((h) => (
                    <th
                      key={h}
                      className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide whitespace-nowrap"
                    >
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {pullRequests.map((pr) => (
                  <tr key={pr.id} className="hover:bg-gray-50 transition-colors">
                    <td className="px-6 py-4 text-gray-500">#{pr.repo_id}</td>
                    <td className="px-6 py-4">
                      <p className="font-medium text-gray-900 max-w-xs truncate">{pr.title}</p>
                      <p className="text-xs text-gray-400 mt-0.5">PR #{pr.github_pr_number}</p>
                    </td>
                    <td className="px-6 py-4">
                      <span
                        className={clsx(
                          'inline-flex items-center text-xs px-2.5 py-0.5 rounded-full font-medium',
                          pr.status === 'open' && 'bg-green-100 text-green-700',
                          pr.status === 'closed' && 'bg-red-100 text-red-700',
                          pr.status === 'merged' && 'bg-purple-100 text-purple-700'
                        )}
                      >
                        {pr.status.charAt(0).toUpperCase() + pr.status.slice(1)}
                      </span>
                    </td>
                    <td className="px-6 py-4">
                      <span
                        className={clsx(
                          'inline-flex items-center text-xs px-2.5 py-0.5 rounded-full font-medium',
                          pr.retest_passed === true && 'bg-green-100 text-green-700',
                          pr.retest_passed === false && 'bg-red-100 text-red-700',
                          pr.retest_passed === null && 'bg-gray-100 text-gray-500'
                        )}
                      >
                        {pr.retest_passed === true
                          ? 'Passed'
                          : pr.retest_passed === false
                          ? 'Failed'
                          : 'Pendiente'}
                      </span>
                    </td>
                    <td className="px-6 py-4 text-gray-400 whitespace-nowrap">
                      {format(parseISO(pr.created_at), 'dd MMM yyyy', { locale: es })}
                    </td>
                    <td className="px-6 py-4">
                      <a
                        href={pr.github_pr_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="flex items-center gap-1.5 text-indigo-600 hover:text-indigo-800 font-medium text-xs"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        Ver PR
                      </a>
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
