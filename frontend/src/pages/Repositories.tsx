import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Search, Play, RefreshCw, AlertTriangle } from 'lucide-react'
import { format, parseISO } from 'date-fns'
import { es } from 'date-fns/locale'
import SeverityBadge from '../components/SeverityBadge'
import { repositoriesApi } from '../services/api'
import type { Severity } from '../types'
import clsx from 'clsx'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export default function Repositories() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [search, setSearch] = useState('')
  const [onlyCritical, setOnlyCritical] = useState(false)
  const [onlyAllowed, setOnlyAllowed] = useState(false)
  const [scanningId, setScanningId] = useState<number | null>(null)

  const { data: repositories, isLoading } = useQuery({
    queryKey: ['repositories', { search, only_critical: onlyCritical, only_allowed: onlyAllowed }],
    queryFn: () =>
      repositoriesApi.getAll({
        search,
        only_critical: onlyCritical,
        only_allowed: onlyAllowed,
      }),
    staleTime: 30_000,
  })

  const triggerScanMutation = useMutation({
    mutationFn: (id: number) => repositoriesApi.triggerScan(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['repositories'] })
      setScanningId(null)
    },
    onError: () => setScanningId(null),
  })

  const handleScan = (e: React.MouseEvent, id: number) => {
    e.stopPropagation()
    setScanningId(id)
    triggerScanMutation.mutate(id)
  }

  const filtered = repositories?.filter((r) =>
    search ? r.full_name.toLowerCase().includes(search.toLowerCase()) : true
  )

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Repositorios</h1>
        <p className="text-sm text-gray-500 mt-1">Gestiona y escanea tus repositorios</p>
      </div>

      {/* Filters */}
      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
          <input
            type="text"
            placeholder="Buscar repositorio..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-9 pr-4 py-2 text-sm border border-gray-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
        </div>
        <label className="flex items-center gap-2 text-sm font-medium text-gray-700 cursor-pointer">
          <input
            type="checkbox"
            checked={onlyCritical}
            onChange={(e) => setOnlyCritical(e.target.checked)}
            className="rounded border-gray-300 text-red-600 focus:ring-red-500"
          />
          <AlertTriangle className="w-4 h-4 text-red-500" />
          Solo con criticos
        </label>
        <label className="flex items-center gap-2 text-sm font-medium text-gray-700 cursor-pointer">
          <input
            type="checkbox"
            checked={onlyAllowed}
            onChange={(e) => setOnlyAllowed(e.target.checked)}
            className="rounded border-gray-300 text-indigo-600 focus:ring-indigo-500"
          />
          Solo permitidos
        </label>
      </div>

      {/* Table */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 overflow-hidden">
        {isLoading ? (
          <div className="flex items-center justify-center h-48">
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-indigo-600" />
          </div>
        ) : !filtered || filtered.length === 0 ? (
          <p className="text-center text-gray-400 py-16 text-sm">
            No se encontraron repositorios
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-gray-50 text-left border-b border-gray-100">
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Repositorio
                  </th>
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Ultimo scan
                  </th>
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Hallazgos
                  </th>
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Permitido
                  </th>
                  <th className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide">
                    Accion
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {filtered.map((repo) => (
                  <tr
                    key={repo.id}
                    className="hover:bg-gray-50 transition-colors cursor-pointer"
                    onClick={() => navigate(`/repositories/${repo.id}`)}
                  >
                    <td className="px-6 py-4">
                      <p className="font-medium text-gray-900">{repo.name}</p>
                      <p className="text-xs text-gray-400">{repo.full_name}</p>
                    </td>
                    <td className="px-6 py-4 text-gray-500">
                      {repo.last_scan_at
                        ? format(parseISO(repo.last_scan_at), 'dd MMM yyyy HH:mm', { locale: es })
                        : 'Nunca'}
                    </td>
                    <td className="px-6 py-4">
                      <div className="flex flex-wrap gap-1">
                        {SEVERITIES.map((sev) => (
                          <span
                            key={sev}
                            className={clsx(
                              'text-xs px-1.5 py-0.5 rounded font-mono',
                              sev === 'critical' && 'bg-red-100 text-red-700',
                              sev === 'high' && 'bg-orange-100 text-orange-700',
                              sev === 'medium' && 'bg-yellow-100 text-yellow-700',
                              sev === 'low' && 'bg-blue-100 text-blue-700',
                              sev === 'info' && 'bg-gray-100 text-gray-500'
                            )}
                          >
                            {sev[0].toUpperCase()}: 0
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      <span
                        className={clsx(
                          'inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium',
                          repo.is_allowed
                            ? 'bg-green-100 text-green-700'
                            : 'bg-red-100 text-red-700'
                        )}
                      >
                        {repo.is_allowed ? 'Si' : 'No'}
                      </span>
                    </td>
                    <td className="px-6 py-4" onClick={(e) => e.stopPropagation()}>
                      <button
                        onClick={(e) => handleScan(e, repo.id)}
                        disabled={scanningId === repo.id}
                        className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-indigo-600 text-white rounded-lg hover:bg-indigo-700 disabled:opacity-60 disabled:cursor-not-allowed transition-colors"
                      >
                        {scanningId === repo.id ? (
                          <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Play className="w-3.5 h-3.5" />
                        )}
                        Iniciar Scan
                      </button>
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
