import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Filter, ChevronLeft, ChevronRight } from 'lucide-react'
import { format, parseISO } from 'date-fns'
import { es } from 'date-fns/locale'
import SeverityBadge from '../components/SeverityBadge'
import StatusBadge from '../components/StatusBadge'
import { findingsApi, repositoriesApi } from '../services/api'
import type { Severity, FindingStatus, FindingCategory } from '../types'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const STATUSES: FindingStatus[] = [
  'open',
  'in_remediation',
  'remediated',
  'false_positive',
  'accepted_risk',
  'closed',
]
const CATEGORIES: FindingCategory[] = ['sast', 'secrets', 'dependencies', 'dast']

const PER_PAGE = 20

export default function Findings() {
  const navigate = useNavigate()
  const [selectedSeverities, setSelectedSeverities] = useState<Severity[]>([])
  const [selectedStatus, setSelectedStatus] = useState('')
  const [selectedCategory, setSelectedCategory] = useState('')
  const [selectedRepo, setSelectedRepo] = useState<number | undefined>()
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [page, setPage] = useState(1)

  const { data: repositories } = useQuery({
    queryKey: ['repositories'],
    queryFn: () => repositoriesApi.getAll(),
    staleTime: 60_000,
  })

  const filters = {
    severity: selectedSeverities.length === 1 ? selectedSeverities[0] : undefined,
    status: selectedStatus || undefined,
    category: selectedCategory || undefined,
    repo_id: selectedRepo,
    date_from: dateFrom || undefined,
    date_to: dateTo || undefined,
    page,
    per_page: PER_PAGE,
  }

  const { data, isLoading } = useQuery({
    queryKey: ['findings', filters],
    queryFn: () => findingsApi.getAll(filters),
    staleTime: 30_000,
  })

  const toggleSeverity = (sev: Severity) => {
    setSelectedSeverities((prev) =>
      prev.includes(sev) ? prev.filter((s) => s !== sev) : [...prev, sev]
    )
    setPage(1)
  }

  const activeFiltersCount = [
    selectedSeverities.length > 0,
    !!selectedStatus,
    !!selectedCategory,
    !!selectedRepo,
    !!dateFrom,
    !!dateTo,
  ].filter(Boolean).length

  const totalPages = data ? Math.ceil(data.total / PER_PAGE) : 1

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Hallazgos</h1>
        <p className="text-sm text-gray-500 mt-1">
          {data ? (
            <>
              {data.total} hallazgo{data.total !== 1 ? 's' : ''} en total
              {activeFiltersCount > 0 && (
                <span className="ml-2 text-indigo-600 font-medium">
                  ({activeFiltersCount} filtro{activeFiltersCount !== 1 ? 's' : ''} activo
                  {activeFiltersCount !== 1 ? 's' : ''})
                </span>
              )}
            </>
          ) : (
            'Cargando...'
          )}
        </p>
      </div>

      {/* Filters */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-gray-700">
          <Filter className="w-4 h-4" />
          Filtros
        </div>

        {/* Severity checkboxes */}
        <div>
          <p className="text-xs font-medium text-gray-500 uppercase tracking-wide mb-2">
            Severidad
          </p>
          <div className="flex flex-wrap gap-2">
            {SEVERITIES.map((sev) => (
              <label key={sev} className="flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedSeverities.includes(sev)}
                  onChange={() => toggleSeverity(sev)}
                  className="rounded border-gray-300"
                />
                <SeverityBadge severity={sev} size="sm" />
              </label>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* Status */}
          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-1">
              Estado
            </label>
            <select
              value={selectedStatus}
              onChange={(e) => { setSelectedStatus(e.target.value); setPage(1) }}
              className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            >
              <option value="">Todos</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>

          {/* Category */}
          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-1">
              Categoria
            </label>
            <select
              value={selectedCategory}
              onChange={(e) => { setSelectedCategory(e.target.value); setPage(1) }}
              className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            >
              <option value="">Todas</option>
              {CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {c.toUpperCase()}
                </option>
              ))}
            </select>
          </div>

          {/* Repo */}
          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-1">
              Repositorio
            </label>
            <select
              value={selectedRepo ?? ''}
              onChange={(e) => { setSelectedRepo(e.target.value ? Number(e.target.value) : undefined); setPage(1) }}
              className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            >
              <option value="">Todos</option>
              {repositories?.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </select>
          </div>

          {/* Date range */}
          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-1">
              Desde
            </label>
            <input
              type="date"
              value={dateFrom}
              onChange={(e) => { setDateFrom(e.target.value); setPage(1) }}
              className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>
        </div>

        {activeFiltersCount > 0 && (
          <button
            onClick={() => {
              setSelectedSeverities([])
              setSelectedStatus('')
              setSelectedCategory('')
              setSelectedRepo(undefined)
              setDateFrom('')
              setDateTo('')
              setPage(1)
            }}
            className="text-sm text-red-600 hover:text-red-800 font-medium"
          >
            Limpiar filtros
          </button>
        )}
      </div>

      {/* Table */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 overflow-hidden">
        {isLoading ? (
          <div className="flex items-center justify-center h-48">
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-indigo-600" />
          </div>
        ) : !data?.items || data.items.length === 0 ? (
          <p className="text-center text-gray-400 py-16 text-sm">
            No se encontraron hallazgos con los filtros aplicados
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-gray-50 border-b border-gray-100 text-left">
                    {['Severidad', 'Titulo', 'Categoria', 'Repositorio', 'Archivo', 'Estado', 'Fecha'].map(
                      (h) => (
                        <th
                          key={h}
                          className="px-6 py-3 font-semibold text-gray-500 uppercase text-xs tracking-wide whitespace-nowrap"
                        >
                          {h}
                        </th>
                      )
                    )}
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100">
                  {data.items.map((f) => (
                    <tr
                      key={f.id}
                      className="hover:bg-gray-50 cursor-pointer transition-colors"
                      onClick={() => navigate(`/findings/${f.id}`)}
                    >
                      <td className="px-6 py-3">
                        <SeverityBadge severity={f.severity} size="sm" />
                      </td>
                      <td className="px-6 py-3 max-w-xs">
                        <p className="font-medium text-gray-900 truncate">{f.title}</p>
                      </td>
                      <td className="px-6 py-3">
                        <span className="text-xs px-2 py-0.5 bg-gray-100 text-gray-600 rounded font-mono uppercase">
                          {f.category}
                        </span>
                      </td>
                      <td className="px-6 py-3 text-gray-500">#{f.repo_id}</td>
                      <td className="px-6 py-3">
                        <p className="text-gray-500 font-mono text-xs truncate max-w-[160px]">
                          {f.file_path}:{f.line_start}
                        </p>
                      </td>
                      <td className="px-6 py-3">
                        <StatusBadge status={f.status} size="sm" />
                      </td>
                      <td className="px-6 py-3 text-gray-400 whitespace-nowrap">
                        {format(parseISO(f.created_at), 'dd MMM yyyy', { locale: es })}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="flex items-center justify-between px-6 py-4 border-t border-gray-100">
              <p className="text-sm text-gray-500">
                Pagina {page} de {totalPages} &mdash; {data.total} resultados
              </p>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={page === 1}
                  className="p-1.5 rounded-lg hover:bg-gray-100 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                >
                  <ChevronLeft className="w-5 h-5" />
                </button>
                <button
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  disabled={page === totalPages}
                  className="p-1.5 rounded-lg hover:bg-gray-100 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                >
                  <ChevronRight className="w-5 h-5" />
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
