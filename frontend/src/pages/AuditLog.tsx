import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, Lock, ChevronLeft, ChevronRight } from 'lucide-react'
import { format, parseISO } from 'date-fns'
import { es } from 'date-fns/locale'
import { auditApi } from '../services/api'
import clsx from 'clsx'

const PER_PAGE = 25

export default function AuditLog() {
  const [filterAgent, setFilterAgent] = useState('')
  const [filterAction, setFilterAction] = useState('')
  const [filterResult, setFilterResult] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [page, setPage] = useState(1)

  const filters = {
    agent: filterAgent || undefined,
    action: filterAction || undefined,
    result: filterResult || undefined,
    date_from: dateFrom || undefined,
    date_to: dateTo || undefined,
    page,
    per_page: PER_PAGE,
  }

  const { data, isLoading } = useQuery({
    queryKey: ['audit-logs', filters],
    queryFn: () => auditApi.getLogs(filters),
    staleTime: 30_000,
  })

  const handleExportCsv = async () => {
    try {
      const blob = await auditApi.exportCsv(filters)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `audit-log-${format(new Date(), 'yyyy-MM-dd')}.csv`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      console.error('Error exportando CSV:', err)
    }
  }

  const totalPages = data ? Math.ceil(data.total / PER_PAGE) : 1

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Audit Log</h1>
          <p className="text-sm text-gray-500 mt-1">
            Registro inmutable de todas las acciones del sistema
          </p>
        </div>
        <button
          onClick={handleExportCsv}
          className="flex items-center gap-2 px-4 py-2 bg-white border border-gray-200 text-sm font-medium text-gray-700 rounded-lg hover:bg-gray-50 transition-colors shadow-sm"
        >
          <Download className="w-4 h-4" />
          Exportar CSV
        </button>
      </div>

      {/* Read-only notice */}
      <div className="flex items-start gap-3 p-4 bg-slate-50 border border-slate-200 rounded-lg">
        <Lock className="w-4 h-4 text-slate-500 flex-shrink-0 mt-0.5" />
        <p className="text-sm text-slate-600">
          <strong>Este log es de solo lectura.</strong> Registro inmutable de todas las acciones del
          sistema. No es posible modificar ni eliminar entradas.
        </p>
      </div>

      {/* Filters */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-5">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          <input
            type="text"
            placeholder="Agente..."
            value={filterAgent}
            onChange={(e) => { setFilterAgent(e.target.value); setPage(1) }}
            className="text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
          <input
            type="text"
            placeholder="Accion..."
            value={filterAction}
            onChange={(e) => { setFilterAction(e.target.value); setPage(1) }}
            className="text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
          <select
            value={filterResult}
            onChange={(e) => { setFilterResult(e.target.value); setPage(1) }}
            className="text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
          >
            <option value="">Todos los resultados</option>
            <option value="success">Success</option>
            <option value="failure">Failure</option>
            <option value="blocked">Blocked</option>
          </select>
          <input
            type="date"
            value={dateFrom}
            onChange={(e) => { setDateFrom(e.target.value); setPage(1) }}
            className="text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
          <input
            type="date"
            value={dateTo}
            onChange={(e) => { setDateTo(e.target.value); setPage(1) }}
            className="text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
        </div>
      </div>

      {/* Table */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 overflow-hidden">
        {isLoading ? (
          <div className="flex items-center justify-center h-48">
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-indigo-600" />
          </div>
        ) : !data?.items || data.items.length === 0 ? (
          <p className="text-center text-gray-400 py-16 text-sm">Sin registros</p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-gray-50 border-b border-gray-100 text-left">
                    {[
                      'Timestamp',
                      'Agente / Usuario',
                      'Accion',
                      'Tipo recurso',
                      'ID recurso',
                      'Resultado',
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
                  {data.items.map((log) => (
                    <tr key={log.id} className="hover:bg-gray-50 transition-colors">
                      <td className="px-6 py-3 text-gray-400 font-mono text-xs whitespace-nowrap">
                        {format(parseISO(log.timestamp), 'dd MMM yyyy HH:mm:ss', { locale: es })}
                      </td>
                      <td className="px-6 py-3">
                        <p className="font-medium text-gray-800 text-xs">{log.agent_name}</p>
                        {log.user_id && (
                          <p className="text-gray-400 text-xs">user #{log.user_id}</p>
                        )}
                      </td>
                      <td className="px-6 py-3 font-mono text-xs text-gray-700">{log.action}</td>
                      <td className="px-6 py-3 text-gray-500 text-xs">{log.resource_type}</td>
                      <td className="px-6 py-3 text-gray-400 font-mono text-xs">
                        {log.resource_id ?? '—'}
                      </td>
                      <td className="px-6 py-3">
                        <span
                          className={clsx(
                            'inline-flex items-center text-xs px-2 py-0.5 rounded-full font-medium',
                            log.result === 'success' && 'bg-green-100 text-green-700',
                            log.result === 'failure' && 'bg-red-100 text-red-700',
                            log.result === 'blocked' && 'bg-orange-100 text-orange-700'
                          )}
                        >
                          {log.result}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="flex items-center justify-between px-6 py-4 border-t border-gray-100">
              <p className="text-sm text-gray-500">
                Pagina {page} de {totalPages} &mdash; {data.total} entradas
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
