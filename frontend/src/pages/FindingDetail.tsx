import { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ArrowLeft, ExternalLink, CheckCircle, AlertTriangle, FileCode } from 'lucide-react'
import { format, parseISO } from 'date-fns'
import { es } from 'date-fns/locale'
import SeverityBadge from '../components/SeverityBadge'
import StatusBadge from '../components/StatusBadge'
import { useFinding, useApproveRemediation, useUpdateFindingStatus } from '../hooks/useFindings'
import { auditApi, pullRequestsApi } from '../services/api'
import type { FindingStatus } from '../types'
import clsx from 'clsx'

const STATUS_OPTIONS: FindingStatus[] = [
  'open',
  'in_remediation',
  'remediated',
  'false_positive',
  'accepted_risk',
  'closed',
]

export default function FindingDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const findingId = Number(id)

  const [statusReason, setStatusReason] = useState('')
  const [newStatus, setNewStatus] = useState<FindingStatus | ''>('')

  const { data: finding, isLoading } = useFinding(findingId)
  const approveRemediation = useApproveRemediation()
  const updateStatus = useUpdateFindingStatus()

  const { data: auditLogs } = useQuery({
    queryKey: ['finding-audit', findingId],
    queryFn: () => auditApi.getLogs({ page: 1, per_page: 20 }),
    enabled: !!findingId,
    staleTime: 30_000,
  })

  const { data: pullRequests } = useQuery({
    queryKey: ['pull-requests'],
    queryFn: () => pullRequestsApi.getAll(),
    staleTime: 30_000,
  })

  const relatedPR = pullRequests?.find((pr) => pr.id === findingId)

  const canApproveRemediation =
    finding &&
    (finding.severity === 'critical' || finding.severity === 'high') &&
    finding.status === 'open'

  const handleStatusUpdate = () => {
    if (!newStatus) return
    updateStatus.mutate({ id: findingId, status: newStatus, reason: statusReason || undefined })
    setNewStatus('')
    setStatusReason('')
  }

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-indigo-600" />
      </div>
    )
  }

  if (!finding) {
    return <div className="text-center py-16 text-gray-400">Hallazgo no encontrado</div>
  }

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Header */}
      <div className="flex items-start gap-4">
        <button
          onClick={() => navigate('/findings')}
          className="mt-1 p-1 rounded-lg hover:bg-gray-100 text-gray-500"
        >
          <ArrowLeft className="w-5 h-5" />
        </button>
        <div className="flex-1 min-w-0">
          <div className="flex flex-wrap items-center gap-3 mb-2">
            <SeverityBadge severity={finding.severity} size="lg" />
            <span className="text-xs px-2 py-0.5 bg-gray-100 text-gray-600 rounded font-mono uppercase">
              {finding.category}
            </span>
            {finding.cwe && (
              <span className="text-xs px-2 py-0.5 bg-purple-50 text-purple-700 rounded font-mono">
                {finding.cwe}
              </span>
            )}
            {finding.cvss_score !== null && (
              <span className="text-xs px-2 py-0.5 bg-orange-50 text-orange-700 rounded font-medium">
                CVSS {finding.cvss_score}
              </span>
            )}
          </div>
          <h1 className="text-xl font-bold text-gray-900">{finding.title}</h1>
        </div>
        <StatusBadge status={finding.status} />
      </div>

      {/* Description */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
        <h2 className="text-base font-semibold text-gray-800 mb-3">Descripcion</h2>
        <p className="text-sm text-gray-600 leading-relaxed whitespace-pre-wrap">
          {finding.description}
        </p>
      </div>

      {/* Evidence */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
        <h2 className="text-base font-semibold text-gray-800 mb-3 flex items-center gap-2">
          <FileCode className="w-4 h-4 text-indigo-500" />
          Evidencia
        </h2>
        <div className="mb-3">
          <span className="text-xs text-gray-500 font-medium">Archivo:</span>
          <span className="ml-2 text-sm font-mono text-gray-800">{finding.file_path}</span>
          <span className="ml-2 text-xs text-gray-400">
            lineas {finding.line_start}–{finding.line_end}
          </span>
        </div>
        {finding.code_snippet && (
          <pre className="bg-gray-950 text-green-400 text-xs font-mono p-4 rounded-lg overflow-x-auto leading-relaxed">
            {finding.code_snippet}
          </pre>
        )}
        {finding.rule_id && (
          <p className="mt-3 text-xs text-gray-400">
            Regla: <span className="font-mono">{finding.rule_id}</span>
          </p>
        )}
      </div>

      {/* Remediation */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
        <h2 className="text-base font-semibold text-gray-800 mb-4 flex items-center gap-2">
          <CheckCircle className="w-4 h-4 text-green-500" />
          Remediacion
        </h2>

        <div className="flex items-center gap-3 mb-4">
          <span className="text-sm text-gray-600">Estado actual:</span>
          <StatusBadge status={finding.status} />
        </div>

        {canApproveRemediation && (
          <div className="p-4 bg-amber-50 border border-amber-200 rounded-lg mb-4">
            <div className="flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-600 flex-shrink-0 mt-0.5" />
              <div>
                <p className="text-sm font-medium text-amber-800">Remediacion pendiente de aprobacion</p>
                <p className="text-sm text-amber-700 mt-1">
                  Este hallazgo requiere aprobacion humana para iniciar la remediacion automatica.
                </p>
                <button
                  onClick={() => approveRemediation.mutate(findingId)}
                  disabled={approveRemediation.isPending}
                  className="mt-3 px-4 py-2 bg-amber-600 text-white text-sm font-medium rounded-lg hover:bg-amber-700 disabled:opacity-60 transition-colors"
                >
                  {approveRemediation.isPending ? 'Aprobando...' : 'Aprobar remediacion'}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Update status */}
        <div className="border-t border-gray-100 pt-4">
          <p className="text-sm font-medium text-gray-700 mb-3">Actualizar estado</p>
          <div className="flex flex-col sm:flex-row gap-3">
            <select
              value={newStatus}
              onChange={(e) => setNewStatus(e.target.value as FindingStatus)}
              className="flex-1 text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            >
              <option value="">Seleccionar estado...</option>
              {STATUS_OPTIONS.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
            <input
              type="text"
              placeholder="Razon (opcional)"
              value={statusReason}
              onChange={(e) => setStatusReason(e.target.value)}
              className="flex-1 text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
            <button
              onClick={handleStatusUpdate}
              disabled={!newStatus || updateStatus.isPending}
              className="px-4 py-2 bg-indigo-600 text-white text-sm font-medium rounded-lg hover:bg-indigo-700 disabled:opacity-60 transition-colors"
            >
              Guardar
            </button>
          </div>
        </div>
      </div>

      {/* PR info */}
      {relatedPR && (
        <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
          <h2 className="text-base font-semibold text-gray-800 mb-4">Pull Request asociado</h2>
          <div className="p-4 bg-blue-50 border border-blue-200 rounded-lg mb-4">
            <p className="text-sm text-blue-800 font-medium">
              Este PR fue generado automaticamente por SecureGuard. Requiere revision y merge
              humano en GitHub.
            </p>
          </div>
          <div className="flex items-center justify-between">
            <div>
              <p className="font-medium text-gray-900">{relatedPR.title}</p>
              <p className="text-xs text-gray-400 mt-1">PR #{relatedPR.github_pr_number}</p>
            </div>
            <div className="flex items-center gap-3">
              <span
                className={clsx(
                  'text-xs px-2 py-0.5 rounded-full font-medium',
                  relatedPR.retest_passed === true && 'bg-green-100 text-green-700',
                  relatedPR.retest_passed === false && 'bg-red-100 text-red-700',
                  relatedPR.retest_passed === null && 'bg-gray-100 text-gray-500'
                )}
              >
                {relatedPR.retest_passed === true
                  ? 'Retest OK'
                  : relatedPR.retest_passed === false
                  ? 'Retest fallido'
                  : 'Retest pendiente'}
              </span>
              <a
                href={relatedPR.github_pr_url}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1.5 px-3 py-1.5 bg-gray-900 text-white text-xs font-medium rounded-lg hover:bg-gray-700 transition-colors"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                Ver en GitHub
              </a>
            </div>
          </div>
        </div>
      )}

      {/* Audit Timeline */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
        <h2 className="text-base font-semibold text-gray-800 mb-4">Timeline de acciones</h2>
        {!auditLogs?.items || auditLogs.items.length === 0 ? (
          <p className="text-sm text-gray-400 text-center py-6">Sin registros de actividad</p>
        ) : (
          <ol className="relative border-l border-gray-200 space-y-4 ml-2">
            {auditLogs.items.map((log) => (
              <li key={log.id} className="ml-4">
                <div className="absolute -left-1.5 mt-1.5 w-3 h-3 rounded-full bg-indigo-500 border-2 border-white" />
                <div className="flex items-center gap-2">
                  <span
                    className={clsx(
                      'text-xs px-1.5 py-0.5 rounded font-medium',
                      log.result === 'success' && 'bg-green-100 text-green-700',
                      log.result === 'failure' && 'bg-red-100 text-red-700',
                      log.result === 'blocked' && 'bg-orange-100 text-orange-700'
                    )}
                  >
                    {log.result}
                  </span>
                  <p className="text-sm text-gray-700 font-medium">{log.action}</p>
                </div>
                <p className="text-xs text-gray-400 mt-0.5">
                  {log.agent_name} &middot;{' '}
                  {format(parseISO(log.timestamp), 'dd MMM yyyy HH:mm:ss', { locale: es })}
                </p>
              </li>
            ))}
          </ol>
        )}
      </div>
    </div>
  )
}
