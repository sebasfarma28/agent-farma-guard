import { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer, Legend } from 'recharts'
import {
  ArrowLeft,
  Play,
  RefreshCw,
  ExternalLink,
  CheckCircle,
  XCircle,
  Clock,
  Loader,
} from 'lucide-react'
import { format, parseISO } from 'date-fns'
import { es } from 'date-fns/locale'
import StatusBadge from '../components/StatusBadge'
import { repositoriesApi } from '../services/api'
import type { ScanStatus } from '../types'
import clsx from 'clsx'

const PIE_COLORS: Record<string, string> = {
  critical: '#dc2626',
  high: '#f97316',
  medium: '#eab308',
  low: '#3b82f6',
  info: '#9ca3af',
}

const SCAN_TYPE_OPTIONS = ['FULL', 'SAST_ONLY', 'SECRETS_ONLY', 'DEPS_ONLY', 'DAST_ONLY']

const ScanStatusIcon = ({ status }: { status: ScanStatus }) => {
  if (status === 'completed') return <CheckCircle className="w-4 h-4 text-green-500" />
  if (status === 'failed') return <XCircle className="w-4 h-4 text-red-500" />
  if (status === 'running') return <Loader className="w-4 h-4 text-indigo-500 animate-spin" />
  if (status === 'pending') return <Clock className="w-4 h-4 text-yellow-500" />
  return <XCircle className="w-4 h-4 text-gray-400" />
}

export default function RepositoryDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [selectedScanType, setSelectedScanType] = useState('FULL')
  const [scanning, setScanning] = useState(false)

  const repoId = Number(id)

  const { data: repo, isLoading: repoLoading } = useQuery({
    queryKey: ['repository', repoId],
    queryFn: () => repositoriesApi.getById(repoId),
    enabled: !!repoId,
    staleTime: 30_000,
  })

  const { data: scans } = useQuery({
    queryKey: ['repository-scans', repoId],
    queryFn: () => repositoriesApi.getScans(repoId),
    enabled: !!repoId,
    staleTime: 30_000,
  })

  const { data: prs } = useQuery({
    queryKey: ['repository-prs', repoId],
    queryFn: () => repositoriesApi.getPullRequests(repoId),
    enabled: !!repoId,
    staleTime: 30_000,
  })

  const triggerScan = useMutation({
    mutationFn: () => repositoriesApi.triggerScan(repoId, selectedScanType),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['repository-scans', repoId] })
      setScanning(false)
    },
    onError: () => setScanning(false),
  })

  const handleScan = () => {
    setScanning(true)
    triggerScan.mutate()
  }

  const latestScan = scans?.[0]
  const pieData = latestScan
    ? Object.entries(latestScan.findings_count).map(([name, value]) => ({ name, value }))
    : []

  if (repoLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-indigo-600" />
      </div>
    )
  }

  if (!repo) {
    return (
      <div className="text-center py-16 text-gray-400">Repositorio no encontrado</div>
    )
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start gap-4">
        <button
          onClick={() => navigate('/repositories')}
          className="mt-1 p-1 rounded-lg hover:bg-gray-100 text-gray-500 transition-colors"
        >
          <ArrowLeft className="w-5 h-5" />
        </button>
        <div className="flex-1 min-w-0">
          <h1 className="text-2xl font-bold text-gray-900 truncate">{repo.name}</h1>
          <p className="text-sm text-gray-400 mt-0.5">{repo.full_name}</p>
          <div className="flex flex-wrap gap-2 mt-2">
            {repo.languages.map((lang) => (
              <span
                key={lang}
                className="text-xs px-2 py-0.5 bg-indigo-50 text-indigo-700 rounded-full font-medium"
              >
                {lang}
              </span>
            ))}
            <span
              className={clsx(
                'text-xs px-2 py-0.5 rounded-full font-medium',
                repo.is_allowed ? 'bg-green-100 text-green-700' : 'bg-red-100 text-red-700'
              )}
            >
              {repo.is_allowed ? 'Permitido' : 'No permitido'}
            </span>
          </div>
        </div>
        {/* Scan trigger */}
        <div className="flex items-center gap-2">
          <select
            value={selectedScanType}
            onChange={(e) => setSelectedScanType(e.target.value)}
            className="text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
          >
            {SCAN_TYPE_OPTIONS.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <button
            onClick={handleScan}
            disabled={scanning}
            className="flex items-center gap-2 px-4 py-2 bg-indigo-600 text-white text-sm font-medium rounded-lg hover:bg-indigo-700 disabled:opacity-60 transition-colors"
          >
            {scanning ? (
              <RefreshCw className="w-4 h-4 animate-spin" />
            ) : (
              <Play className="w-4 h-4" />
            )}
            Iniciar Scan
          </button>
        </div>
      </div>

      {/* Charts and info */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* PieChart */}
        <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
          <h2 className="text-base font-semibold text-gray-800 mb-4">
            Distribucion de hallazgos
          </h2>
          {pieData.length === 0 ? (
            <p className="text-sm text-gray-400 text-center py-12">
              Sin datos de scan disponibles
            </p>
          ) : (
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie
                  data={pieData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={100}
                  label={({ name, percent }) =>
                    `${name} ${(percent * 100).toFixed(0)}%`
                  }
                >
                  {pieData.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={PIE_COLORS[entry.name] || '#9ca3af'}
                    />
                  ))}
                </Pie>
                <Tooltip />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        {/* Timeline scans */}
        <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
          <h2 className="text-base font-semibold text-gray-800 mb-4">Historial de scans</h2>
          {!scans || scans.length === 0 ? (
            <p className="text-sm text-gray-400 text-center py-12">Sin scans previos</p>
          ) : (
            <ul className="space-y-3">
              {scans.map((scan) => (
                <li key={scan.id} className="flex items-start gap-3 p-3 bg-gray-50 rounded-lg">
                  <ScanStatusIcon status={scan.status} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <StatusBadge status={scan.status} size="sm" />
                      <span className="text-xs text-gray-500 font-mono">{scan.scan_type}</span>
                    </div>
                    <p className="text-xs text-gray-400 mt-1">
                      {format(parseISO(scan.started_at), 'dd MMM yyyy HH:mm', { locale: es })}
                      {scan.branch && ` — ${scan.branch}`}
                    </p>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Open PRs for this repo */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100">
        <div className="px-6 py-4 border-b border-gray-100">
          <h2 className="text-base font-semibold text-gray-800">PRs abiertos</h2>
        </div>
        {!prs || prs.length === 0 ? (
          <p className="text-sm text-gray-400 text-center py-10">Sin PRs abiertos</p>
        ) : (
          <ul className="divide-y divide-gray-100">
            {prs.map((pr) => (
              <li key={pr.id} className="flex items-center justify-between px-6 py-4 gap-4">
                <div className="min-w-0">
                  <p className="font-medium text-gray-900 text-sm truncate">{pr.title}</p>
                  <p className="text-xs text-gray-400 mt-0.5">
                    PR #{pr.github_pr_number} &middot;{' '}
                    {format(parseISO(pr.created_at), 'dd MMM yyyy', { locale: es })}
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <span
                    className={clsx(
                      'text-xs px-2 py-0.5 rounded-full font-medium',
                      pr.retest_passed === true && 'bg-green-100 text-green-700',
                      pr.retest_passed === false && 'bg-red-100 text-red-700',
                      pr.retest_passed === null && 'bg-gray-100 text-gray-500'
                    )}
                  >
                    {pr.retest_passed === true
                      ? 'Retest OK'
                      : pr.retest_passed === false
                      ? 'Retest failed'
                      : 'Pendiente'}
                  </span>
                  <a
                    href={pr.github_pr_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-indigo-600 hover:text-indigo-800"
                  >
                    <ExternalLink className="w-4 h-4" />
                  </a>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
