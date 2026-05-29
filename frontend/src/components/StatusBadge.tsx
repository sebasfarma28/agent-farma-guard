import clsx from 'clsx'
import type { FindingStatus, ScanStatus } from '../types'

type StatusType = FindingStatus | ScanStatus

interface StatusBadgeProps {
  status: StatusType
  size?: 'sm' | 'md'
}

const colorMap: Record<StatusType, string> = {
  // FindingStatus
  open: 'bg-red-100 text-red-700 border border-red-200',
  in_remediation: 'bg-blue-100 text-blue-700 border border-blue-200',
  remediated: 'bg-green-100 text-green-700 border border-green-200',
  false_positive: 'bg-gray-100 text-gray-600 border border-gray-200',
  accepted_risk: 'bg-purple-100 text-purple-700 border border-purple-200',
  closed: 'bg-slate-100 text-slate-600 border border-slate-200',
  // ScanStatus
  pending: 'bg-yellow-100 text-yellow-700 border border-yellow-200',
  running: 'bg-indigo-100 text-indigo-700 border border-indigo-200',
  completed: 'bg-green-100 text-green-700 border border-green-200',
  failed: 'bg-red-100 text-red-700 border border-red-200',
  cancelled: 'bg-gray-100 text-gray-500 border border-gray-200',
}

const labelMap: Record<StatusType, string> = {
  open: 'Abierto',
  in_remediation: 'En remediacion',
  remediated: 'Remediado',
  false_positive: 'Falso positivo',
  accepted_risk: 'Riesgo aceptado',
  closed: 'Cerrado',
  pending: 'Pendiente',
  running: 'Ejecutando',
  completed: 'Completado',
  failed: 'Fallido',
  cancelled: 'Cancelado',
}

const sizeMap = {
  sm: 'text-xs px-1.5 py-0.5',
  md: 'text-sm px-2.5 py-0.5',
}

export default function StatusBadge({ status, size = 'md' }: StatusBadgeProps) {
  return (
    <span
      className={clsx(
        'inline-flex items-center font-medium rounded-full',
        colorMap[status] || 'bg-gray-100 text-gray-600',
        sizeMap[size]
      )}
    >
      {labelMap[status] || status}
    </span>
  )
}
