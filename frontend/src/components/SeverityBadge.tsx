import clsx from 'clsx'
import type { Severity } from '../types'

interface SeverityBadgeProps {
  severity: Severity
  size?: 'sm' | 'md' | 'lg'
}

const colorMap: Record<Severity, string> = {
  critical: 'bg-red-100 text-red-800 border border-red-200',
  high: 'bg-orange-100 text-orange-800 border border-orange-200',
  medium: 'bg-yellow-100 text-yellow-800 border border-yellow-200',
  low: 'bg-blue-100 text-blue-800 border border-blue-200',
  info: 'bg-gray-100 text-gray-600 border border-gray-200',
}

const sizeMap = {
  sm: 'text-xs px-1.5 py-0.5',
  md: 'text-sm px-2.5 py-0.5',
  lg: 'text-base px-3 py-1',
}

const labelMap: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
}

export default function SeverityBadge({ severity, size = 'md' }: SeverityBadgeProps) {
  return (
    <span
      className={clsx(
        'inline-flex items-center font-semibold rounded-full uppercase tracking-wide',
        colorMap[severity],
        sizeMap[size]
      )}
    >
      {labelMap[severity]}
    </span>
  )
}
