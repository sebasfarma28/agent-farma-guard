import clsx from 'clsx'
import type { ReactNode } from 'react'

interface StatsCardProps {
  title: string
  value: string | number
  subtitle?: string
  icon: ReactNode
  colorClass?: string
}

export default function StatsCard({
  title,
  value,
  subtitle,
  icon,
  colorClass = 'text-indigo-600 bg-indigo-50',
}: StatsCardProps) {
  return (
    <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6 flex items-start gap-4">
      <div className={clsx('p-3 rounded-lg flex-shrink-0', colorClass)}>{icon}</div>
      <div className="min-w-0">
        <p className="text-sm font-medium text-gray-500 truncate">{title}</p>
        <p className="mt-1 text-3xl font-bold text-gray-900">{value}</p>
        {subtitle && <p className="mt-1 text-sm text-gray-400 truncate">{subtitle}</p>}
      </div>
    </div>
  )
}
