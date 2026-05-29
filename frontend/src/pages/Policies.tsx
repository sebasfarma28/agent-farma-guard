import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus, Edit2, CheckCircle } from 'lucide-react'
import { policiesApi } from '../services/api'
import type { Policy, Severity } from '../types'
import clsx from 'clsx'

const SEVERITY_OPTIONS: { value: Severity; label: string }[] = [
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
]

const emptyForm: Omit<Policy, 'id'> = {
  name: '',
  description: '',
  is_active: true,
  auto_approve_severities: ['low'],
  require_human_approval_for: ['critical', 'high'],
  max_files_per_pr: 5,
  notify_on_severity: ['critical', 'high', 'medium'],
  scan_schedule_cron: '',
}

export default function Policies() {
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState<Policy | null>(null)
  const [creating, setCreating] = useState(false)
  const [form, setForm] = useState<Omit<Policy, 'id'>>(emptyForm)
  const [saved, setSaved] = useState(false)

  const { data: policies, isLoading } = useQuery({
    queryKey: ['policies'],
    queryFn: () => policiesApi.getAll(),
    staleTime: 30_000,
  })

  const createMutation = useMutation({
    mutationFn: (data: Omit<Policy, 'id'>) => policiesApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policies'] })
      setCreating(false)
      setForm(emptyForm)
      setSaved(true)
      setTimeout(() => setSaved(false), 3000)
    },
  })

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: number; data: Partial<Policy> }) =>
      policiesApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['policies'] })
      setEditing(null)
      setSaved(true)
      setTimeout(() => setSaved(false), 3000)
    },
  })

  const handleEditClick = (policy: Policy) => {
    setEditing(policy)
    setForm({
      name: policy.name,
      description: policy.description,
      is_active: policy.is_active,
      auto_approve_severities: policy.auto_approve_severities,
      require_human_approval_for: policy.require_human_approval_for,
      max_files_per_pr: policy.max_files_per_pr,
      notify_on_severity: policy.notify_on_severity,
      scan_schedule_cron: policy.scan_schedule_cron ?? '',
    })
    setCreating(false)
  }

  const handleSubmit = () => {
    if (editing) {
      updateMutation.mutate({ id: editing.id, data: form })
    } else {
      createMutation.mutate(form)
    }
  }

  const toggleSeverityIn = (
    field: 'auto_approve_severities' | 'require_human_approval_for' | 'notify_on_severity',
    sev: Severity
  ) => {
    setForm((prev) => ({
      ...prev,
      [field]: prev[field].includes(sev)
        ? prev[field].filter((s) => s !== sev)
        : [...prev[field], sev],
    }))
  }

  const isFormOpen = creating || !!editing

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Politicas</h1>
          <p className="text-sm text-gray-500 mt-1">Gestiona las politicas de remediacion y escaneo</p>
        </div>
        {!isFormOpen && (
          <button
            onClick={() => { setCreating(true); setEditing(null); setForm(emptyForm) }}
            className="flex items-center gap-2 px-4 py-2 bg-indigo-600 text-white text-sm font-medium rounded-lg hover:bg-indigo-700 transition-colors"
          >
            <Plus className="w-4 h-4" />
            Nueva politica
          </button>
        )}
      </div>

      {/* Form */}
      {isFormOpen && (
        <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6 space-y-5">
          <h2 className="text-base font-semibold text-gray-800">
            {editing ? 'Editar politica' : 'Nueva politica'}
          </h2>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-1">
                Nombre
              </label>
              <input
                type="text"
                value={form.name}
                onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
                className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-1">
                Max archivos por PR
              </label>
              <input
                type="number"
                min={1}
                max={50}
                value={form.max_files_per_pr}
                onChange={(e) =>
                  setForm((p) => ({ ...p, max_files_per_pr: Number(e.target.value) }))
                }
                className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-1">
              Descripcion
            </label>
            <textarea
              value={form.description}
              onChange={(e) => setForm((p) => ({ ...p, description: e.target.value }))}
              rows={2}
              className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>

          {/* Auto-approve */}
          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-2">
              Auto-aprobar severidades
            </label>
            <div className="flex flex-wrap gap-2">
              {SEVERITY_OPTIONS.filter((s) =>
                ['low', 'medium'].includes(s.value)
              ).map(({ value, label }) => (
                <label key={value} className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.auto_approve_severities.includes(value)}
                    onChange={() => toggleSeverityIn('auto_approve_severities', value)}
                    className="rounded border-gray-300"
                  />
                  <span className="text-sm text-gray-700">{label}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Require human approval */}
          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-2">
              Requerir aprobacion humana para
            </label>
            <div className="flex flex-wrap gap-2">
              {SEVERITY_OPTIONS.filter((s) =>
                ['critical', 'high'].includes(s.value)
              ).map(({ value, label }) => (
                <label key={value} className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.require_human_approval_for.includes(value)}
                    onChange={() => toggleSeverityIn('require_human_approval_for', value)}
                    className="rounded border-gray-300"
                  />
                  <span className="text-sm text-gray-700">{label}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Notify on */}
          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-2">
              Notificar en severidades
            </label>
            <div className="flex flex-wrap gap-2">
              {SEVERITY_OPTIONS.map(({ value, label }) => (
                <label key={value} className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.notify_on_severity.includes(value)}
                    onChange={() => toggleSeverityIn('notify_on_severity', value)}
                    className="rounded border-gray-300"
                  />
                  <span className="text-sm text-gray-700">{label}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Cron */}
          <div>
            <label className="block text-xs font-medium text-gray-500 uppercase tracking-wide mb-1">
              Cron de escaneo (opcional)
            </label>
            <input
              type="text"
              value={form.scan_schedule_cron ?? ''}
              onChange={(e) => setForm((p) => ({ ...p, scan_schedule_cron: e.target.value }))}
              placeholder="0 2 * * * (todos los dias a las 2am)"
              className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2 font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>

          {/* Active toggle */}
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setForm((p) => ({ ...p, is_active: !p.is_active }))}
              className={clsx(
                'relative inline-flex h-6 w-11 items-center rounded-full transition-colors',
                form.is_active ? 'bg-indigo-600' : 'bg-gray-200'
              )}
            >
              <span
                className={clsx(
                  'inline-block h-4 w-4 transform rounded-full bg-white transition-transform',
                  form.is_active ? 'translate-x-6' : 'translate-x-1'
                )}
              />
            </button>
            <span className="text-sm text-gray-700">
              {form.is_active ? 'Activa' : 'Inactiva'}
            </span>
          </div>

          <div className="flex items-center gap-3 pt-2 border-t border-gray-100">
            <button
              onClick={handleSubmit}
              disabled={createMutation.isPending || updateMutation.isPending || !form.name}
              className="px-5 py-2.5 bg-indigo-600 text-white text-sm font-medium rounded-lg hover:bg-indigo-700 disabled:opacity-60 transition-colors"
            >
              {createMutation.isPending || updateMutation.isPending
                ? 'Guardando...'
                : editing
                ? 'Actualizar'
                : 'Crear politica'}
            </button>
            <button
              onClick={() => { setEditing(null); setCreating(false) }}
              className="px-4 py-2.5 text-sm font-medium text-gray-600 hover:text-gray-800 transition-colors"
            >
              Cancelar
            </button>
            {saved && (
              <div className="flex items-center gap-1.5 text-green-600 text-sm font-medium">
                <CheckCircle className="w-4 h-4" />
                Guardado
              </div>
            )}
          </div>
        </div>
      )}

      {/* Policies list */}
      <div className="space-y-3">
        {isLoading ? (
          <div className="flex items-center justify-center h-32">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-indigo-600" />
          </div>
        ) : !policies || policies.length === 0 ? (
          <div className="bg-white rounded-xl border border-gray-100 py-12 text-center text-gray-400 text-sm">
            No hay politicas configuradas
          </div>
        ) : (
          policies.map((policy) => (
            <div
              key={policy.id}
              className="bg-white rounded-xl shadow-sm border border-gray-100 p-5 flex items-start justify-between gap-4"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2 mb-1">
                  <h3 className="font-semibold text-gray-900 truncate">{policy.name}</h3>
                  <span
                    className={clsx(
                      'text-xs px-2 py-0.5 rounded-full font-medium',
                      policy.is_active
                        ? 'bg-green-100 text-green-700'
                        : 'bg-gray-100 text-gray-500'
                    )}
                  >
                    {policy.is_active ? 'Activa' : 'Inactiva'}
                  </span>
                </div>
                <p className="text-sm text-gray-500 truncate">{policy.description}</p>
                <div className="mt-2 flex flex-wrap gap-2 text-xs text-gray-400">
                  <span>Max {policy.max_files_per_pr} archivos/PR</span>
                  {policy.scan_schedule_cron && (
                    <span className="font-mono">{policy.scan_schedule_cron}</span>
                  )}
                </div>
              </div>
              <button
                onClick={() => handleEditClick(policy)}
                className="flex-shrink-0 p-2 rounded-lg hover:bg-gray-100 text-gray-500 transition-colors"
              >
                <Edit2 className="w-4 h-4" />
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
