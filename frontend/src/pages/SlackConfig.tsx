import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { CheckCircle, XCircle, Wifi, WifiOff, Send } from 'lucide-react'
import { slackApi } from '../services/api'
import type { Severity } from '../types'
import clsx from 'clsx'

const SEVERITY_OPTIONS: { value: Severity; label: string }[] = [
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
]

export default function SlackConfig() {
  const queryClient = useQueryClient()
  const [channel, setChannel] = useState('#security-alerts')
  const [severities, setSeverities] = useState<Severity[]>(['critical', 'high'])
  const [testResult, setTestResult] = useState<{ success: boolean; message: string } | null>(null)
  const [saved, setSaved] = useState(false)

  const { data: config, isLoading } = useQuery({
    queryKey: ['slack-config'],
    queryFn: () => slackApi.getConfig(),
    staleTime: 30_000,
  })

  useEffect(() => {
    if (config) {
      setChannel(config.default_channel)
      setSeverities(config.notify_on_severities)
    }
  }, [config])

  const updateMutation = useMutation({
    mutationFn: () =>
      slackApi.updateConfig({
        default_channel: channel,
        notify_on_severities: severities,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['slack-config'] })
      setSaved(true)
      setTimeout(() => setSaved(false), 3000)
    },
  })

  const testMutation = useMutation({
    mutationFn: () => slackApi.test(),
    onSuccess: (data) => setTestResult(data),
    onError: (err: Error) => setTestResult({ success: false, message: err.message }),
  })

  const toggleSeverity = (sev: Severity) => {
    setSeverities((prev) =>
      prev.includes(sev) ? prev.filter((s) => s !== sev) : [...prev, sev]
    )
  }

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-48">
        <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-indigo-600" />
      </div>
    )
  }

  return (
    <div className="space-y-6 max-w-2xl">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Configuracion de Slack</h1>
        <p className="text-sm text-gray-500 mt-1">Gestiona las notificaciones de Slack</p>
      </div>

      {/* Connection status */}
      <div
        className={clsx(
          'flex items-center gap-3 p-4 rounded-lg border',
          config?.is_connected
            ? 'bg-green-50 border-green-200'
            : 'bg-red-50 border-red-200'
        )}
      >
        {config?.is_connected ? (
          <>
            <Wifi className="w-5 h-5 text-green-600" />
            <span className="text-sm font-medium text-green-800">Conectado a Slack</span>
          </>
        ) : (
          <>
            <WifiOff className="w-5 h-5 text-red-600" />
            <span className="text-sm font-medium text-red-800">Desconectado</span>
          </>
        )}
      </div>

      {/* Config form */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6 space-y-6">
        {/* Channel */}
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">
            Canal por defecto
          </label>
          <input
            type="text"
            value={channel}
            onChange={(e) => setChannel(e.target.value)}
            placeholder="#security-alerts"
            className="w-full text-sm border border-gray-200 rounded-lg px-3 py-2.5 focus:outline-none focus:ring-2 focus:ring-indigo-500 font-mono"
          />
          <p className="mt-1 text-xs text-gray-400">
            El canal donde se enviaran las alertas de seguridad
          </p>
        </div>

        {/* Severity selection */}
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-3">
            Notificar cuando severidad sea
          </label>
          <div className="flex flex-wrap gap-3">
            {SEVERITY_OPTIONS.map(({ value, label }) => (
              <label
                key={value}
                className={clsx(
                  'flex items-center gap-2 px-3 py-2 rounded-lg border cursor-pointer transition-colors select-none',
                  severities.includes(value)
                    ? 'bg-indigo-50 border-indigo-300 text-indigo-800'
                    : 'bg-gray-50 border-gray-200 text-gray-600 hover:bg-gray-100'
                )}
              >
                <input
                  type="checkbox"
                  checked={severities.includes(value)}
                  onChange={() => toggleSeverity(value)}
                  className="rounded border-gray-300"
                />
                <span className="text-sm font-medium">{label}</span>
              </label>
            ))}
          </div>
        </div>

        {/* Actions */}
        <div className="flex items-center gap-3 pt-2 border-t border-gray-100">
          <button
            onClick={() => updateMutation.mutate()}
            disabled={updateMutation.isPending}
            className="px-5 py-2.5 bg-indigo-600 text-white text-sm font-medium rounded-lg hover:bg-indigo-700 disabled:opacity-60 transition-colors"
          >
            {updateMutation.isPending ? 'Guardando...' : 'Guardar configuracion'}
          </button>

          <button
            onClick={() => { setTestResult(null); testMutation.mutate() }}
            disabled={testMutation.isPending}
            className="flex items-center gap-2 px-4 py-2.5 bg-white border border-gray-200 text-sm font-medium text-gray-700 rounded-lg hover:bg-gray-50 disabled:opacity-60 transition-colors"
          >
            <Send className="w-4 h-4" />
            {testMutation.isPending ? 'Enviando...' : 'Probar conexion'}
          </button>

          {saved && (
            <div className="flex items-center gap-1.5 text-green-600 text-sm font-medium">
              <CheckCircle className="w-4 h-4" />
              Guardado
            </div>
          )}
        </div>

        {/* Test result */}
        {testResult && (
          <div
            className={clsx(
              'flex items-center gap-3 p-3 rounded-lg border text-sm',
              testResult.success
                ? 'bg-green-50 border-green-200 text-green-800'
                : 'bg-red-50 border-red-200 text-red-800'
            )}
          >
            {testResult.success ? (
              <CheckCircle className="w-4 h-4 flex-shrink-0" />
            ) : (
              <XCircle className="w-4 h-4 flex-shrink-0" />
            )}
            {testResult.message}
          </div>
        )}
      </div>
    </div>
  )
}
