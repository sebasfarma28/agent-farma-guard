import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { findingsApi } from '../services/api'
import type { FindingStatus } from '../types'

interface FindingFilters {
  severity?: string
  status?: string
  repo_id?: number
  category?: string
  page?: number
  per_page?: number
  date_from?: string
  date_to?: string
}

export function useFindings(filters?: FindingFilters) {
  return useQuery({
    queryKey: ['findings', filters],
    queryFn: () => findingsApi.getAll(filters),
    staleTime: 30_000,
  })
}

export function useFinding(id: number | undefined) {
  return useQuery({
    queryKey: ['finding', id],
    queryFn: () => findingsApi.getById(id!),
    enabled: !!id,
    staleTime: 30_000,
  })
}

export function useUpdateFindingStatus() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: ({
      id,
      status,
      reason,
    }: {
      id: number
      status: FindingStatus
      reason?: string
    }) => findingsApi.updateStatus(id, status, reason),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['findings'] })
    },
  })
}

export function useApproveRemediation() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: (id: number) => findingsApi.approveRemediation(id),
    onSuccess: (_data, id) => {
      queryClient.invalidateQueries({ queryKey: ['findings'] })
      queryClient.invalidateQueries({ queryKey: ['finding', id] })
    },
  })
}
