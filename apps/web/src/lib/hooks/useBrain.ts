import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../api/client';
import type { BrainDriftResponse, BrainExplanation, BrainStatus } from '../api/types';

export type { BrainDriftResponse, BrainExplanation, BrainStatus };

export interface UseBrainQueryOptions {
  enabled?: boolean;
  refetchInterval?: number | false;
  refetchOnWindowFocus?: boolean;
}

export function useBrainStatus(options: UseBrainQueryOptions = {}) {
  return useQuery<BrainStatus>({
    queryKey: ['brain', 'status'],
    queryFn: () => api.brain.status(),
    enabled: options.enabled ?? true,
    refetchInterval: options.refetchInterval ?? 15000,
    refetchOnWindowFocus: options.refetchOnWindowFocus ?? false,
    retry: 0,
  });
}

export function useBrainDrift(window = 100) {
  return useQuery<BrainDriftResponse>({
    queryKey: ['brain', 'drift', window],
    queryFn: () => api.brain.drift(window),
    refetchInterval: 30000,
  });
}

export function useBrainExplain(investigationId?: string) {
  return useQuery<BrainExplanation>({
    queryKey: ['brain', 'explain', investigationId],
    queryFn: () => api.brain.explain(investigationId!),
    enabled: Boolean(investigationId),
    staleTime: 60000,
  });
}

export function useBrainRetrain() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.brain.retrain(),
    onSuccess: () => {
      setTimeout(() => {
        queryClient.invalidateQueries({ queryKey: ['brain', 'status'] });
      }, 3000);
    },
  });
}
