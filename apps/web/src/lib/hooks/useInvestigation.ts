import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../api/client';
import type {
  EnrichedIndicatorResult,
  FeedbackCreateRequest,
  InvestigationListParams,
  InvestigationStatus,
  UploadResponse,
} from '../api/types';

const STALE_TIME = 15_000;
const RETRY = 1;

export interface UseInvestigationsQueryOptions {
  enabled?: boolean;
  refetchInterval?: number | false;
  refetchOnWindowFocus?: boolean;
}

export function useInvestigations(
  params: InvestigationListParams = {},
  options: UseInvestigationsQueryOptions = {},
) {
  return useQuery({
    queryKey: ['investigations', params],
    queryFn: ({ signal }) => api.investigations.list(params, { signal }),
    enabled: options.enabled ?? true,
    staleTime: STALE_TIME,
    retry: RETRY,
    refetchInterval: options.refetchInterval ?? false,
    refetchOnWindowFocus: options.refetchOnWindowFocus ?? false,
  });
}

export function useInvestigation(id: string | undefined, pollWhileActive = true) {
  return useQuery({
    queryKey: ['investigation', id],
    queryFn: () => api.investigations.get(id!),
    enabled: Boolean(id),
    staleTime: 5_000,
    retry: RETRY,
    refetchOnWindowFocus: false,
    refetchInterval: (query) => {
      if (!pollWhileActive) return false;
      const st = query.state.data?.status;
      if (st === 'queued' || st === 'pending' || st === 'processing') {
        return 2500;
      }
      return false;
    },
  });
}

export function useInvestigationEvents(id: string | undefined, status: InvestigationStatus | undefined) {
  const queryClient = useQueryClient();
  const [liveStage, setLiveStage] = useState<string | null>(null);
  const [streamConnected, setStreamConnected] = useState(false);

  useEffect(() => {
    if (!id) return;
    const isActive = status === 'queued' || status === 'pending' || status === 'processing';
    if (!isActive || typeof window === 'undefined' || typeof EventSource === 'undefined') {
      return;
    }

    const source = new EventSource(api.investigations.eventsUrl(id), { withCredentials: true });
    source.onopen = () => {
      setStreamConnected(true);
    };
    source.onmessage = (event) => {
      try {
        const parsed = JSON.parse(event.data) as { status?: string; stage?: string };
        if (parsed.stage || parsed.status) {
          setLiveStage(parsed.stage || parsed.status || null);
        }
        void queryClient.invalidateQueries({ queryKey: ['investigation', id] });
        void queryClient.invalidateQueries({ queryKey: ['investigations'] });
        if (parsed.status === 'completed' || parsed.status === 'failed' || parsed.status === 'partial') {
          source.close();
          setStreamConnected(false);
        }
      } catch {
        // Ignore keepalive comments
      }
    };
    source.onerror = () => {
      setStreamConnected(false);
      source.close();
    };

    return () => {
      setStreamConnected(false);
      source.close();
    };
  }, [id, status, queryClient]);

  return { liveStage, streamConnected };
}

export function useUploadInvestigation() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (file: File) => api.investigations.upload(file),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
    },
  });
}

export function useUploadInvestigationWithCallback(
  onUploadSuccess?: (data: UploadResponse) => void,
) {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (file: File) => api.investigations.upload(file),
    onSuccess: (data: UploadResponse) => {
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      onUploadSuccess?.(data);
    },
  });
}

export function useRequeueInvestigation(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.investigations.requeue(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['investigation', id] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
    },
  });
}

export function useEnrichInvestigation(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.investigations.enrich(id),
    onSuccess: (data) => {
      if (Array.isArray(data?.results)) {
        queryClient.setQueryData<EnrichedIndicatorResult[]>(['investigation', id, 'enrich'], data.results);
      }
      void queryClient.invalidateQueries({ queryKey: ['investigation', id] });
    },
  });
}

export function useDeleteInvestigation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.investigations.remove(id),
    onSuccess: (_res, id) => {
      void queryClient.invalidateQueries({ queryKey: ['investigation', id] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
    },
  });
}

export function useInvestigationAuditLogs(
  investigationId: string | undefined,
  externalId: string | undefined,
  enabled = false,
) {
  return useQuery({
    queryKey: ['audit-logs', 'investigation', investigationId],
    queryFn: async () => {
      const res = await api.audit.list({ limit: 100 });
      const filtered = (res.items || []).filter(
        (entry) =>
          entry.resource_id === investigationId ||
          (externalId && String(entry.details?.external_id || '') === externalId),
      );
      return { items: filtered, totalFetched: res.items.length, totalTenantLogs: res.total };
    },
    enabled: Boolean(investigationId) && enabled,
    staleTime: 10_000,
    retry: RETRY,
  });
}

export function useAiAnalysis(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.investigations.aiAnalysis(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['investigation', id] });
    },
  });
}

export function useInvestigationFeedback(id: string | undefined) {
  return useQuery({
    queryKey: ['investigation', id, 'feedback'],
    queryFn: () => api.investigations.listFeedback(id!),
    enabled: Boolean(id),
    staleTime: 10_000,
  });
}

export function useSubmitFeedback(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: FeedbackCreateRequest) => api.investigations.submitFeedback(id, payload),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['investigation', id, 'feedback'] });
      void queryClient.invalidateQueries({ queryKey: ['feedback', 'tenant'] });
      void queryClient.invalidateQueries({ queryKey: ['brain', 'drift'] });
    },
  });
}

export function useHealth(enabled = true) {
  return useQuery({
    queryKey: ['health'],
    queryFn: () => api.health.ready(),
    enabled,
    staleTime: 10_000,
    refetchInterval: enabled ? 30_000 : false,
    retry: 0,
  });
}

export function useJobsStatus(enabled = true, refetchInterval: number | false = 30_000) {
  return useQuery({
    queryKey: ['jobs', 'status'],
    queryFn: () => api.jobs.status(),
    enabled,
    staleTime: STALE_TIME,
    retry: RETRY,
    refetchInterval: enabled ? refetchInterval : false,
    refetchOnWindowFocus: enabled,
  });
}

export function useTenantFeedback(
  limit = 200,
  enabled = true,
  refetchInterval: number | false = 30_000,
) {
  return useQuery({
    queryKey: ['feedback', 'tenant', limit],
    queryFn: () => api.feedback.list(limit),
    enabled,
    staleTime: STALE_TIME,
    retry: RETRY,
    refetchInterval: enabled ? refetchInterval : false,
    refetchOnWindowFocus: enabled,
  });
}

export function useConnectorsHealth(enabled = false, refetchInterval: number | false = 60_000) {
  return useQuery({
    queryKey: ['connectors', 'health'],
    queryFn: () => api.connectors.list(),
    enabled,
    staleTime: STALE_TIME,
    retry: RETRY,
    refetchInterval: enabled ? refetchInterval : false,
    refetchOnWindowFocus: enabled,
  });
}
