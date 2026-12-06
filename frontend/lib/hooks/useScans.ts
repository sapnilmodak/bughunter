import { useEffect, useMemo } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { scansApi } from '@/lib/api/scans';
import { useScanStore } from '@/lib/store/scanStore';
import { CreateScanRequest } from '@/types';

export function useScans() {
  const queryClient = useQueryClient();
  const { filters, pagination, setScans, setPagination } = useScanStore();

  const statusParam =
    filters.status && filters.status.length > 0 ? filters.status.join(',') : undefined;

  const {
    data,
    isLoading,
    isFetching,
    isError,
    error,
    refetch,
  } = useQuery({
    queryKey: ['scans', filters, pagination],
    queryFn: () =>
      scansApi.list({
        status: statusParam,
        q: filters.search?.trim() || undefined,
        created_after: filters.date_from
          ? new Date(`${filters.date_from}T00:00:00.000Z`).getTime() / 1000
          : undefined,
        created_before: filters.date_to
          ? new Date(`${filters.date_to}T23:59:59.999Z`).getTime() / 1000
          : undefined,
        limit: pagination.limit,
        offset: pagination.offset,
      }),
    // Fast refresh when this page has running scans; slower background poll so
    // list updates when returning from another page or if WebSocket misses events.
    refetchInterval: (query) => {
      const items = query.state.data?.items;
      const hasRunningHere = items?.some((scan) => scan.status === 'running');
      return hasRunningHere ? 4000 : 15000;
    },
    refetchOnWindowFocus: true,
    refetchOnReconnect: true,
    retry: 2,
  });

  const scans = useMemo(() => data?.items ?? [], [data?.items]);
  const total = data?.total ?? 0;
  const hasMore = data?.has_more ?? false;

  useEffect(() => {
    if (data) {
      setScans(scans);
      setPagination({ total });
    }
  }, [data, scans, total, setScans, setPagination]);

  const createMutation = useMutation({
    mutationFn: (data: CreateScanRequest) => scansApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => scansApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  return {
    scans,
    total,
    hasMore,
    isLoading,
    isFetching,
    isError,
    error,
    refetch,
    createScan: createMutation.mutateAsync,
    deleteScan: deleteMutation.mutateAsync,
    isCreating: createMutation.isPending,
    isDeleting: deleteMutation.isPending,
  };
}

export function useScan(id: string) {
  const queryClient = useQueryClient();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['scan', id],
    queryFn: () => scansApi.get(id),
    enabled: !!id,
  });

  const pauseMutation = useMutation({
    mutationFn: () => scansApi.pause(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scan', id] });
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const resumeMutation = useMutation({
    mutationFn: () => scansApi.resume(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scan', id] });
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const cancelMutation = useMutation({
    mutationFn: () => scansApi.cancel(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scan', id] });
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  return {
    scan: data,
    isLoading,
    error,
    refetch,
    pause: pauseMutation.mutateAsync,
    resume: resumeMutation.mutateAsync,
    cancel: cancelMutation.mutateAsync,
    isPausing: pauseMutation.isPending,
    isResuming: resumeMutation.isPending,
    isCancelling: cancelMutation.isPending,
  };
}
