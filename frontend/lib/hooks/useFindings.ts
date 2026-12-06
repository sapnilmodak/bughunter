import { useEffect } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { findingsApi } from '@/lib/api/findings';
import { useFindingStore } from '@/lib/store/findingStore';
import { Finding, FindingStatus, FindingFilters } from '@/types';

export function useFindings() {
  const queryClient = useQueryClient();
  const { filters, pagination, setFindings, setPagination } = useFindingStore();

  const {
    data,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ['findings', filters, pagination],
    queryFn: () =>
      findingsApi.list({
        ...filters,
        limit: pagination.limit,
        offset: pagination.offset,
      }),
  });

  useEffect(() => {
    if (data) {
      setFindings(data.items);
      setPagination({ total: data.total });
    }
  }, [data, setFindings, setPagination]);

  const updateStatusMutation = useMutation({
    mutationFn: ({
      scanId,
      findingIndex,
      status,
    }: {
      scanId: string;
      findingIndex: number;
      status: FindingStatus;
    }) => findingsApi.updateStatus(scanId, findingIndex, status),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['findings'] });
    },
  });

  const bulkDeleteMutation = useMutation({
    mutationFn: (findingIds: string[]) => findingsApi.bulkDelete(findingIds),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['findings'] });
    },
  });

  return {
    findings: data?.items || [],
    total: data?.total || 0,
    hasMore: data?.has_more ?? false,
    isLoading,
    error,
    refetch,
    updateStatus: updateStatusMutation.mutateAsync,
    bulkDelete: bulkDeleteMutation.mutateAsync,
    isUpdating: updateStatusMutation.isPending,
    isDeleting: bulkDeleteMutation.isPending,
  };
}

export function useFinding(scanId: string, findingIndex: number) {
  const queryClient = useQueryClient();

  // `findingIndex !== undefined` doesn't reject NaN (from an unguarded
  // parseInt on a malformed URL segment upstream) or negative values —
  // NaN !== undefined is true, so the query still ran with a garbage
  // index, serializing to the literal string "NaN" in the API call.
  const hasValidFindingIndex = Number.isInteger(findingIndex) && findingIndex >= 0;

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['finding', scanId, findingIndex],
    queryFn: () => findingsApi.get(scanId, findingIndex),
    enabled: !!scanId && hasValidFindingIndex,
  });

  const verifyMutation = useMutation({
    mutationFn: ({ verified, notes }: { verified: boolean; notes?: string }) =>
      findingsApi.verify(scanId, findingIndex, verified, notes),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['finding', scanId, findingIndex] });
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      queryClient.invalidateQueries({ queryKey: ['findings-workflow'] });
    },
  });

  return {
    finding: data,
    isLoading,
    error,
    refetch,
    verify: verifyMutation.mutateAsync,
    isVerifying: verifyMutation.isPending,
  };
}

