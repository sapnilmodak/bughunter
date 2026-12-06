import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { BinaryAnalysis } from '@/types';

export function useBinaryAnalyses() {
  const queryClient = useQueryClient();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analyses'],
    queryFn: () => binaryAnalysisApi.list(),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => binaryAnalysisApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['binary-analyses'] });
    },
  });

  return {
    analyses: data?.items || [],
    total: data?.total || 0,
    isLoading,
    error,
    refetch,
    deleteAnalysis: deleteMutation.mutateAsync,
    isDeleting: deleteMutation.isPending,
  };
}

export function useBinaryAnalysis(id: string) {
  const queryClient = useQueryClient();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', id],
    queryFn: () => binaryAnalysisApi.get(id),
    enabled: !!id,
  });

  return {
    analysis: data,
    isLoading,
    error,
    refetch,
  };
}

