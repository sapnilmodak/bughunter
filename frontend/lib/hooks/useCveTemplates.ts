import { useEffect, useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { cveTemplatesApi } from '@/lib/api/cve-templates';
import { useCveTemplatesStore } from '@/lib/store/cveTemplatesStore';

export function useCveTemplates() {
  const { filters, pagination, setItems, setPagination } = useCveTemplatesStore();

  const { data, isLoading, isFetching, isError, error, refetch } = useQuery({
    queryKey: ['cve-templates', filters, pagination.limit, pagination.offset],
    queryFn: () =>
      cveTemplatesApi.search({
        q: filters.q?.trim() || undefined,
        severity: filters.severity || undefined,
        source: filters.source || undefined,
        tier: filters.tier || undefined,
        status: filters.status || undefined,
        limit: pagination.limit,
        offset: pagination.offset,
      }),
    refetchOnWindowFocus: false,
    retry: 2,
  });

  const items = useMemo(() => data?.items ?? [], [data?.items]);
  const total = data?.total ?? 0;
  const hasMore = pagination.offset + items.length < total;

  useEffect(() => {
    if (data) {
      setItems(items);
      setPagination({ total });
    }
  }, [data, items, total, setItems, setPagination]);

  return { items, total, hasMore, isLoading, isFetching, isError, error, refetch };
}

export function useCveTemplateStats() {
  return useQuery({
    queryKey: ['cve-templates-stats'],
    queryFn: () => cveTemplatesApi.stats(),
    refetchInterval: 30000,
  });
}

export function useCveTemplateSyncRuns() {
  return useQuery({
    queryKey: ['cve-templates-sync-runs'],
    queryFn: () => cveTemplatesApi.syncRuns(),
    refetchInterval: (query) => {
      const items = query.state.data?.items;
      const hasRunning = items?.some((run) => run.status === 'running');
      return hasRunning ? 3000 : 30000;
    },
  });
}
