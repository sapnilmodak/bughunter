'use client';

import { useQuery } from '@tanstack/react-query';
import { ScanStatusHero } from './ScanStatusHero';

/**
 * "What has been scanned before" strip for an upload page: loads the family's scan list and renders the status wheel + tiles.
 * Renders nothing while loading, on error, or when there is no history yet, so a first-time visitor just sees the form.
 */
export function ScanHistoryHero({ queryKey, fetcher, label = 'previous scans' }: { queryKey: string; fetcher: () => Promise<unknown>; label?: string }) {
  const { data } = useQuery({ queryKey: ['history-hero', queryKey], queryFn: fetcher, staleTime: 15_000, retry: 0 });
  const scans = Array.isArray(data) ? (data as { status?: string | null }[]) : [];
  return <ScanStatusHero scans={scans} label={label} />;
}
