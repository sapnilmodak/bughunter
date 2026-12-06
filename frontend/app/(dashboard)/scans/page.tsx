'use client';

import { useScans } from '@/lib/hooks/useScans';
import { ScanFilters, ScanRow } from '@/components/features/scans';
import { EmptyBlock, SkeletonRows } from '@/components/features/scans/TriageKit';
import { ConsoleHeader, Pill } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { useScanStore } from '@/lib/store/scanStore';
import { useAuthStore } from '@/lib/store/authStore';
import { useWebSocket } from '@/lib/hooks/useWebSocket';
import {
  Plus,
  Search,
  Download,
  Trash2,
  AlertTriangle,
  RefreshCw,
  Radar,
  ChevronLeft,
  ChevronRight,
  SearchX,
  Layers,
} from 'lucide-react';
import Link from 'next/link';
import { useState, useMemo, useEffect, useRef } from 'react';
import axios from 'axios';
import { scansApi } from '@/lib/api/scans';
import type { ApiError } from '@/types';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useUIStore } from '@/lib/store/uiStore';

const EXPORT_POLL_MS = 2000;
const EXPORT_MAX_POLLS = 90;

function scansQueryErrorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as ApiError | undefined;
    if (data?.message && typeof data.message === 'string') return data.message;
    if (err.message) return err.message;
  }
  if (err instanceof Error) return err.message;
  return 'Failed to load scans.';
}

export default function ScansPage() {
  const addToast = useUIStore((s) => s.addToast);
  const { scans, isLoading, isFetching, isError, total, hasMore, error, refetch } = useScans();
  const { filters, setFilters, pagination, setPagination } = useScanStore();
  const [searchQuery, setSearchQuery] = useState(filters.search || '');
  const [selectedScans, setSelectedScans] = useState<Set<string>>(new Set());
  const [exportPollBusy, setExportPollBusy] = useState(false);
  const queryClient = useQueryClient();
  const { accessToken } = useAuthStore();
  const showBulkActions = selectedScans.size > 0;

  useEffect(() => {
    setSearchQuery(filters.search || '');
  }, [filters.search]);

  const searchDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (searchDebounceRef.current) clearTimeout(searchDebounceRef.current);
    searchDebounceRef.current = setTimeout(() => {
      const { filters: f, setFilters: sf, setPagination: sp } = useScanStore.getState();
      const q = searchQuery.trim() || undefined;
      if (q === (f.search || undefined)) return;
      sf({ ...f, search: q });
      sp({ offset: 0 });
    }, 450);
    return () => {
      if (searchDebounceRef.current) clearTimeout(searchDebounceRef.current);
    };
  }, [searchQuery]);

  const filtersKey = useMemo(() => JSON.stringify(filters), [filters]);
  useEffect(() => {
    setSelectedScans(new Set());
  }, [pagination.offset, pagination.limit, filtersKey]);

  useWebSocket({
    channel: 'dashboard',
    endpoint: '/ws/dashboard',
    token: accessToken || '',
    events: {
      progress: () => {
        queryClient.invalidateQueries({ queryKey: ['scans'], exact: false });
      },
      completed: () => {
        queryClient.invalidateQueries({ queryKey: ['scans'] });
      },
      failed: () => {
        queryClient.invalidateQueries({ queryKey: ['scans'] });
      },
    },
    autoConnect: !!accessToken,
  });

  // Multi-scan live view (/ws/multi-scan) for every running/paused scan currently on this
  // page - a more granular subscription than the per-user /ws/dashboard channel above.
  // useScans() already polls on an interval (see useScans.ts refetchInterval), which is
  // the fallback if this socket never connects.
  const liveScanIds = useMemo(
    () => scans.filter((s) => s.status === 'running' || s.status === 'paused').map((s) => s.id),
    [scans]
  );
  const multiScanEndpoint = liveScanIds.length > 0 ? `/ws/multi-scan?scan_ids=${liveScanIds.join(',')}` : '/ws/multi-scan';
  const { isConnected: multiScanConnected } = useWebSocket({
    channel: 'scans-multi',
    endpoint: multiScanEndpoint,
    token: accessToken || '',
    events: {
      progress: () => queryClient.invalidateQueries({ queryKey: ['scans'], exact: false }),
      completed: () => queryClient.invalidateQueries({ queryKey: ['scans'] }),
      failed: () => queryClient.invalidateQueries({ queryKey: ['scans'] }),
    },
    autoConnect: !!accessToken && liveScanIds.length > 0,
  });

  // Statistics: total count is server-side; per-status counts on this page only
  const stats = useMemo(() => {
    const running = scans.filter((s) => s.status === 'running');
    const completed = scans.filter((s) => s.status === 'completed').length;
    const failed = scans.filter((s) => s.status === 'failed').length;
    const paused = scans.filter((s) => s.status === 'paused').length;
    const totalFindings = scans.reduce((sum, s) => sum + (s.findings_count || 0), 0);
    const avgProgress = running.length > 0 ? running.reduce((sum, s) => sum + s.progress, 0) / running.length : 0;
    return { running: running.length, completed, failed, paused, totalFindings, avgProgress };
  }, [scans]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const { filters: f, setFilters: sf, setPagination: sp } = useScanStore.getState();
    sf({ ...f, search: searchQuery.trim() || undefined });
    sp({ offset: 0 });
  };

  const toggleSelectScan = (scanId: string) => {
    setSelectedScans((prev) => {
      const next = new Set(prev);
      if (next.has(scanId)) next.delete(scanId);
      else next.add(scanId);
      return next;
    });
  };

  const allSelected = scans.length > 0 && selectedScans.size === scans.length;
  const toggleSelectAll = () => {
    setSelectedScans(allSelected ? new Set() : new Set(scans.map((s) => s.id)));
  };

  // Bulk operations
  const bulkDeleteMutation = useMutation({
    mutationFn: (scanIds: string[]) => scansApi.bulkDelete(scanIds),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      setSelectedScans(new Set());
      const n = result?.deleted_count ?? 0;
      addToast(`Deleted ${n} scan(s).`, 'success');
      if (result?.errors?.length) {
        addToast(`Some items failed: ${result.errors.slice(0, 3).join('; ')}`, 'warning');
      }
    },
    onError: (e) => {
      addToast(e instanceof Error ? e.message : 'Bulk delete failed.', 'error');
    },
  });

  const bulkExportMutation = useMutation({
    mutationFn: ({ scanIds, format }: { scanIds: string[]; format: 'csv' | 'json' | 'xlsx' }) =>
      scansApi.bulkExport(scanIds, format),
    onSuccess: async (data, variables) => {
      setExportPollBusy(true);
      const { format } = variables;
      const filename = `scans_export_${Date.now()}.${format}`;
      try {
        for (let attempt = 0; attempt < EXPORT_MAX_POLLS; attempt += 1) {
          const status = await scansApi.getExportStatus(data.export_id);
          const st = (status.status || '').toLowerCase();
          if (st === 'completed' && status.download_url) {
            const blob = await scansApi.downloadExport(data.export_id);
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            window.URL.revokeObjectURL(url);
            document.body.removeChild(a);
            addToast('Export downloaded.', 'success');
            return;
          }
          if (st === 'failed' || st === 'error') {
            addToast(status.error || 'Export failed on the server.', 'error');
            return;
          }
          await new Promise((r) => setTimeout(r, EXPORT_POLL_MS));
        }
        addToast('Export is taking too long. Check again later or try fewer scans.', 'warning');
      } catch (e) {
        addToast(e instanceof Error ? e.message : 'Export failed.', 'error');
      } finally {
        setExportPollBusy(false);
      }
    },
    onError: (e) => {
      addToast(e instanceof Error ? e.message : 'Could not start export.', 'error');
    },
  });

  const handleBulkDelete = () => {
    if (selectedScans.size === 0) return;
    if (confirm(`Delete ${selectedScans.size} scan(s)?`)) {
      bulkDeleteMutation.mutate(Array.from(selectedScans));
    }
  };

  const handleBulkExport = (format: 'csv' | 'json' | 'xlsx') => {
    if (selectedScans.size === 0) return;
    bulkExportMutation.mutate({ scanIds: Array.from(selectedScans), format });
  };

  const exportBusy = bulkExportMutation.isPending || exportPollBusy;
  const hasActiveFilter =
    Boolean(filters.search) || (filters.status?.length ?? 0) > 0 || Boolean(filters.date_from) || Boolean(filters.date_to);
  const from = scans.length === 0 ? 0 : pagination.offset + 1;
  const to = pagination.offset + scans.length;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Scans']}
        title="Security Scans"
        icon={Radar}
        subtitle="Monitor and manage your security scanning operations."
        pills={
          <>
            {isFetching && !isLoading ? (
              <Pill tone="live" dot>
                Refreshing…
              </Pill>
            ) : undefined}
            {liveScanIds.length > 0 && (
              <Pill tone={multiScanConnected ? 'live' : 'warn'} dot>
                {multiScanConnected ? `Live (${liveScanIds.length})` : 'Polling'}
              </Pill>
            )}
          </>
        }
        actions={
          <>
            <Link href="/scans/batch" className="tz-btn">
              <Layers /> Batch scan
            </Link>
            <Link href="/scans/new">
              <NeonButton className="group">
                <Plus className="w-5 h-5 mr-2 group-hover:rotate-90 transition-transform" />
                New Scan
              </NeonButton>
            </Link>
          </>
        }
      />

      {/* Summary strip: server total plus per-status counts for the rows on this page */}
      <div className="tz-strip" aria-label="Scan summary">
        <div className="tz-strip-cell">
          <div className="tz-strip-label">Total scans</div>
          <div className="tz-strip-value">{total}</div>
          <div className="tz-strip-sub">Matching current filters</div>
        </div>
        <div className="tz-strip-cell" data-st="running">
          <div className="tz-strip-label">Running</div>
          <div className="tz-strip-value">{stats.running}</div>
          <div className="tz-strip-sub">{stats.running > 0 ? `${Math.round(stats.avgProgress)}% avg progress` : 'None on this page'}</div>
        </div>
        <div className="tz-strip-cell" data-st="completed">
          <div className="tz-strip-label">Completed</div>
          <div className="tz-strip-value">{stats.completed}</div>
          <div className="tz-strip-sub">On this page</div>
        </div>
        <div className="tz-strip-cell" data-st="failed">
          <div className="tz-strip-label">Failed</div>
          <div className="tz-strip-value" style={stats.failed > 0 ? { color: 'var(--red)' } : undefined}>
            {stats.failed}
          </div>
          <div className="tz-strip-sub">On this page</div>
        </div>
        <div className="tz-strip-cell" data-st="paused">
          <div className="tz-strip-label">Paused</div>
          <div className="tz-strip-value">{stats.paused}</div>
          <div className="tz-strip-sub">On this page</div>
        </div>
        <div className="tz-strip-cell">
          <div className="tz-strip-label">Findings</div>
          <div className="tz-strip-value">{stats.totalFindings}</div>
          <div className="tz-strip-sub">Across scans on this page</div>
        </div>
      </div>
      <section className="tz-card" aria-label="Scans">
        {/* Filter bar */}
        <form onSubmit={handleSearch} className="tz-toolbar">
          <div className="tz-search">
            <Search aria-hidden />
            <input
              type="text"
              placeholder="Search scans by target or ID..."
              aria-label="Search scans"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>
          <button type="submit" className="tz-btn">
            Search
          </button>
          <ScanFilters
            filters={filters}
            onFiltersChange={(next) => {
              setFilters(next);
              setPagination({ offset: 0 });
            }}
            onReset={() => {
              setFilters({});
              setSearchQuery('');
              setPagination({ offset: 0 });
            }}
          />
        </form>

        {/* Bulk actions */}
        {showBulkActions && (
          <div className="tz-bulkbar" role="region" aria-label="Bulk actions">
            <strong>{selectedScans.size} scan(s) selected</strong>
            <button type="button" className="tz-btn" style={{ height: 26 }} onClick={toggleSelectAll}>
              {allSelected ? 'Deselect all on this page' : `Select all on this page (${scans.length})`}
            </button>
            <span className="tz-spacer" />
            {(['csv', 'json', 'xlsx'] as const).map((fmt) => (
              <button key={fmt} type="button" className="tz-btn" onClick={() => handleBulkExport(fmt)} disabled={exportBusy}>
                <Download /> Export {fmt.toUpperCase()}
              </button>
            ))}
            <button type="button" className="tz-btn" data-tone="danger" onClick={handleBulkDelete} disabled={bulkDeleteMutation.isPending}>
              <Trash2 /> Delete
            </button>
            <button type="button" className="tz-btn" onClick={() => setSelectedScans(new Set())}>
              Cancel
            </button>
          </div>
        )}

        {isError && scans.length > 0 && (
          <div className="tz-note" data-tone="red" role="alert" style={{ margin: 12, display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <AlertTriangle style={{ width: 16, height: 16, color: 'var(--red)' }} />
            <span style={{ flex: 1, minWidth: 180 }}>
              <strong>Could not refresh scan list.</strong> {scansQueryErrorMessage(error)}
            </span>
            <button type="button" className="tz-btn" onClick={() => void refetch()}>
              <RefreshCw /> Retry
            </button>
          </div>
        )}

        {isError && scans.length === 0 && !isLoading ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load scans" text={scansQueryErrorMessage(error)}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && scans.length === 0 ? (
          <EmptyBlock
            icon={hasActiveFilter ? SearchX : Radar}
            title="No scans found"
            text={
              total === 0 && !hasActiveFilter
                ? 'Authorize a target, then create your first security scan.'
                : 'No scans match the current search or filters. Try widening them.'
            }
          >
            {total === 0 && !hasActiveFilter ? (
              <Link href="/scans/new" className="tz-btn" data-tone="primary">
                <Plus /> Create your first scan
              </Link>
            ) : (
              <button
                type="button"
                className="tz-btn"
                onClick={() => {
                  setFilters({});
                  setSearchQuery('');
                  setPagination({ offset: 0 });
                }}
              >
                Clear filters
              </button>
            )}
          </EmptyBlock>
        ) : (
          <>
            <div className="tz-scroll">
              <table className="tz-table">
                <thead>
                  <tr>
                    <th className="tz-col-check">
                      <input
                        type="checkbox"
                        aria-label="Select all scans on this page"
                        checked={allSelected}
                        onChange={toggleSelectAll}
                        disabled={isLoading || scans.length === 0}
                      />
                    </th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Progress</th>
                    <th>Severity mix</th>
                    <th className="tz-num">Findings</th>
                    <th className="tz-num">Tests</th>
                    <th>Created</th>
                    <th className="tz-col-act">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                {isLoading ? (
                  <SkeletonRows rows={8} cols={9} />
                ) : (
                  <tbody>
                    {scans.map((scan) => (
                      <ScanRow
                        key={scan.id}
                        scan={scan}
                        selected={selectedScans.has(scan.id)}
                        onSelect={() => toggleSelectScan(scan.id)}
                      />
                    ))}
                  </tbody>
                )}
              </table>
            </div>
            <div className="tz-foot">
              <span>
                Showing <b>{from}</b>–<b>{to}</b> of <b>{total}</b> scan(s)
              </span>
              <span className="tz-pager">
                <label className="tz-muted" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  Rows
                  <select
                    aria-label="Rows per page"
                    value={pagination.limit}
                    onChange={(e) => setPagination({ limit: Number(e.target.value), offset: 0 })}
                    style={{ height: 28, fontSize: 12, width: 64 }}
                  >
                    {[20, 50, 100].map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
                <button
                  type="button"
                  className="tz-btn"
                  disabled={pagination.offset <= 0 || isLoading}
                  onClick={() => setPagination({ offset: Math.max(0, pagination.offset - pagination.limit) })}
                >
                  <ChevronLeft /> Previous
                </button>
                <button
                  type="button"
                  className="tz-btn"
                  disabled={!hasMore || isLoading}
                  onClick={() => setPagination({ offset: pagination.offset + pagination.limit })}
                >
                  Next <ChevronRight />
                </button>
              </span>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
