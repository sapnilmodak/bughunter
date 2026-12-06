'use client';

import { useFindings } from '@/lib/hooks/useFindings';
import { ConsoleHeader } from '@/components/console';
import {
  EmptyBlock,
  RelTime,
  SeverityChip,
  SeverityCounts,
  SkeletonRows,
  StatusDot,
  Tag,
  SEVERITY_ORDER,
  normSeverity,
  statusText,
} from '@/components/features/scans/TriageKit';
import { useFindingStore } from '@/lib/store/findingStore';
import { useUIStore } from '@/lib/store/uiStore';
import { findingsApi } from '@/lib/api/findings';
import { Finding, FindingSeverity, FindingStatus } from '@/types';
import { formatDate } from '@/lib/utils/formatters';
import { FileSearch, Search, ChevronLeft, ChevronRight, SearchX, X } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useCallback, useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { BulkActions } from '@/components/features/findings/workflow/BulkActions';
import { SavedFiltersTab } from '@/components/features/findings/workflow/SavedFiltersTab';
import { AssignedTab, LifecycleTab, StatusRecordsTab } from '@/components/features/findings/workflow/QueueTabs';
import { FindingRowsTable, LiveBadge, QueryError, useGate } from '@/components/features/findings/workflow/shared';
import { useFindingsLive } from '@/lib/hooks/useFindingsLive';
import { findingKey } from '@/lib/findings/workflow';

const STATUS_FILTERS: FindingStatus[] = ['open', 'in-progress', 'triaged', 'accepted-risk', 'false-positive', 'fixed', 'verified', 'retest-needed', 'revoke_recommended'];

function lifecycleDueDate(finding: Finding) {
  return finding.lifecycle?.due_date ?? finding.due_date;
}

function isOverdue(timestamp?: number | null) {
  return Boolean(timestamp && timestamp * 1000 < Date.now());
}

function proofTag(finding: Finding) {
  const status = finding.proof?.status;
  if (status === 'validated') return <Tag tone="green">Validated</Tag>;
  if (status === 'needs_analyst_review') return <Tag tone="amber">Needs review</Tag>;
  if (status) return <Tag>Informational</Tag>;
  const tier = finding.exploit_validation?.evidence?.confidence_tier;
  if (tier === 'behavioral') return <Tag tone="green">Behavioral proof</Tag>;
  if (tier === 'keyword_match') return <Tag>Keyword match</Tag>;
  return <span className="tz-muted">-</span>;
}

type TabId = 'all' | 'saved' | 'assigned' | 'status' | 'lifecycle';

const TABS: { id: TabId; label: string }[] = [
  { id: 'all', label: 'All findings' },
  { id: 'saved', label: 'Saved filters' },
  { id: 'assigned', label: 'Assigned' },
  { id: 'status', label: 'Status queue' },
  { id: 'lifecycle', label: 'Lifecycle summary' },
];

const SEARCH_LIMIT = 100;

export default function FindingsPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const { findings, isLoading, total, hasMore, error, refetch } = useFindings();
  const { filters, setFilters, bulkSelection, toggleBulkSelection, clearBulkSelection, pagination, setPagination } =
    useFindingStore();
  const addToast = useUIStore((s) => s.addToast);
  const [tab, setTab] = useState<TabId>('all');
  const [statusPick, setStatusPick] = useState('open');
  const [searchQuery, setSearchQuery] = useState('');
  const [searchTerm, setSearchTerm] = useState('');
  const [isExporting, setIsExporting] = useState(false);
  const noExport = useGate('findings:export');

  const onLiveChange = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: ['findings'] });
    queryClient.invalidateQueries({ queryKey: ['findings-workflow'] });
  }, [queryClient]);
  const live = useFindingsLive(onLiveChange);

  // The server search takes at most one severity; status filters do not apply to it.
  const singleSeverity = filters.severity?.length === 1 ? filters.severity[0] : undefined;
  const search = useQuery({
    queryKey: ['findings-workflow', 'search', searchTerm, singleSeverity],
    queryFn: () => findingsApi.search(searchTerm, { severity: singleSeverity, limit: SEARCH_LIMIT }),
    enabled: Boolean(searchTerm),
  });

  // Per-page severity breakdown for the summary strip.
  const counts = useMemo(() => {
    const acc: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) acc[normSeverity(f.severity)] += 1;
    return acc;
  }, [findings]);

  const idOf = (f: Finding) => findingKey(f);
  const allSelected = findings.length > 0 && findings.every((f) => bulkSelection.includes(idOf(f)));
  const toggleAll = () => {
    if (allSelected) clearBulkSelection();
    else findings.forEach((f) => !bulkSelection.includes(idOf(f)) && toggleBulkSelection(idOf(f)));
  };

  const changeTab = (next: TabId) => {
    clearBulkSelection();
    setTab(next);
  };

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    clearBulkSelection();
    setSearchTerm(searchQuery.trim());
  };

  const toggleSeverity = (sev: FindingSeverity) => {
    const cur = filters.severity || [];
    const next = cur.includes(sev) ? cur.filter((s) => s !== sev) : [...cur, sev];
    setFilters({ ...filters, severity: next.length ? next : undefined });
    setPagination({ offset: 0 });
  };

  const toggleStatus = (st: FindingStatus) => {
    const cur = filters.status || [];
    const next = cur.includes(st) ? cur.filter((s) => s !== st) : [...cur, st];
    setFilters({ ...filters, status: next.length ? next : undefined });
    setPagination({ offset: 0 });
  };

  const hasFilter =
    (filters.severity?.length ?? 0) > 0 || (filters.status?.length ?? 0) > 0 || Boolean(filters.scan_id);
  const clearFilters = () => {
    setSearchQuery('');
    setSearchTerm('');
    setFilters({});
    setPagination({ offset: 0 });
  };

  const handleExport = async (format: 'json' | 'csv' | 'xlsx') => {
    setIsExporting(true);
    try {
      const blob = await findingsApi.export(format, { severity: singleSeverity, scan_id: filters.scan_id });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `findings_export_${Date.now()}.${format}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      addToast(
        (filters.severity?.length ?? 0) > 1 || filters.status?.length
          ? 'Exported. Status and multi-severity filters are not supported by export and were not applied.'
          : 'Findings exported.',
        'success'
      );
    } catch (err: any) {
      addToast(err?.message || 'Export failed.', 'error');
    } finally {
      setIsExporting(false);
    }
  };

  const open = (f: Finding) => router.push(`/findings/${f.scan_id}/${f.finding_index}`);
  const from = findings.length === 0 ? 0 : pagination.offset + 1;
  const to = pagination.offset + findings.length;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Findings', 'Triage']}
        title="Findings"
        icon={FileSearch}
        subtitle={`Triage, assign and track findings across all scans${
          bulkSelection.length > 0 ? ` · ${bulkSelection.length} selected` : ''
        }`}
        actions={
          <>
            <LiveBadge state={live.state} detail={live.detail} lastEventAt={live.lastEventAt} onReconnect={live.reconnect} />
            <select
              aria-label="Export findings"
              value=""
              disabled={isExporting || Boolean(noExport)}
              title={noExport || undefined}
              onChange={(e) => e.target.value && void handleExport(e.target.value as 'json' | 'csv' | 'xlsx')}
              style={{ height: 34, width: 'auto' }}
            >
              <option value="">{isExporting ? 'Exporting...' : 'Export...'}</option>
              <option value="csv">CSV</option>
              <option value="json">JSON</option>
              <option value="xlsx">Excel</option>
            </select>
          </>
        }
      />

      <div className="tz-tabs" role="tablist" aria-label="Findings views">
        {TABS.map((t) => (
          <button key={t.id} type="button" role="tab" className="tz-tab" aria-selected={tab === t.id} onClick={() => changeTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>

      <BulkActions selection={bulkSelection} onClear={clearBulkSelection} />

      {tab === 'saved' && <SavedFiltersTab selection={bulkSelection} onToggle={toggleBulkSelection} />}
      {tab === 'assigned' && <AssignedTab selection={bulkSelection} onToggle={toggleBulkSelection} />}
      {tab === 'status' && <StatusRecordsTab selection={bulkSelection} onToggle={toggleBulkSelection} initial={statusPick} />}
      {tab === 'lifecycle' && (
        <LifecycleTab
          onPickStatus={(status) => {
            // The summary counts lifecycle status, which the All findings filter matches.
            clearFilters();
            setFilters({ status: [status as FindingStatus] });
            setStatusPick(status);
            changeTab('all');
          }}
        />
      )}

      {tab === 'all' && (
        <>
      <div className="tz-strip" aria-label="Findings summary">
        <div className="tz-strip-cell">
          <div className="tz-strip-label">Total findings</div>
          <div className="tz-strip-value">{isLoading || error ? '-' : hasMore ? `${total}+` : total}</div>
          <div className="tz-strip-sub">{isLoading || error ? '' : `${findings.length} on this page`}</div>
        </div>
        {SEVERITY_ORDER.slice(0, 4).map((s) => (
          <div key={s} className="tz-strip-cell" data-sev={s}>
            <div className="tz-strip-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ width: 8, height: 8, borderRadius: 2, background: 'var(--sev)' }} />
              <span style={{ textTransform: 'capitalize' }}>{s}</span>
            </div>
            <div className="tz-strip-value">{isLoading || error ? '-' : counts[s]}</div>
            <div className="tz-strip-sub">On this page</div>
          </div>
        ))}
        <div className="tz-strip-cell" data-sev="info">
          <div className="tz-strip-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ width: 8, height: 8, borderRadius: 2, background: 'var(--sev)' }} />
            Info
          </div>
          <div className="tz-strip-value">{isLoading || error ? '-' : counts.info}</div>
          <div className="tz-strip-sub">On this page</div>
        </div>
      </div>
      <section className="tz-card" aria-label="Findings">
        <form onSubmit={handleSearch} className="tz-toolbar">
          <div className="tz-search">
            <Search aria-hidden />
            <input
              type="text"
              placeholder="Search endpoint, vulnerability, parameter or payload..."
              aria-label="Search findings"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>
          <button type="submit" className="tz-btn">
            Search
          </button>
          <div className="tz-group" role="group" aria-label="Filter by severity">
            <span className="tz-group-label">Severity</span>
            {SEVERITY_ORDER.map((s) => (
              <button
                key={s}
                type="button"
                className="tz-chip"
                data-sev={s}
                aria-pressed={Boolean(filters.severity?.includes(s))}
                onClick={() => toggleSeverity(s)}
              >
                <span className="tz-dot" />
                {s}
              </button>
            ))}
          </div>
          <div className="tz-group" role="group" aria-label="Filter by status">
            <span className="tz-group-label">Status</span>
            {STATUS_FILTERS.map((st) => (
              <button
                key={st}
                type="button"
                className="tz-chip"
                data-st={st}
                aria-pressed={Boolean(filters.status?.includes(st))}
                onClick={() => toggleStatus(st)}
              >
                <span className="tz-dot" />
                {statusText(st)}
              </button>
            ))}
          </div>
          {hasFilter && (
            <button type="button" className="tz-btn" onClick={clearFilters} style={{ height: 28 }}>
              <X /> Clear filters
            </button>
          )}
        </form>

        {searchTerm ? (
          <>
            <div className="tz-toolbar">
              <span className="tz-muted" style={{ fontSize: 12.5 }}>
                {search.data
                  ? `${search.data.total_results} match(es) for "${search.data.query}"${
                      search.data.total_results > search.data.results.length ? `, showing the top ${search.data.results.length}` : ''
                    }.`
                  : search.isLoading
                    ? 'Searching...'
                    : ''}{' '}
                {singleSeverity ? `Severity: ${singleSeverity}.` : (filters.severity?.length ?? 0) > 1 ? 'Search accepts one severity; none applied.' : ''}{' '}
                {filters.status?.length ? 'Status filters do not apply to search.' : ''}
              </span>
              <button type="button" className="tz-btn" onClick={() => { setSearchTerm(''); setSearchQuery(''); clearBulkSelection(); }}>
                <X /> Close search
              </button>
            </div>
            {search.isError ? (
              <QueryError title="Search failed" error={search.error} onRetry={() => void search.refetch()} />
            ) : !search.isLoading && !search.data?.results.length ? (
              <EmptyBlock icon={SearchX} title="No findings match this search" />
            ) : (
              <FindingRowsTable
                rows={search.data?.results || []}
                isLoading={search.isLoading}
                selection={bulkSelection}
                onToggle={toggleBulkSelection}
                extra={{ header: 'Matched', cell: (r) => <span className="tz-muted">{(r.matched_fields || []).join(', ')}</span> }}
              />
            )}
          </>
        ) : error ? (
          <QueryError title="Unable to load findings" error={error} onRetry={() => void refetch()} />
        ) : !isLoading && findings.length === 0 && pagination.offset === 0 ? (
          hasFilter ? (
            <EmptyBlock icon={SearchX} title="No findings match these filters" text="Widen the search or remove a severity or status filter.">
              <button type="button" className="tz-btn" onClick={clearFilters}>
                Clear filters
              </button>
            </EmptyBlock>
          ) : (
            <EmptyBlock
              icon={FileSearch}
              title="No findings yet"
              text="Run an authorized scan first. Findings from completed scans appear here for triage."
            >
              <Link href="/scans" className="tz-btn" data-tone="primary">
                Open scans
              </Link>
            </EmptyBlock>
          )
        ) : (
          <>
            <div className="tz-scroll">
              <table className="tz-table">
                <thead>
                  <tr>
                    <th className="tz-col-check">
                      <input type="checkbox" aria-label="Select all findings on this page" checked={allSelected} onChange={toggleAll} disabled={isLoading} />
                    </th>
                    <th>Severity</th>
                    <th>Vulnerability</th>
                    <th>Status</th>
                    <th>Proof</th>
                    <th>Owner</th>
                    <th>Due</th>
                    <th>Discovered</th>
                  </tr>
                </thead>
                {isLoading ? (
                  <SkeletonRows rows={10} cols={8} />
                ) : (
                  <tbody>
                    {findings.map((finding) => {
                      const id = idOf(finding);
                      const selected = bulkSelection.includes(id);
                      const due = lifecycleDueDate(finding);
                      const overdue = isOverdue(due);
                      const owner = finding.lifecycle?.owner || finding.owner;
                      return (
                        <tr
                          key={id}
                          className="tz-row"
                          tabIndex={0}
                          aria-selected={selected}
                          onClick={() => open(finding)}
                          onKeyDown={(e) => {
                            if (e.target !== e.currentTarget) return;
                            if (e.key === 'Enter') open(finding);
                            if (e.key === ' ') {
                              e.preventDefault();
                              toggleBulkSelection(id);
                            }
                          }}
                        >
                          <td className="tz-col-check" onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              checked={selected}
                              onChange={() => toggleBulkSelection(id)}
                              aria-label={`Select finding ${finding.vulnerability}`}
                            />
                          </td>
                          <td>
                            <SeverityChip severity={finding.severity} />
                          </td>
                          <td style={{ maxWidth: 0, width: '38%' }}>
                            <span className="tz-cell-title" title={finding.vulnerability}>
                              {finding.vulnerability}
                            </span>
                            <span className="tz-cell-sub tz-mono" title={finding.endpoint || undefined}>
                              {finding.endpoint || '-'}
                            </span>
                          </td>
                          <td>
                            <StatusDot status={finding.lifecycle?.status || finding.status} />
                          </td>
                          <td>{proofTag(finding)}</td>
                          <td>
                            {owner ? <span style={{ fontSize: 12.5 }}>{owner}</span> : <span className="tz-muted">Unassigned</span>}
                          </td>
                          <td>
                            {due ? (
                              <span
                                className="tz-time"
                                style={overdue ? { color: 'var(--red)', fontWeight: 600 } : undefined}
                                title={overdue ? 'Overdue' : undefined}
                              >
                                {formatDate(due * 1000, 'PP')}
                              </span>
                            ) : (
                              <span className="tz-muted">-</span>
                            )}
                          </td>
                          <td>
                            <RelTime value={finding.created_at} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                )}
              </table>
            </div>
            <div className="tz-foot">
              <span>
                Showing <b>{from}</b>–<b>{to}</b>
                {hasMore ? ' (more available)' : <> of <b>{total}</b> finding(s)</>}
                {findings.length > 0 && (
                  <span style={{ marginLeft: 12, display: 'inline-block', verticalAlign: 'middle' }}>
                    <SeverityCounts counts={counts} />
                  </span>
                )}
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
                    {[25, 50, 100].map((n) => (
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
        </>
      )}
    </div>
  );
}
