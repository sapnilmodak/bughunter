'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { formatFileSize } from '@/lib/utils/formatters';
import { Upload, FileSearch, Cpu, Trash2, BarChart3, Code } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Chips,
  EmptyBlock,
  ErrorBlock,
  RelTime,
  SearchBox,
  StatusDot,
  StripCell,
  StripSkeleton,
  TableSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

const STATUS_OPTIONS = ['all', 'running', 'pending', 'completed', 'failed', 'paused'] as const;

export default function BinaryAnalysisPage() {
  const router = useRouter();
  const qc = useQueryClient();
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [deleteErr, setDeleteErr] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [confirmingBulk, setConfirmingBulk] = useState(false);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analyses'],
    queryFn: () => binaryAnalysisApi.list(),
    refetchInterval: (query) =>
      query.state.data?.items?.some((a: any) => a.status === 'running') ? 2000 : false,
  });

  const del = useMutation({
    mutationFn: (analysisId: string) => binaryAnalysisApi.delete(analysisId),
    onSuccess: () => {
      setConfirmingId(null);
      qc.invalidateQueries({ queryKey: ['binary-analyses'] });
    },
    onError: (e) => setDeleteErr(errMsg(e, 'Could not delete this analysis.')),
  });

  const bulkDel = useMutation({
    mutationFn: (ids: string[]) => binaryAnalysisApi.bulkDelete(ids),
    onSuccess: (r) => {
      setConfirmingBulk(false);
      setSelected(new Set());
      qc.invalidateQueries({ queryKey: ['binary-analyses'] });
      if (r.failed_count > 0) {
        setDeleteErr(`Deleted ${r.deleted_count}; ${r.failed_count} could not be deleted (${r.failed.map((f) => f.error).slice(0, 2).join('; ')}).`);
      }
    },
    onError: (e) => setDeleteErr(errMsg(e, 'Bulk delete failed.')),
  });

  const toggleSelected = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const analyses = useMemo(() => (Array.isArray(data?.items) ? data.items : []), [data]);
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: analyses.length };
    analyses.forEach((a) => {
      c[a.status] = (c[a.status] || 0) + 1;
    });
    return c;
  }, [analyses]);
  const bytes = analyses.reduce((n, a) => n + (a.file_size || 0), 0);

  const filteredAnalyses = analyses.filter(
    (analysis) =>
      (statusFilter === 'all' || analysis.status === statusFilter) &&
      (analysis.filename || '').toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Binary Analysis']}
        title="Binary Analysis"
        icon={Cpu}
        subtitle="Analyze and reverse engineer binary files"
        actions={
          <>
            <Link href="/binary-analysis/statistics" className="tz-btn">
              <BarChart3 /> Statistics
            </Link>
            <Link href="/binary-analysis/disassemble" className="tz-btn">
              <Code /> Direct Disassembler
            </Link>
            <Link href="/binary-analysis/upload" className="tz-btn" data-tone="primary">
              <Upload /> Upload Binary
            </Link>
          </>
        }
      />

      {isLoading ? (
        <StripSkeleton cells={5} />
      ) : (
        <div className="tz-strip" aria-label="Binary analysis summary">
          <StripCell label="Analyses" sub={`${formatFileSize(bytes)} submitted`}>{analyses.length}</StripCell>
          <StripCell label="Running" sub="in progress">
            <span style={counts.running ? { color: 'var(--accent)' } : undefined}>{(counts.running || 0) + (counts.pending || 0)}</span>
          </StripCell>
          <StripCell label="Completed">{counts.completed || 0}</StripCell>
          <StripCell label="Failed">
            <span style={counts.failed ? { color: 'var(--red)' } : undefined}>{counts.failed || 0}</span>
          </StripCell>
          <StripCell label="Formats" sub={Array.from(new Set(analyses.map((a) => a.format).filter(Boolean))).slice(0, 3).join(', ') || undefined}>
            {new Set(analyses.map((a) => a.format).filter(Boolean)).size}
          </StripCell>
        </div>
      )}

      <section className="tz-card">
        <div className="tz-toolbar">
          <SearchBox value={searchQuery} onChange={setSearchQuery} placeholder="Search analyses..." ariaLabel="Search analyses" />
          <Chips
            label="Status"
            value={statusFilter}
            onChange={setStatusFilter}
            options={STATUS_OPTIONS.filter((s) => s === 'all' || counts[s]).map((s) => ({
              id: s,
              label: s,
              count: counts[s] || 0,
              dot: s === 'all' ? undefined : { st: s },
            }))}
          />
          {selected.size > 0 && (
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, marginLeft: 'auto' }}>
              <span style={{ fontSize: 12.5 }}>{selected.size} selected</span>
              {confirmingBulk ? (
                <>
                  <button type="button" className="tz-btn" data-tone="danger" disabled={bulkDel.isPending} onClick={() => bulkDel.mutate(Array.from(selected))}>
                    {bulkDel.isPending ? 'Deleting...' : `Confirm delete ${selected.size}`}
                  </button>
                  <button type="button" className="tz-btn" disabled={bulkDel.isPending} onClick={() => setConfirmingBulk(false)}>Cancel</button>
                </>
              ) : (
                <button type="button" className="tz-btn" data-tone="danger" onClick={() => { setDeleteErr(null); setConfirmingBulk(true); }}>
                  <Trash2 /> Delete selected
                </button>
              )}
            </span>
          )}
        </div>

        {isLoading ? (
          <TableSkeleton rows={8} cols={7} />
        ) : error ? (
          <ErrorBlock title="Could not load analyses" message={errMsg(error, 'Failed to load binary analyses')} onRetry={() => refetch()} />
        ) : filteredAnalyses.length === 0 ? (
          <EmptyBlock
            icon={FileSearch}
            title={analyses.length === 0 ? 'No analyses yet' : 'No analyses match these filters'}
            text={analyses.length === 0 ? 'Upload an ELF, PE, Mach-O, APK or firmware image to disassemble it, recover functions and surface vulnerabilities.' : 'Try a different search term or status.'}
          >
            {analyses.length === 0 && (
              <Link href="/binary-analysis/upload" className="tz-btn" data-tone="primary">
                Upload Your First Binary
              </Link>
            )}
          </EmptyBlock>
        ) : (
          <div className="an-table-wrap">
            <table className="tz-table is-min-900">
              <thead>
                <tr>
                  <th style={{ width: 32 }}>
                    <input
                      type="checkbox"
                      aria-label="Select all"
                      checked={filteredAnalyses.length > 0 && filteredAnalyses.every((a) => selected.has(a.analysis_id))}
                      onChange={(e) => {
                        setSelected(e.target.checked ? new Set(filteredAnalyses.map((a) => a.analysis_id)) : new Set());
                      }}
                    />
                  </th>
                  <th>File</th>
                  <th>Format</th>
                  <th>Type</th>
                  <th>Hash</th>
                  <th className="tz-num">Size</th>
                  <th>Status</th>
                  <th>Submitted</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {filteredAnalyses.map((analysis) => {
                  const open = () => router.push(`/binary-analysis/${analysis.analysis_id}`);
                  const isConfirming = confirmingId === analysis.analysis_id;
                  return (
                    <tr
                      key={analysis.analysis_id}
                      className="tz-row"
                      tabIndex={0}
                      onClick={open}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') open();
                      }}
                    >
                      <td onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          aria-label={`Select ${analysis.filename}`}
                          checked={selected.has(analysis.analysis_id)}
                          onChange={() => toggleSelected(analysis.analysis_id)}
                        />
                      </td>
                      <td style={{ maxWidth: 320 }}>
                        <Link
                          href={`/binary-analysis/${analysis.analysis_id}`}
                          className="tz-cell-title"
                          title={analysis.filename}
                          onClick={(e) => e.stopPropagation()}
                        >
                          {analysis.filename}
                        </Link>
                        {analysis.package_name && (
                          <span className="tz-cell-sub" title={analysis.package_name}>
                            {analysis.package_name}
                          </span>
                        )}
                      </td>
                      <td>
                        <span style={{ display: 'inline-flex', gap: 6, flexWrap: 'wrap' }}>
                          {analysis.format ? <Tag tone="accent">{String(analysis.format).toUpperCase()}</Tag> : <span className="tz-muted">-</span>}
                          {analysis.profile && <Tag>{analysis.profile}</Tag>}
                        </span>
                      </td>
                      <td style={{ textTransform: 'capitalize' }}>{analysis.analysis_type}</td>
                      <td style={{ maxWidth: 180 }}>
                        <span className="tz-ellipsis tz-mono tz-muted" title={analysis.file_hash}>
                          {analysis.file_hash ? `${analysis.file_hash.slice(0, 16)}...` : '-'}
                        </span>
                      </td>
                      <td className="tz-num">{formatFileSize(analysis.file_size)}</td>
                      <td style={{ minWidth: 130 }}>
                        <StatusDot status={analysis.status} />
                        {analysis.status === 'running' && (
                          <div className="tz-meter" style={{ marginTop: 6, maxWidth: 110, ['--st' as string]: 'var(--accent)' }}>
                            <i style={{ width: `${Math.min(100, analysis.progress || 0)}%` }} />
                          </div>
                        )}
                      </td>
                      <td>
                        <RelTime value={analysis.created_at} />
                      </td>
                      <td onClick={(e) => e.stopPropagation()} style={{ minWidth: isConfirming ? 170 : 90 }}>
                        {isConfirming ? (
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            <button
                              type="button"
                              className="tz-btn"
                              data-tone="danger"
                              disabled={del.isPending}
                              onClick={() => del.mutate(analysis.analysis_id)}
                            >
                              {del.isPending ? 'Deleting...' : 'Confirm'}
                            </button>
                            <button type="button" className="tz-btn" disabled={del.isPending} onClick={() => setConfirmingId(null)}>
                              Cancel
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            className="tz-btn"
                            data-tone="danger"
                            aria-label={`Delete ${analysis.filename}`}
                            onClick={() => {
                              setDeleteErr(null);
                              setConfirmingId(analysis.analysis_id);
                            }}
                          >
                            <Trash2 />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {!isLoading && !error && analyses.length > 0 && (
          <div className="tz-foot">
            <span>
              <b>{filteredAnalyses.length}</b> of <b>{analyses.length}</b> analyses
            </span>
            {deleteErr && <span role="alert" style={{ color: 'var(--red)', fontSize: 12.5 }}>{deleteErr}</span>}
          </div>
        )}
      </section>
    </div>
  );
}
