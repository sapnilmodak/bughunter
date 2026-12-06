'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { formatAddress, formatFileSize } from '@/lib/utils/formatters';
import { Code, Info, ArrowUpRight } from 'lucide-react';
import { Callout, EmptyBlock, ErrorBlock, Pager, SearchBox, StripCell, TableSkeleton, errMsg } from '@/components/features/analysis-kit';

const PAGE = 100;

export default function FunctionsPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const router = useRouter();
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);

  // First get analysis status to determine if we should auto-refresh
  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const { data: functionsResponse, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', params.id, 'functions'],
    queryFn: () => binaryAnalysisApi.getFunctions(params.id),
    retry: 2,
    refetchOnWindowFocus: false,
    // Auto-refresh every 2 seconds if analysis is still running
    refetchInterval: (query) => {
      const status = analysis?.status;
      return status === 'running' || status === 'paused' ? 2000 : false;
    },
  });

  const functionsList = Array.isArray(functionsResponse?.functions) ? functionsResponse.functions : [];
  const functionsApplicable = functionsResponse?.applicable !== false;
  const functionsMessage =
    functionsResponse?.message ||
    analysis?.analysis_applicability?.summary ||
    analysis?.analysis_summary_message ||
    'Function recovery is not applicable for this artifact.';

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return functionsList;
    return functionsList.filter((f) => (f.name || '').toLowerCase().includes(q) || formatAddress(f.address).includes(q));
  }, [functionsList, search]);
  const page = filtered.slice(offset, offset + PAGE);
  const largest = functionsList.reduce((m, f) => Math.max(m, f.size || 0), 0);
  const totalBytes = functionsList.reduce((n, f) => n + (f.size || 0), 0);

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="functions"
        analysis={analysis}
        icon={Code}
        crumb="Functions"
        title="Functions"
        subtitle={
          functionsApplicable
            ? `${functionsList.length} function(s) recovered from this binary`
            : 'Function recovery is not applicable for this artifact'
        }
        extraCells={
          <>
            <StripCell label="Functions" sub={functionsApplicable ? 'recovered' : 'n/a'}>
              {isLoading ? '-' : functionsList.length.toLocaleString()}
            </StripCell>
            <StripCell label="Largest" small sub={formatFileSize(totalBytes) + ' total'}>
              {formatFileSize(largest)}
            </StripCell>
          </>
        }
      />

      {isLoading ? (
        <section className="tz-card">
          <TableSkeleton rows={10} cols={4} />
        </section>
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load functions" message={errMsg(error, 'Failed to load functions')} onRetry={() => refetch()} />
        </section>
      ) : !functionsApplicable ? (
        <Callout tone="amber" icon={Info}>
          <b>Functions are not available here</b>
          <div style={{ marginTop: 4 }}>{functionsMessage}</div>
        </Callout>
      ) : functionsList.length === 0 ? (
        <section className="tz-card">
          <EmptyBlock
            icon={Code}
            title="No functions found"
            text={
              analysis?.status === 'completed' && functionsApplicable
                ? 'Disassembly may be empty, or function heuristics found no boundaries. Re-run analysis after updating the server, or open Disassembly to confirm instructions exist.'
                : 'Analysis may still be in progress or no functions were detected.'
            }
          />
        </section>
      ) : (
        <section className="tz-card">
          <div className="tz-toolbar">
            <SearchBox
              value={search}
              onChange={(v) => {
                setSearch(v);
                setOffset(0);
              }}
              placeholder="Search by name or address"
            />
            <span className="tz-spacer" />
            <span className="tz-muted" style={{ fontSize: 12 }}>
              Click a row to open it in the disassembly
            </span>
          </div>
          <div className="an-table-wrap">
            <table className="tz-table is-min-640">
              <thead>
                <tr>
                  <th>Function</th>
                  <th>Address</th>
                  <th className="tz-num">Size</th>
                  <th>Calling convention</th>
                  <th className="tz-col-act" aria-label="Open" />
                </tr>
              </thead>
              <tbody>
                {page.map((func) => {
                  const open = () => router.push(`/binary-analysis/${params.id}/disassembly?address=${func.address.toString(16)}`);
                  return (
                    <tr
                      key={`${func.address}-${func.name}`}
                      className="tz-row"
                      tabIndex={0}
                      onClick={open}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') open();
                      }}
                    >
                      <td style={{ maxWidth: 420 }}>
                        <span className="tz-ellipsis tz-mono" style={{ color: 'var(--accent)' }} title={func.name || '<unnamed>'}>
                          {func.name || '<unnamed>'}
                        </span>
                      </td>
                      <td className="tz-mono">{formatAddress(func.address)}</td>
                      <td className="tz-num" title={`${func.size} bytes`}>
                        {formatFileSize(func.size)}
                      </td>
                      <td className="tz-muted">{func.calling_convention || 'N/A'}</td>
                      <td className="tz-col-act" style={{ whiteSpace: 'nowrap' }}>
                        <Link
                          href={`/binary-analysis/${params.id}/xrefs?address=0x${func.address.toString(16)}`}
                          className="tz-btn"
                          style={{ height: 24, padding: '0 8px', fontSize: 11.5, marginRight: 6 }}
                          onClick={(e) => e.stopPropagation()}
                          aria-label={`Cross-references to ${func.name || 'function'}`}
                        >
                          Xrefs
                        </Link>
                        <ArrowUpRight className="tz-muted" style={{ width: 14, height: 14 }} aria-hidden />
                      </td>
                    </tr>
                  );
                })}
                {page.length === 0 && (
                  <tr>
                    <td colSpan={5} className="tz-muted" style={{ textAlign: 'center', padding: 28 }}>
                      No functions match &quot;{search}&quot;.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <Pager offset={offset} pageSize={PAGE} total={filtered.length} onOffset={setOffset} />
        </section>
      )}
    </div>
  );
}
