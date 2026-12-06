'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import Link from 'next/link';
import { Code, Link2, StickyNote } from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'next/navigation';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { DisassemblyViewer } from '@/components/visualizations/DisassemblyViewer';
import { formatAddress } from '@/lib/utils/formatters';
import { use, useEffect, useState } from 'react';
import { Callout, EmptyBlock, ErrorBlock, Pager, StripCell, errMsg } from '@/components/features/analysis-kit';

export default function DisassemblyPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const searchParams = useSearchParams();
  const addressParam = searchParams.get('address');
  // null = no page chosen yet: with ?address= the server then starts at that instruction.
  const [offset, setOffset] = useState<number | null>(null);
  const [rawOnly, setRawOnly] = useState(false);
  const limit = 100;

  // First get analysis status to determine if we should auto-refresh
  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', params.id, 'disassembly', offset, addressParam],
    queryFn: () =>
      binaryAnalysisApi.getDisassembly(params.id, {
        address: addressParam ? parseInt(addressParam, 16) : undefined,
        offset: offset ?? undefined,
        limit,
      }),
    enabled: !rawOnly,
    retry: 2,
    refetchOnWindowFocus: false,
    // Auto-refresh every 2 seconds if analysis is still running
    refetchInterval: (query) => {
      const status = analysis?.status;
      return status === 'running' || status === 'paused' ? 2000 : false;
    },
  });

  // GET /{id}/instructions: raw stored instructions only, never attempts on-demand
  // recovery from the uploaded file the way /disassembly does. Useful to see exactly
  // what static analysis persisted.
  const rawQuery = useQuery({
    queryKey: ['binary-analysis', params.id, 'instructions-raw', offset],
    queryFn: () => binaryAnalysisApi.getRawInstructions(params.id, { offset: offset ?? 0, limit }),
    enabled: rawOnly,
    retry: 2,
  });

  const activeData = rawOnly ? rawQuery.data : data;
  const activeLoading = rawOnly ? rawQuery.isLoading : isLoading;
  const activeError = rawOnly ? rawQuery.error : error;
  const activeRefetch = rawOnly ? rawQuery.refetch : refetch;

  const instructions = activeData?.items || [];
  const total = activeData?.total || 0;
  const hasMore = activeData?.has_more || false;
  const currentOffset = activeData?.offset ?? offset ?? 0;
  const applicability = data?.analysis_applicability || analysis?.analysis_applicability || analysis?.results?.binary_info?.analysis_applicability;
  const serverMessage = data?.message && String(data.message).trim() ? String(data.message) : null;
  const emptyMessage = serverMessage
    ? serverMessage
    : applicability && !applicability.supports_disassembly
      ? 'See the notice above - disassembly is not applicable for this artifact type.'
      : analysis?.status === 'completed' && applicability?.supports_disassembly
        ? 'Disassembly is marked applicable but no instructions were returned. Wait for analysis to finish, refresh, or re-run static/comprehensive analysis.'
        : instructions.length === 0
          ? 'Analysis may still be in progress or no executable code was found in the binary.'
          : 'No instructions found for the selected address range.';

  useEffect(() => {
    setOffset(null);
  }, [addressParam]);

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="disassembly"
        analysis={analysis}
        crumb="Disassembly"
        title="Disassembly"
        icon={Code}
        subtitle="Disassembled instructions with addresses, raw bytes and operands"
        actions={
          <>
            <button
              type="button"
              className="tz-btn"
              data-tone={rawOnly ? 'primary' : undefined}
              title="Toggle between recovered disassembly (/disassembly, attempts on-demand recovery) and raw stored instructions only (/instructions, no recovery)"
              onClick={() => setRawOnly((v) => !v)}
            >
              {rawOnly ? 'Raw stored only' : 'Recovered'}
            </button>
            {addressParam && (
              <>
                <Link className="tz-btn" href={`/binary-analysis/${params.id}/xrefs?address=0x${addressParam.replace(/^0x/, '')}`}>
                  <Link2 /> Xrefs
                </Link>
                <Link className="tz-btn" href={`/binary-analysis/${params.id}/notes?address=0x${addressParam.replace(/^0x/, '')}`}>
                  <StickyNote /> Annotate
                </Link>
              </>
            )}
          </>
        }
        extraCells={
          <>
            <StripCell label="Instructions" sub={activeLoading ? undefined : `window ${currentOffset + 1}-${currentOffset + instructions.length}`}>
              {activeLoading ? '-' : total.toLocaleString()}
            </StripCell>
            {addressParam && (
              <StripCell label="Focus" small sub="from functions / CFG">
                <span className="tz-mono">{formatAddress(parseInt(addressParam, 16))}</span>
              </StripCell>
            )}
          </>
        }
      />

      {applicability && !applicability.supports_disassembly && (
        <Callout tone="amber">{applicability.summary}</Callout>
      )}

      {activeLoading ? (
        <section className="tz-card" aria-hidden>
          <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {Array.from({ length: 14 }).map((_, i) => (
              <span key={i} className="tz-skel" style={{ width: `${40 + ((i * 29) % 55)}%`, height: 10 }} />
            ))}
          </div>
        </section>
      ) : activeError ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load disassembly" message={errMsg(activeError, 'Failed to load disassembly data')} onRetry={() => activeRefetch()} />
        </section>
      ) : total === 0 ? (
        <section className="tz-card">
          <EmptyBlock icon={Code} title="No instructions available" text={rawOnly ? 'No instructions are stored for this analysis (raw view, no on-demand recovery).' : emptyMessage} />
        </section>
      ) : (
        <div className="an-stack">
          <DisassemblyViewer
            instructions={instructions}
            startLine={currentOffset + 1}
            highlights={
              addressParam
                ? [{ address: parseInt(addressParam, 16), color: '#2dd4bf', label: 'Selected' }]
                : []
            }
          />
          <div className="tz-card">
            <Pager
              offset={currentOffset}
              pageSize={limit}
              total={total}
              busy={activeLoading}
              onOffset={(o) => {
                if (o > currentOffset && !(hasMore && currentOffset + instructions.length < total)) return;
                setOffset(o);
              }}
            />
          </div>
        </div>
      )}
    </div>
  );
}
