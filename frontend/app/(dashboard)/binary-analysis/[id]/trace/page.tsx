'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { useQuery } from '@tanstack/react-query';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { use, useState } from 'react';
import { Activity, Info } from 'lucide-react';
import { Callout, EmptyBlock, ErrorBlock, Pager, PanelSkeleton, StripCell, errMsg } from '@/components/features/analysis-kit';

const PAGE_SIZE = 100;

export default function TracePage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [offset, setOffset] = useState(0);

  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', params.id, 'trace'],
    queryFn: () => binaryAnalysisApi.getExecutionTrace(params.id),
    retry: 2,
    refetchInterval: () => {
      const status = analysis?.status;
      return status === 'running' || status === 'paused' ? 2000 : false;
    },
  });

  const trace = Array.isArray(data?.trace) ? data.trace : [];
  const applicability = analysis?.analysis_applicability;
  const dynamicApplicable = applicability?.supports_dynamic_emulation !== false;
  const page = trace.slice(offset, offset + PAGE_SIZE);

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="trace"
        analysis={analysis}
        icon={Activity}
        crumb="Trace"
        title="Execution Trace"
        subtitle="Instruction-level trace recorded during dynamic emulation, if it was applicable and ran"
        extraCells={
          <StripCell label="Trace entries" sub="dynamic_analysis.trace">
            {isLoading ? '-' : trace.length.toLocaleString()}
          </StripCell>
        }
      />

      {!dynamicApplicable && (
        <Callout tone="amber" icon={Info}>
          <b>Execution trace is not applicable here</b>
          <div style={{ marginTop: 4 }}>{analysis?.analysis_summary_message || applicability?.summary}</div>
        </Callout>
      )}

      {isLoading ? (
        <PanelSkeleton rows={10} />
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load execution trace" message={errMsg(error, 'Failed to load trace')} onRetry={() => refetch()} />
        </section>
      ) : trace.length === 0 ? (
        <section className="tz-card">
          <EmptyBlock
            icon={Activity}
            title="No trace entries"
            text={
              dynamicApplicable
                ? 'Dynamic emulation has not recorded an execution trace for this analysis yet.'
                : 'Dynamic emulation is not applicable for this artifact type.'
            }
          />
        </section>
      ) : (
        <>
          <div className="an-table-wrap">
            <table className="tz-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Address</th>
                  <th>Instruction</th>
                </tr>
              </thead>
              <tbody>
                {page.map((entry: any, i: number) => (
                  <tr key={offset + i} className="tz-row">
                    <td className="tz-num tz-muted">{offset + i + 1}</td>
                    <td className="tz-mono" style={{ color: 'var(--accent)' }}>
                      {typeof entry?.address === 'number' ? `0x${entry.address.toString(16)}` : String(entry?.address ?? '-')}
                    </td>
                    <td className="tz-mono tz-ellipsis" title={typeof entry === 'object' ? JSON.stringify(entry) : String(entry)}>
                      {entry?.instruction || entry?.mnemonic || (typeof entry === 'string' ? entry : JSON.stringify(entry))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="tz-card">
            <Pager offset={offset} pageSize={PAGE_SIZE} total={trace.length} onOffset={setOffset} busy={isLoading} />
          </div>
        </>
      )}
    </div>
  );
}
