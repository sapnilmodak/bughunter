'use client';

import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { BarChart3, ArrowLeft } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { formatFileSize } from '@/lib/utils/formatters';
import { ErrorBlock, PanelSkeleton, StripCell } from '@/components/features/analysis-kit';

function BreakdownCard({ title, data }: { title: string; data: Record<string, number> }) {
  const entries = Object.entries(data || {}).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((n, [, v]) => n + v, 0) || 1;
  return (
    <section className="tz-card">
      <header className="tz-card-head"><div><h2 className="tz-card-title">{title}</h2></div></header>
      <div className="tz-card-body">
        {entries.length === 0 ? (
          <span className="tz-muted" style={{ fontSize: 13 }}>No data.</span>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {entries.map(([k, v]) => (
              <div key={k} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ minWidth: 100, fontSize: 12.5, textTransform: 'capitalize' }}>{k.replace(/_/g, ' ')}</span>
                <div className="tz-meter" style={{ flex: 1 }}>
                  <i style={{ width: `${Math.round((v / total) * 100)}%` }} />
                </div>
                <span className="tz-mono tz-muted" style={{ fontSize: 12, minWidth: 40, textAlign: 'right' }}>{v.toLocaleString()}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}

export default function BinaryAnalysisStatisticsPage() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis-global-statistics'],
    queryFn: () => binaryAnalysisApi.getGlobalStatistics(),
    refetchOnWindowFocus: false,
  });

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Binary Analysis', 'Statistics']}
        title="Binary analysis statistics"
        icon={BarChart3}
        subtitle="Totals across every analysis you can see"
        actions={
          <Link href="/binary-analysis" className="tz-btn">
            <ArrowLeft /> Back to analyses
          </Link>
        }
      />

      {isLoading ? (
        <PanelSkeleton rows={4} />
      ) : error ? (
        <ErrorBlock title="Could not load statistics" message="Failed to load global statistics" onRetry={() => refetch()} />
      ) : data ? (
        <>
          <div className="tz-strip" aria-label="Totals">
            <StripCell label="Analyses">{data.total_analyses.toLocaleString()}</StripCell>
            <StripCell label="Vulnerabilities" sub="confirmed + needs review, summed">{data.total_vulnerabilities.toLocaleString()}</StripCell>
            <StripCell label="Functions" sub="recovered, summed">{data.total_functions.toLocaleString()}</StripCell>
            <StripCell label="Instructions" sub="disassembled, summed">{data.total_instructions.toLocaleString()}</StripCell>
            <StripCell label="Total size" sub="uploaded artifacts">{formatFileSize(data.total_file_size)}</StripCell>
          </div>

          <div className="tz-layout" style={{ alignItems: 'start' }}>
            <BreakdownCard title="By status" data={data.by_status} />
            <BreakdownCard title="By analysis type" data={data.by_type} />
          </div>
          <BreakdownCard title="By format" data={data.by_format} />
        </>
      ) : null}
    </div>
  );
}
