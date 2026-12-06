'use client';

import { use, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Download, FileText, GitCompare, Minus, Plus } from 'lucide-react';
import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { saveBlob } from '@/components/features/binary-analysis/binary-utils';
import { binaryAnalysisApi, type CompareFunctionSummary, type CompareVulnSummary } from '@/lib/api/binary-analysis';
import { ErrorBlock, PanelSkeleton, StripCell, errMsg } from '@/components/features/analysis-kit';

function addrLabel(a?: number | string | null): string {
  if (a == null) return '-';
  if (typeof a === 'number') return `0x${a.toString(16)}`;
  return String(a);
}

/** Side-by-side new/removed lists for one diffed dimension (vulnerabilities or functions). */
function DiffLists<T>({
  label,
  added,
  removed,
  renderItem,
  keyOf,
}: {
  label: string;
  added: T[];
  removed: T[];
  renderItem: (item: T) => string;
  keyOf: (item: T, i: number) => string;
}) {
  if (added.length === 0 && removed.length === 0) return null;
  return (
    <div className="tz-card-body" style={{ paddingTop: 0 }}>
      <p className="tz-card-sub" style={{ marginBottom: 6 }}>{label} that differ</p>
      <div className="an-table-wrap" style={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) minmax(0,1fr)', gap: 12 }}>
        <div>
          <p className="tz-label" style={{ display: 'flex', alignItems: 'center', gap: 4, marginBottom: 6 }}>
            <Plus style={{ width: 14, height: 14, color: 'var(--green)' }} /> New in other ({added.length})
          </p>
          {added.length === 0 ? (
            <span className="tz-muted" style={{ fontSize: 12.5 }}>None</span>
          ) : (
            <ul style={{ margin: 0, paddingLeft: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 4 }}>
              {added.map((item, i) => (
                <li key={keyOf(item, i)} className="tz-mono" style={{ fontSize: 12.5 }}>{renderItem(item)}</li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <p className="tz-label" style={{ display: 'flex', alignItems: 'center', gap: 4, marginBottom: 6 }}>
            <Minus style={{ width: 14, height: 14, color: 'var(--red)' }} /> Removed vs. this ({removed.length})
          </p>
          {removed.length === 0 ? (
            <span className="tz-muted" style={{ fontSize: 12.5 }}>None</span>
          ) : (
            <ul style={{ margin: 0, paddingLeft: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 4 }}>
              {removed.map((item, i) => (
                <li key={keyOf(item, i)} className="tz-mono" style={{ fontSize: 12.5 }}>{renderItem(item)}</li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

const LABELS: Record<string, string> = {
  functions_count: 'Functions',
  instructions_count: 'Instructions',
  vulnerabilities_count: 'Vulnerabilities',
  confirmed_count: 'Confirmed',
  needs_review_count: 'Needs review',
  suppressed_count: 'Suppressed',
  rop_gadgets_count: 'Gadget candidates',
  strings_count: 'Strings',
  trace_length: 'Trace length',
  memory_regions: 'Memory regions',
};

function StatGrid({ title, data }: { title: string; data: Record<string, number> }) {
  // Exploit-oriented counters (ROP gadget candidates) are intentionally not surfaced here.
  const entries = Object.entries(data || {}).filter(([k]) => k !== 'rop_gadgets_count');
  return (
    <section className="tz-card">
      <header className="tz-card-head"><div><h2 className="tz-card-title">{title}</h2></div></header>
      <div className="tz-card-body">
        {entries.length === 0 ? (
          <span className="tz-muted" style={{ fontSize: 13 }}>No data recorded.</span>
        ) : (
          <dl style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(150px, 1fr))', gap: 14, margin: 0 }}>
            {entries.map(([k, v]) => (
              <div key={k}>
                <dt className="tz-label" style={{ marginBottom: 2 }}>{LABELS[k] ?? k.replace(/_/g, ' ')}</dt>
                <dd style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>{Number(v).toLocaleString()}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>
    </section>
  );
}

export default function ComparePage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [other, setOther] = useState('');
  const [dlBusy, setDlBusy] = useState<string | null>(null);
  const [dlErr, setDlErr] = useState<string | null>(null);

  const { data: analysis } = useQuery({ queryKey: ['binary-analysis', params.id], queryFn: () => binaryAnalysisApi.get(params.id) });
  const stats = useQuery({ queryKey: ['binary-analysis', params.id, 'statistics'], queryFn: () => binaryAnalysisApi.getStatistics(params.id), refetchOnWindowFocus: false });
  const list = useQuery({ queryKey: ['binary-analysis', 'list', 'compare'], queryFn: () => binaryAnalysisApi.list({ limit: 100 }), refetchOnWindowFocus: false });
  const compare = useMutation({ mutationFn: () => binaryAnalysisApi.compare(params.id, other) });

  const candidates = (list.data?.items ?? []).filter((a) => a.analysis_id !== params.id);
  const res = compare.data;
  const sim = res ? Math.round(res.similarity_score * 100) : null;

  const download = async (fmt: 'pdf' | 'html' | 'json') => {
    setDlBusy(fmt);
    setDlErr(null);
    try {
      const blob = await binaryAnalysisApi.downloadReport(params.id, fmt);
      saveBlob(blob, `binary-analysis-${params.id}.${fmt}`);
    } catch (e) {
      setDlErr(errMsg(e, `Could not download the ${fmt.toUpperCase()} report.`));
    } finally {
      setDlBusy(null);
    }
  };

  const diffRow = (label: string, d: { count_1: number; count_2: number }) => (
    <tr className="tz-row-static">
      <td>{label}</td>
      <td className="tz-num">{d.count_1.toLocaleString()}</td>
      <td className="tz-num">{d.count_2.toLocaleString()}</td>
      <td className="tz-num" style={{ color: d.count_2 > d.count_1 ? 'var(--amber)' : undefined }}>{d.count_2 - d.count_1 > 0 ? '+' : ''}{(d.count_2 - d.count_1).toLocaleString()}</td>
    </tr>
  );

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="compare"
        analysis={analysis}
        icon={GitCompare}
        crumb="Compare"
        title="Statistics, compare and reports"
        subtitle="Counters for this analysis, diff against another binary, and downloadable reports"
        extraCells={
          <>
            <StripCell label="Functions">{stats.data ? (stats.data.static_analysis.functions_count ?? 0).toLocaleString() : '-'}</StripCell>
            <StripCell label="Findings">{stats.data ? (stats.data.static_analysis.vulnerabilities_count ?? 0).toLocaleString() : '-'}</StripCell>
          </>
        }
      />

      <div className="tz-layout" style={{ alignItems: 'start' }}>
        <div className="tz-stack">
          {stats.isLoading ? (
            <PanelSkeleton rows={4} />
          ) : stats.error ? (
            <section className="tz-card"><ErrorBlock title="Could not load statistics" message={errMsg(stats.error, 'Failed to load statistics')} onRetry={() => stats.refetch()} /></section>
          ) : stats.data ? (
            <>
              <StatGrid title="Static analysis" data={stats.data.static_analysis} />
              <StatGrid title="Dynamic analysis" data={stats.data.dynamic_analysis} />
            </>
          ) : null}

          <section className="tz-card">
            <header className="tz-card-head">
              <div>
                <h2 className="tz-card-title"><GitCompare /> Compare with another analysis</h2>
                <p className="tz-card-sub">Compares finding and function counts, and how many findings sit at the same addresses.</p>
              </div>
            </header>
            <div className="tz-card-body">
              <form className="an-form" onSubmit={(e) => { e.preventDefault(); if (other) compare.mutate(); }}>
                <label className="tz-field" style={{ marginBottom: 0 }}>
                  <span>Other analysis</span>
                  <select value={other} onChange={(e) => setOther(e.target.value)}>
                    <option value="">{list.isLoading ? 'Loading analyses...' : candidates.length ? 'Select an analysis' : 'No other analyses available'}</option>
                    {candidates.map((a) => (
                      <option key={a.analysis_id} value={a.analysis_id}>{a.filename || a.analysis_id} ({a.analysis_id.slice(0, 8)})</option>
                    ))}
                  </select>
                </label>
                <div><button type="submit" className="tz-btn" data-tone="primary" disabled={!other || compare.isPending}><GitCompare /> {compare.isPending ? 'Comparing...' : 'Compare'}</button></div>
              </form>
            </div>
            {compare.error ? (
              <ErrorBlock title="Comparison failed" message={errMsg(compare.error, 'Comparison failed')} />
            ) : res ? (
              <>
                <div className="tz-card-body" style={{ paddingTop: 0 }}>
                  <div className="tz-strip" aria-label="Similarity">
                    <StripCell label="Finding overlap" sub="same address in both">{sim}%</StripCell>
                  </div>
                </div>
                <div className="an-table-wrap">
                  <table className="tz-table">
                    <thead><tr><th>Metric</th><th className="tz-num">This</th><th className="tz-num">Other</th><th className="tz-num">Delta</th></tr></thead>
                    <tbody>
                      {diffRow('Vulnerabilities', res.differences.vulnerabilities)}
                      {diffRow('Functions', res.differences.functions)}
                    </tbody>
                  </table>
                </div>
                <DiffLists<CompareVulnSummary>
                  label="Vulnerabilities"
                  added={res.differences.vulnerabilities.new}
                  removed={res.differences.vulnerabilities.removed}
                  keyOf={(v, i) => `${v.type ?? 'vuln'}-${v.address ?? i}`}
                  renderItem={(v) => `${v.type ?? 'unknown'} @ ${addrLabel(v.address)}${v.severity ? ` · ${v.severity}` : ''}`}
                />
                <DiffLists<CompareFunctionSummary>
                  label="Functions"
                  added={res.differences.functions.new}
                  removed={res.differences.functions.removed}
                  keyOf={(f, i) => `${f.name ?? 'fn'}-${f.address ?? i}`}
                  renderItem={(f) => `${f.name || '(unnamed)'} @ ${addrLabel(f.address)}`}
                />
              </>
            ) : null}
          </section>
        </div>

        <aside className="tz-card tz-aside">
          <header className="tz-card-head"><div><h2 className="tz-card-title"><FileText /> Reports</h2><p className="tz-card-sub">Generated from the current findings</p></div></header>
          <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {(['pdf', 'html', 'json'] as const).map((f) => (
              <button key={f} type="button" className="tz-btn" disabled={dlBusy != null} onClick={() => download(f)}>
                <Download /> {dlBusy === f ? 'Preparing...' : `Download ${f.toUpperCase()}`}
              </button>
            ))}
            {dlErr && <span role="alert" style={{ fontSize: 12.5, color: 'var(--red)' }}>{dlErr}</span>}
          </div>
        </aside>
      </div>
    </div>
  );
}
