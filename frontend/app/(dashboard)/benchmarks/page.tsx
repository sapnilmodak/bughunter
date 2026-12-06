'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  CheckCircle2,
  Download,
  FileJson,
  Gauge,
  Play,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Trophy,
  Upload,
  XCircle,
} from 'lucide-react';
import {
  benchmarksApi,
  type BenchmarkCaseReport,
  type BenchmarkDataset,
  type BenchmarkMetrics,
  type BenchmarkRun,
} from '@/lib/api/benchmarks';
import {
  Callout,
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  StripCell,
  StripSkeleton,
  TableSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

function pct(value?: number) {
  if (value === undefined || value === null || Number.isNaN(value)) return '0.0%';
  return `${(value * 100).toFixed(1)}%`;
}

function num(value?: number) {
  return (value || 0).toLocaleString();
}

function time(value?: number) {
  if (!value) return 'Never';
  return new Date(value * 1000).toLocaleString();
}

function errorMessage(error: unknown) {
  if (!error) return '';
  if (error instanceof Error) return error.message;
  if (typeof error === 'object' && error && 'message' in error) {
    return String((error as { message?: unknown }).message);
  }
  return String(error);
}

function metricColor(value?: number, target = 0.9) {
  return (value || 0) >= target ? 'var(--green)' : 'var(--amber)';
}

function StatusBadge({ passed }: { passed?: boolean }) {
  return <Tag tone={passed ? 'green' : 'red'}>{passed ? 'Passed' : 'Failed'}</Tag>;
}

function DatasetCard({ dataset, selected, onSelect }: { dataset: BenchmarkDataset; selected: boolean; onSelect: () => void }) {
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-pressed={selected}
      className="an-opt"
      style={{ width: '100%' }}
    >
      <span style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 8 }}>
        <b style={{ textTransform: 'none', overflowWrap: 'anywhere' }}>{dataset.name}</b>
        <Tag tone={dataset.available ? 'green' : 'red'}>{dataset.available ? 'Ready' : 'Missing'}</Tag>
      </span>
      <span className="tz-mono tz-ellipsis" title={dataset.path} style={{ fontSize: 11 }}>{dataset.path}</span>
      <span>{dataset.description}</span>
    </button>
  );
}

function GateInput({ label, value, onChange }: { label: string; value: number; onChange: (value: number) => void }) {
  return (
    <label className="tz-field" style={{ marginBottom: 0 }}>
      <span>{label}</span>
      <input type="number" min="0" max="1" step="0.01" value={value} onChange={(event) => onChange(Number(event.target.value))} />
    </label>
  );
}

function CaseRow({ item }: { item: BenchmarkCaseReport }) {
  const passed = (item.counts.false_positive || 0) === 0 && (item.counts.false_negative || 0) === 0;
  return (
    <tr className="tz-row-static">
      <td style={{ maxWidth: 320 }}><span className="tz-ellipsis tz-mono tz-cell-title" title={item.case_id}>{item.case_id}</span></td>
      <td>
        {passed ? (
          <span title="Passed" style={{ color: 'var(--green)', display: 'inline-flex' }}><CheckCircle2 style={{ width: 16, height: 16 }} /></span>
        ) : (
          <span title="Failed" style={{ color: 'var(--red)', display: 'inline-flex' }}><XCircle style={{ width: 16, height: 16 }} /></span>
        )}
      </td>
      <td className="tz-num" style={{ color: 'var(--green)' }}>{num(item.counts.true_positive)}</td>
      <td className="tz-num" style={{ color: (item.counts.false_positive || 0) > 0 ? 'var(--red)' : undefined }}>{num(item.counts.false_positive)}</td>
      <td className="tz-num" style={{ color: (item.counts.false_negative || 0) > 0 ? 'var(--amber)' : undefined }}>{num(item.counts.false_negative)}</td>
      <td className="tz-num">{num(item.counts.weak_suppressed)}</td>
      <td className="tz-num">{pct(item.metrics.f1)}</td>
    </tr>
  );
}

export default function BenchmarksPage() {
  const queryClient = useQueryClient();
  const [selectedDataset, setSelectedDataset] = useState('external-target-suite');
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [importText, setImportText] = useState('');
  const [importLabel, setImportLabel] = useState('Live lab import');
  const [gate, setGate] = useState({
    min_precision: 0.9,
    min_recall: 0.8,
    min_f1: 0.84,
    max_false_positive_rate: 0.1,
    min_evidence_tier: 'probable' as 'weak' | 'probable' | 'confirmed',
  });

  const summaryQuery = useQuery({
    queryKey: ['benchmarks', 'summary'],
    queryFn: () => benchmarksApi.summary(),
    refetchInterval: 30000,
  });

  const datasetsQuery = useQuery({
    queryKey: ['benchmarks', 'datasets'],
    queryFn: () => benchmarksApi.datasets(),
  });

  const runsQuery = useQuery({
    queryKey: ['benchmarks', 'runs'],
    queryFn: () => benchmarksApi.listRuns({ limit: 50 }),
    refetchInterval: 30000,
  });

  const selectedRunQuery = useQuery({
    queryKey: ['benchmarks', 'runs', selectedRunId],
    queryFn: () => benchmarksApi.getRun(selectedRunId as string),
    enabled: Boolean(selectedRunId),
  });

  const startMutation = useMutation({
    mutationFn: () =>
      benchmarksApi.startRun({
        dataset_id: selectedDataset,
        gate,
      }),
    onSuccess: (run) => {
      setSelectedRunId(run.run_id);
      queryClient.invalidateQueries({ queryKey: ['benchmarks'] });
    },
  });

  const importMutation = useMutation({
    mutationFn: () => {
      const report = JSON.parse(importText);
      return benchmarksApi.importReport({
        dataset_id: 'external-import',
        source_label: importLabel,
        report,
      });
    },
    onSuccess: (run) => {
      setSelectedRunId(run.run_id);
      setImportText('');
      queryClient.invalidateQueries({ queryKey: ['benchmarks'] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (runId: string) => benchmarksApi.deleteRun(runId),
    onSuccess: (_data, runId) => {
      if (selectedRunId === runId) setSelectedRunId(null);
      queryClient.invalidateQueries({ queryKey: ['benchmarks'] });
    },
  });

  const runs = runsQuery.data || [];
  const summary = summaryQuery.data;
  const datasets = datasetsQuery.data || summary?.datasets || [];
  const latestRun = selectedRunQuery.data || runs.find((run) => run.run_id === selectedRunId) || runs[0] || null;
  const report = selectedRunQuery.data?.report;
  const currentError =
    errorMessage(summaryQuery.error) ||
    errorMessage(datasetsQuery.error) ||
    errorMessage(runsQuery.error) ||
    errorMessage(selectedRunQuery.error) ||
    errorMessage(startMutation.error) ||
    errorMessage(importMutation.error) ||
    errorMessage(deleteMutation.error);

  const aggregate = useMemo<BenchmarkMetrics>(() => summary?.best_metrics || {}, [summary]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Phase 4 Benchmarks']}
        title="Phase 4 Benchmarks"
        icon={Trophy}
        subtitle="Persist scanner accuracy gates, false-positive controls, benchmark exports, and buyer-proof pass numbers."
        pills={
          <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 6 }}>
            <Tag tone="blue">Precision gate</Tag>
            <Tag tone="amber">Negative controls</Tag>
            <Tag tone="green">Evidence-aware</Tag>
          </span>
        }
      />

      {currentError ? <Callout tone="red">{currentError}</Callout> : null}

      {summaryQuery.isLoading ? (
        <StripSkeleton cells={4} />
      ) : (
        <div className="tz-strip" aria-label="Benchmark summary">
          <StripCell label="Benchmark runs" sub={`${num(summary?.passed_runs)} passed / ${num(summary?.failed_runs)} failed`}>{num(summary?.total_runs)}</StripCell>
          <StripCell label="Best precision" sub="buyer false-positive proof">
            <span style={{ color: metricColor(aggregate.precision) }}>{pct(aggregate.precision)}</span>
          </StripCell>
          <StripCell label="Best recall" sub="known vuln detection">
            <span style={{ color: metricColor(aggregate.recall, 0.8) }}>{pct(aggregate.recall)}</span>
          </StripCell>
          <StripCell label="Best F1" sub="balanced accuracy">
            <span style={{ color: metricColor(aggregate.f1, 0.84) }}>{pct(aggregate.f1)}</span>
          </StripCell>
        </div>
      )}

      <div className="an-split is-wide-aside">
        <div className="an-stack">
          <section className="tz-card" style={{ minWidth: 0 }}>
            <header className="tz-card-head">
              <div>
                <h2 className="tz-card-title"><Activity /> Persisted runs</h2>
                <p className="tz-card-sub">{runs.length} run(s). Select one to inspect case-level proof.</p>
              </div>
            </header>
            {runsQuery.isLoading ? (
              <TableSkeleton rows={6} cols={7} />
            ) : runsQuery.error ? (
              <ErrorBlock title="Could not load runs" message={errMsg(runsQuery.error, 'Failed to load benchmark runs')} onRetry={() => runsQuery.refetch()} />
            ) : runs.length === 0 ? (
              <EmptyBlock icon={Trophy} title="No benchmark runs yet" text="Run an accuracy gate or import a live lab report to start." />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead>
                    <tr>
                      <th>Run</th>
                      <th className="tz-num">Precision</th>
                      <th className="tz-num">Recall</th>
                      <th className="tz-num">F1</th>
                      <th>Created</th>
                      <th aria-label="Actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {runs.map((run: BenchmarkRun) => (
                      <tr
                        key={run.run_id}
                        className="tz-row"
                        tabIndex={0}
                        aria-selected={selectedRunId === run.run_id}
                        onClick={() => setSelectedRunId(run.run_id)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') setSelectedRunId(run.run_id);
                        }}
                      >
                        <td style={{ maxWidth: 220 }}>
                          <span className="tz-cell-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}><span className="tz-mono">{run.run_id.slice(0, 8)}</span><StatusBadge passed={run.passed} /></span>
                          <span className="tz-cell-sub" title={`${run.dataset_id} - ${run.source_label}`}>{run.dataset_id} · {run.source_label}</span>
                        </td>
                        <td className="tz-num" style={{ color: metricColor(run.metrics.precision) }}>{pct(run.metrics.precision)}</td>
                        <td className="tz-num" style={{ color: metricColor(run.metrics.recall, 0.8) }}>{pct(run.metrics.recall)}</td>
                        <td className="tz-num" style={{ color: metricColor(run.metrics.f1, 0.84) }}>{pct(run.metrics.f1)}</td>
                        <td style={{ whiteSpace: 'nowrap' }} title={time(run.created_at)}>
                          <RelTime value={run.created_at} seconds />
                        </td>
                        <td>
                          <span style={{ display: 'inline-flex', gap: 4 }} onClick={(e) => e.stopPropagation()}>
                            <a href={benchmarksApi.exportUrl(run.run_id)} className="tz-icon-btn" title="Export JSON" aria-label="Export JSON">
                              <Download />
                            </a>
                            <button type="button" onClick={() => deleteMutation.mutate(run.run_id)} className="tz-icon-btn" title="Delete run" aria-label="Delete run">
                              <Trash2 />
                            </button>
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="tz-card" style={{ minWidth: 0 }}>
            <header className="tz-card-head">
              <div style={{ minWidth: 0 }}>
                <h2 className="tz-card-title"><ShieldCheck /> Latest evidence detail</h2>
                <p className="tz-card-sub">
                  {latestRun ? `${latestRun.source_label} - ${time(latestRun.created_at)}` : 'Select or run a benchmark to inspect case-level proof.'}
                </p>
              </div>
              {latestRun ? <StatusBadge passed={latestRun.passed} /> : null}
            </header>

            {latestRun ? (
              <>
                <div className="tz-strip" style={{ borderRadius: 0, border: 0, borderBottom: '1px solid var(--hair)' }} aria-label="Run counts">
                  <StripCell label="TP"><span style={{ color: 'var(--green)' }}>{num(latestRun.counts.true_positive)}</span></StripCell>
                  <StripCell label="FP"><span style={{ color: (latestRun.counts.false_positive || 0) > 0 ? 'var(--red)' : undefined }}>{num(latestRun.counts.false_positive)}</span></StripCell>
                  <StripCell label="FN"><span style={{ color: (latestRun.counts.false_negative || 0) > 0 ? 'var(--amber)' : undefined }}>{num(latestRun.counts.false_negative)}</span></StripCell>
                  <StripCell label="Weak held">{num(latestRun.counts.weak_suppressed)}</StripCell>
                  <StripCell label="Lifecycle held">{num(latestRun.counts.lifecycle_suppressed)}</StripCell>
                  <StripCell label="FP rate">{pct(latestRun.metrics.false_positive_rate)}</StripCell>
                  <StripCell label="Precision">{pct(latestRun.metrics.precision)}</StripCell>
                  <StripCell label="F1">{pct(latestRun.metrics.f1)}</StripCell>
                </div>

                {selectedRunQuery.isFetching && selectedRunId ? (
                  <TableSkeleton rows={4} cols={7} />
                ) : report?.cases?.length ? (
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead>
                        <tr>
                          <th>Case</th>
                          <th>State</th>
                          <th className="tz-num">TP</th>
                          <th className="tz-num">FP</th>
                          <th className="tz-num">FN</th>
                          <th className="tz-num">Suppressed</th>
                          <th className="tz-num">F1</th>
                        </tr>
                      </thead>
                      <tbody>{report.cases.map((item) => <CaseRow key={item.case_id} item={item} />)}</tbody>
                    </table>
                  </div>
                ) : (
                  <p className="an-hint" style={{ padding: 14 }}>Select a run to load full case-level report.</p>
                )}
              </>
            ) : (
              <EmptyBlock icon={ShieldCheck} title="No benchmark evidence yet" text="No benchmark evidence is persisted yet." />
            )}
          </section>
        </div>

        <aside className="an-stack">
          <Card
            title="Run accuracy gate"
            icon={Play}
            sub="Run bundled benchmark exports or import live lab reports from CI."
            aside={
              <button type="button" className="tz-btn" onClick={() => queryClient.invalidateQueries({ queryKey: ['benchmarks'] })}>
                <RefreshCw /> Refresh
              </button>
            }
          >
            <div className="an-form">
              {datasetsQuery.isLoading ? (
                <PanelSkeleton rows={3} title={false} />
              ) : datasets.length === 0 ? (
                <p className="an-hint">No datasets available.</p>
              ) : (
                <div className="an-stack" style={{ gap: 8 }} role="group" aria-label="Dataset">
                  {datasets.map((dataset) => (
                    <DatasetCard
                      key={dataset.dataset_id}
                      dataset={dataset}
                      selected={selectedDataset === dataset.dataset_id}
                      onSelect={() => setSelectedDataset(dataset.dataset_id)}
                    />
                  ))}
                </div>
              )}

              <div className="tz-grid2">
                <GateInput label="Min precision" value={gate.min_precision} onChange={(value) => setGate((prev) => ({ ...prev, min_precision: value }))} />
                <GateInput label="Min recall" value={gate.min_recall} onChange={(value) => setGate((prev) => ({ ...prev, min_recall: value }))} />
                <GateInput label="Min F1" value={gate.min_f1} onChange={(value) => setGate((prev) => ({ ...prev, min_f1: value }))} />
                <GateInput label="Max FP rate" value={gate.max_false_positive_rate} onChange={(value) => setGate((prev) => ({ ...prev, max_false_positive_rate: value }))} />
              </div>
              <label className="tz-field" style={{ marginBottom: 0 }}>
                <span>Evidence tier</span>
                <select value={gate.min_evidence_tier} onChange={(event) => setGate((prev) => ({ ...prev, min_evidence_tier: event.target.value as any }))}>
                  <option value="weak">weak</option>
                  <option value="probable">probable</option>
                  <option value="confirmed">confirmed</option>
                </select>
              </label>

              <div className="an-row">
                <button type="button" className="tz-btn" data-tone="primary" style={{ height: 36, flex: 1 }} onClick={() => startMutation.mutate()} disabled={!selectedDataset || startMutation.isPending}>
                  <Play /> {startMutation.isPending ? 'Running...' : 'Run Gate'}
                </button>
                {latestRun ? (
                  <a href={benchmarksApi.exportUrl(latestRun.run_id)} className="tz-btn" style={{ height: 36 }}>
                    <Download /> Export Latest
                  </a>
                ) : null}
              </div>
            </div>
          </Card>

          <Card title="Import live proof" icon={Upload} sub="Paste a benchmark report exported by CI or a lab run.">
            <div className="an-form">
              <label className="tz-field" style={{ marginBottom: 0 }}>
                <span>Source label</span>
                <input value={importLabel} onChange={(event) => setImportLabel(event.target.value)} />
              </label>
              <label className="tz-field" style={{ marginBottom: 0 }}>
                <span>Benchmark report JSON</span>
                <textarea
                  value={importText}
                  onChange={(event) => setImportText(event.target.value)}
                  rows={8}
                  className="tz-mono"
                  placeholder='{"benchmark_name":"live-lab","counts":{},"metrics":{},"passed":true}'
                />
              </label>
              <button type="button" className="tz-btn" style={{ height: 36 }} onClick={() => importMutation.mutate()} disabled={!importText.trim() || !importLabel.trim() || importMutation.isPending}>
                <FileJson /> {importMutation.isPending ? 'Saving...' : 'Save Imported Report'}
              </button>
            </div>
          </Card>
        </aside>
      </div>
    </div>
  );
}
