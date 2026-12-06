'use client';

import { ConsoleHeader, StepRibbon } from '@/components/console';
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, TestTube } from 'lucide-react';
import { fpTrackingApi } from '@/lib/api/fp-tracking';
import { useAuthStore } from '@/lib/store/authStore';
import { useUIStore } from '@/lib/store/uiStore';
import {
  Card,
  Chips,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  SearchBox,
  StripCell,
  StripSkeleton,
  TableSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

function formatTime(value?: number) {
  if (!value) return 'Never';
  return new Date(value * 1000).toLocaleString();
}

function rateColor(rate: number) {
  if (rate === 0) return 'var(--green)';
  if (rate < 0.25) return 'var(--amber)';
  return 'var(--red)';
}

interface RateRow {
  vuln_class: string;
  total_runs: number;
  false_positives: number;
  false_negatives: number;
  mismatch_rate: number;
}

/** Detection mismatch rate per vulnerability class: ranked bars, with the
 *  false-positive / false-negative split shown directly. */
function MismatchChart({ data }: { data: RateRow[] }) {
  if (data.length === 0) return null;
  const sorted = [...data].sort((a, b) => b.mismatch_rate - a.mismatch_rate);
  return (
    <div className="an-stack" style={{ gap: 12 }} role="img" aria-label="Detection mismatch rate by vulnerability class">
      {sorted.map((row) => (
        <div key={row.vuln_class} style={{ display: 'grid', gridTemplateColumns: 'minmax(110px, 200px) minmax(0, 1fr) 56px', gap: 12, alignItems: 'center', fontSize: 12.5 }}>
          <span title={`${row.vuln_class} (${row.total_runs} runs)`} style={{ minWidth: 0 }}>
            <span className="tz-ellipsis" style={{ display: 'block', color: 'rgb(var(--c-text))' }}>{row.vuln_class}</span>
            <span className="tz-muted" style={{ fontSize: 11 }}>{row.total_runs} runs · FP {row.false_positives} · FN {row.false_negatives}</span>
          </span>
          <div className="tz-meter" style={{ ['--st' as string]: rateColor(row.mismatch_rate) }}>
            <i style={{ width: `${Math.max(row.mismatch_rate === 0 ? 0 : 2, Math.min(100, row.mismatch_rate * 100))}%` }} />
          </div>
          <b style={{ textAlign: 'right', fontVariantNumeric: 'tabular-nums', color: rateColor(row.mismatch_rate) }}>{(row.mismatch_rate * 100).toFixed(1)}%</b>
        </div>
      ))}
    </div>
  );
}

export default function FpTrackingPage() {
  const [query, setQuery] = useState('');
  const [match, setMatch] = useState('all');
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const role = useAuthStore((s) => s.user?.role);
  const canRun = role === 'admin';

  const rateQuery = useQuery({
    queryKey: ['fp-tracking', 'rate'],
    queryFn: () => fpTrackingApi.rate(),
  });

  const historyQuery = useQuery({
    queryKey: ['fp-tracking', 'history'],
    queryFn: () => fpTrackingApi.history({ limit: 50 }),
  });

  const runLabs = useMutation({
    mutationFn: () => fpTrackingApi.run(),
    onSuccess: (res) => {
      const failed = res.labs.filter((l) => l.status !== 'ok');
      if (res.recorded === 0) {
        addToast('No lab results were recorded. Check that lab fixtures are available in this deployment.', 'error');
      } else if (failed.length) {
        addToast(`Recorded ${res.recorded} results; ${failed.map((l) => `${l.vuln_class} (${l.status})`).join(', ')} did not run.`, 'info');
      } else {
        addToast(`Lab suite complete: ${res.recorded} results recorded.`, 'success');
      }
      void queryClient.invalidateQueries({ queryKey: ['fp-tracking'] });
    },
    onError: () => addToast('Could not run the regression lab suite.', 'error'),
  });

  const rates = rateQuery.data || [];
  const history = historyQuery.data || [];
  const mismatches = history.filter((r) => !r.matches_expected).length;
  const totalRuns = rates.reduce((n, r) => n + r.total_runs, 0);
  const weighted = totalRuns ? rates.reduce((n, r) => n + r.mismatch_rate * r.total_runs, 0) / totalRuns : 0;
  const q = query.trim().toLowerCase();
  const rows = useMemo(
    () =>
      history.filter(
        (r) =>
          (match === 'all' || (match === 'match' ? r.matches_expected : !r.matches_expected)) &&
          (!q || [r.test_id, r.vuln_class, r.expected_result, r.last_actual_result].join(' ').toLowerCase().includes(q))
      ),
    [history, match, q]
  );

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Regression / FP Tracking']}
        title="Regression / FP Tracking"
        icon={TestTube}
        subtitle="Tracks expected-vs-actual results from the intentionally-vulnerable lab test suite (tests/attack_engine/test_*_lab.py) over time, so drift in detection accuracy is visible before it reaches real scans."
        actions={canRun ? (
          <button type="button" className="tz-btn" data-tone="primary" disabled={runLabs.isPending} onClick={() => runLabs.mutate()}>
            <Play /> {runLabs.isPending ? 'Running labs...' : 'Run lab suite'}
          </button>
        ) : undefined}
      />
      <StepRibbon
        title="False-positive tracking"
        steps={[
          { label: 'Mark a verdict', hint: 'True or false positive, with a reason' },
          { label: 'Learn', hint: 'Rates are tracked per rule' },
          { label: 'Suppress', hint: 'Noisy rules stay out of the way' },
        ]}
      />

      {rateQuery.isLoading || historyQuery.isLoading ? (
        <StripSkeleton cells={4} />
      ) : (
        <div className="tz-strip" aria-label="FP tracking summary">
          <StripCell label="Vuln classes" sub="with recorded runs">{rates.length}</StripCell>
          <StripCell label="Lab runs" sub="across all classes">{totalRuns.toLocaleString()}</StripCell>
          <StripCell label="Weighted mismatch rate" sub="runs-weighted">
            <span style={{ color: rateColor(weighted) }}>{(weighted * 100).toFixed(1)}%</span>
          </StripCell>
          <StripCell label="Mismatches" sub={`in last ${history.length} runs`}>
            <span style={mismatches ? { color: 'var(--red)' } : undefined}>{mismatches}</span>
          </StripCell>
        </div>
      )}

      <div className="an-split is-wide-aside" style={{ gridTemplateColumns: 'minmax(0, 0.8fr) minmax(0, 1.6fr)' }}>
        <Card title="Detection mismatch rate by class" sub="Lower is better. FP = safe control wrongly flagged, FN = vulnerable case missed.">
          {rateQuery.isLoading ? (
            <PanelSkeleton rows={5} title={false} />
          ) : rateQuery.error ? (
            <ErrorBlock title="Could not load rates" message={errMsg(rateQuery.error, 'Failed to load FP rates')} onRetry={() => rateQuery.refetch()} />
          ) : rates.length === 0 ? (
            <p className="an-hint">{canRun ? 'No lab runs recorded yet. Use "Run lab suite" to populate this.' : 'No lab runs recorded yet. An administrator can run the lab suite to populate this.'}</p>
          ) : (
            <MismatchChart data={rates} />
          )}
        </Card>

        <section className="tz-card" style={{ minWidth: 0 }}>
          <header className="tz-card-head">
            <h2 className="tz-card-title">Recent lab runs</h2>
            <span className="tz-muted" style={{ fontSize: 12 }}>{rows.length} of {history.length}</span>
          </header>
          <div className="tz-toolbar">
            <SearchBox value={query} onChange={setQuery} placeholder="Filter by test or class..." ariaLabel="Filter lab runs" />
            <Chips
              label="Result"
              value={match}
              onChange={setMatch}
              options={[
                { id: 'all', label: 'All', count: history.length },
                { id: 'match', label: 'Match', count: history.length - mismatches, dot: { st: 'completed' } },
                { id: 'mismatch', label: 'Mismatch', count: mismatches, dot: { st: 'failed' } },
              ]}
            />
          </div>
          {historyQuery.isLoading ? (
            <TableSkeleton rows={8} cols={5} />
          ) : historyQuery.error ? (
            <ErrorBlock title="Could not load lab runs" message={errMsg(historyQuery.error, 'Failed to load lab runs')} onRetry={() => historyQuery.refetch()} />
          ) : rows.length === 0 ? (
            <EmptyBlock icon={TestTube} title={history.length ? 'No runs match these filters' : 'No lab runs recorded yet'} />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead>
                  <tr>
                    <th>Test</th>
                    <th>Class</th>
                    <th>Expected</th>
                    <th>Actual</th>
                    <th>Match</th>
                    <th>Last run</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((record) => (
                    <tr key={record.id} className="tz-row-static">
                      <td style={{ maxWidth: 200 }}><span className="tz-ellipsis tz-mono" title={record.test_id}>{record.test_id}</span></td>
                      <td>{record.vuln_class}</td>
                      <td>{record.expected_result}</td>
                      <td>{record.last_actual_result}</td>
                      <td><Tag tone={record.matches_expected ? 'green' : 'red'}>{record.matches_expected ? 'Match' : 'Mismatch'}</Tag></td>
                      <td style={{ whiteSpace: 'nowrap' }} title={formatTime(record.last_run_at)}>
                        {record.last_run_at ? <RelTime value={record.last_run_at} seconds /> : <span className="tz-muted">Never</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
