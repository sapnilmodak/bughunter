'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { Flame, GitBranch, ShieldAlert } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import { blastRadiusApi, type BzCorrelation } from '@/lib/api/blast-radius';
import {
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  StatusDot,
  Tag,
  TableSkeleton,
  errMsg,
} from '@/components/features/analysis-kit';

/** Reads a numeric field out of a correlation's free-form `summary` blob without trusting its shape. */
function summaryNumber(summary: BzCorrelation['summary'], key: string): number | null {
  const v = summary && typeof summary === 'object' ? (summary as Record<string, unknown>)[key] : undefined;
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

/** Reads a string-array field (e.g. behavior_kinds) out of the summary blob, defensively. */
function summaryList(summary: BzCorrelation['summary'], key: string): string[] {
  const v = summary && typeof summary === 'object' ? (summary as Record<string, unknown>)[key] : undefined;
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

export default function BlastRadiusListPage() {
  const router = useRouter();
  const [ws, setWs] = useState('');

  useEffect(() => {
    try { setWs(window.sessionStorage.getItem('ic.ws') || ''); } catch { /* storage unavailable */ }
  }, []);

  const { data: wsList } = useQuery({ queryKey: ['bz', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id); }, [ws, wsList]);

  const list = useQuery({
    queryKey: ['bz', ws, 'correlations'],
    queryFn: () => blastRadiusApi.listCorrelations(ws),
    enabled: Boolean(ws),
  });

  const pickWs = (v: string) => { setWs(v); try { window.sessionStorage.setItem('ic.ws', v); } catch { /* ignore */ } };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Malware Blast Radius']}
        title="Malware Blast Radius"
        icon={Flame}
        subtitle="Correlates a completed binary analysis' extracted attacker-relevant behavior (credential access, persistence, privilege escalation, network egress) against an asset in the identity/asset graph, then runs Attack Path Reasoning from that asset as the assumed foothold. A correlation with no extracted behavior stays honestly empty rather than fabricating a path."
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select
              aria-label="Workspace"
              value={ws}
              onChange={(e) => pickWs(e.target.value)}
              className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
            >
              {(wsList?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
        }
      />
      <StepRibbon
        title="Blast radius correlation"
        steps={[
          { label: 'Correlate', hint: 'Pick a completed binary analysis + a target asset' },
          { label: 'Extract', hint: 'Attacker-relevant behavior pulled from the sample' },
          { label: 'Reason', hint: 'Attack Path Reasoning runs from that asset as foothold' },
        ]}
      />

      {!ws && (
        <section className="tz-card">
          <EmptyBlock icon={Flame} title="No workspace selected" text="Pick a workspace above, or create one under Workspaces first." />
        </section>
      )}

      {ws && list.isLoading && <TableSkeleton rows={6} cols={6} />}

      {ws && list.isError && (
        <section className="tz-card">
          <ErrorBlock title="Could not load correlations" message={errMsg(list.error, 'Unknown error')} onRetry={() => list.refetch()} />
        </section>
      )}

      {ws && !list.isLoading && !list.isError && (
        <Card title="Correlations" icon={GitBranch} sub={`${list.data?.length ?? 0} correlation(s) in this workspace`}>
          {!list.data?.length ? (
            <EmptyBlock icon={ShieldAlert} title="No correlations yet" text="Run one from a completed binary analysis' overview page (Correlate Blast Radius)." />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead>
                  <tr>
                    <th>Binary analysis</th>
                    <th>Asset</th>
                    <th>Status</th>
                    <th>Behaviors</th>
                    <th>Behavior kinds</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {list.data.map((c) => {
                    // Backend summary shape (siorf/blast_radius/service.py): {behaviors: <count>, behavior_kinds: [...]}
                    // for a completed correlation, or {note, behaviors: 0} when nothing attacker-relevant was found.
                    const behaviorCount = summaryNumber(c.summary, 'behaviors');
                    const behaviorKinds = summaryList(c.summary, 'behavior_kinds');
                    return (
                      <tr
                        key={c.correlation_id}
                        className="tz-row"
                        tabIndex={0}
                        onClick={() => router.push(`/blast-radius/${c.correlation_id}`)}
                        onKeyDown={(e) => { if (e.key === 'Enter') router.push(`/blast-radius/${c.correlation_id}`); }}
                      >
                        <td><span className="tz-ellipsis tz-mono" title={c.binary_analysis_id}>{c.binary_analysis_id}</span></td>
                        <td><span className="tz-ellipsis tz-mono" title={c.asset_id}>{c.asset_id}</span></td>
                        <td><StatusDot status={c.status} /></td>
                        <td>{behaviorCount !== null ? <Tag>{behaviorCount}</Tag> : <span className="tz-muted">-</span>}</td>
                        <td>
                          {behaviorKinds.length ? (
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                              {behaviorKinds.map((k) => <Tag key={k}>{k}</Tag>)}
                            </div>
                          ) : (
                            <span className="tz-muted">-</span>
                          )}
                        </td>
                        <td><RelTime value={c.created_at} seconds /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
