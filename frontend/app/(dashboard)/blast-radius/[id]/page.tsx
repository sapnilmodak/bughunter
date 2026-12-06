'use client';

import { use, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { Flame, GitBranch, Info, ShieldAlert } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { blastRadiusApi, type BzBehaviorKind } from '@/lib/api/blast-radius';
import type { RsPathSummary } from '@/lib/api/reasoning';
import { asArray } from '@/lib/utils/asArray';
import {
  Callout,
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  SeverityChip,
  StatusDot,
  StripCell,
  Tag,
  errMsg,
  normSeverity,
} from '@/components/features/analysis-kit';

/** Literal, derived-from-the-field-name labels only — never a fabricated MITRE tactic name. */
const KIND_LABELS: Record<string, string> = {
  crash_dos: 'Crash / denial of service',
  credential_access_attempt: 'Credential access attempt',
  persistence_write: 'Persistence write',
  privilege_escalation_attempt: 'Privilege escalation attempt',
  network_connect: 'Network connect',
  process_exec: 'Process execution',
  file_write_sensitive: 'Sensitive file write',
};

function kindLabel(kind: BzBehaviorKind): string {
  return KIND_LABELS[kind] || String(kind).replace(/_/g, ' ');
}

function summaryText(summary: Record<string, any> | null): string | null {
  if (!summary || typeof summary !== 'object') return null;
  const v = (summary as Record<string, unknown>).text ?? (summary as Record<string, unknown>).note ?? (summary as Record<string, unknown>).description;
  return typeof v === 'string' && v ? v : null;
}

/** behavior.detail is a parsed JSON object from the backend (siorf.blast_radius.service: jl(b["detail"])),
 *  never a plain string - render it as a short, readable line instead of passing an object into JSX
 *  (which React throws on) or dumping raw JSON. */
function behaviorDetailText(detail: Record<string, any> | string | null | undefined): string {
  if (detail == null) return '';
  if (typeof detail === 'string') return detail;
  if (typeof detail === 'object') {
    const entries = Object.entries(detail).filter(([, v]) => v !== null && v !== undefined && v !== '');
    if (!entries.length) return '';
    return entries.map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join(' · ');
  }
  return String(detail);
}

export default function BlastRadiusDetailPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const router = useRouter();
  const [ws, setWs] = useState('');
  const [openPath, setOpenPath] = useState<string | null>(null);

  useEffect(() => {
    try { setWs(window.sessionStorage.getItem('ic.ws') || ''); } catch { /* storage unavailable */ }
  }, []);

  const q = useQuery({
    queryKey: ['bz', ws, 'correlation', params.id],
    queryFn: () => blastRadiusApi.getCorrelation(ws, params.id),
    enabled: Boolean(ws),
  });

  if (!ws) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Malware Blast Radius', 'Correlation']} title="Correlation" icon={Flame} />
        <section className="tz-card">
          <EmptyBlock icon={Info} title="No workspace selected" text="Open this correlation from the Blast Radius list so a workspace is set, or pick one there first.">
            <button type="button" className="tz-btn" onClick={() => router.push('/blast-radius')}>Back to Blast Radius</button>
          </EmptyBlock>
        </section>
      </div>
    );
  }

  if (q.isLoading) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Malware Blast Radius', 'Correlation']} title="Correlation" icon={Flame} />
        <PanelSkeleton rows={8} minHeight={260} />
      </div>
    );
  }

  if (q.isError || !q.data) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Malware Blast Radius', 'Correlation']} title="Correlation" icon={Flame} />
        <section className="tz-card">
          <ErrorBlock title="Could not load this correlation" message={errMsg(q.error, 'Unknown error')} onRetry={() => q.refetch()} />
        </section>
      </div>
    );
  }

  const { correlation, behaviors, analysis, paths: rawPaths } = q.data;
  // The API returns `paths` as null (no analysis yet) or {total, items} - never a bare array. Normalize
  // once here so every other use below can safely treat `paths` as RsPathSummary[].
  const paths = asArray<RsPathSummary>(rawPaths);
  const note = summaryText(correlation.summary);
  const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const topBehaviorSeverity = behaviors
    .map((b) => normSeverity(b.severity))
    .sort((a, b) => (SEV_RANK[a] ?? 9) - (SEV_RANK[b] ?? 9))[0];

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Malware Blast Radius', correlation.correlation_id]}
        title="Blast radius correlation"
        icon={Flame}
        subtitle={`Binary analysis ${correlation.binary_analysis_id} correlated against asset ${correlation.asset_id}.`}
        actions={<button type="button" className="tz-btn" onClick={() => router.push('/blast-radius')}>Back to list</button>}
      />

      <div className="tz-strip" aria-label="Correlation summary">
        <StripCell label="Status"><StatusDot status={correlation.status} /></StripCell>
        <StripCell label="Behaviors">{behaviors.length}</StripCell>
        <StripCell label="Top severity">{behaviors.length ? <SeverityChip severity={topBehaviorSeverity} /> : <span className="tz-muted">-</span>}</StripCell>
        <StripCell label="Paths">{paths.length}</StripCell>
        <StripCell label="Created"><RelTime value={correlation.created_at} seconds /></StripCell>
      </div>

      {note && <Callout tone="amber">{note}</Callout>}

      {correlation.status === 'no_behaviors' ? (
        <section className="tz-card">
          <EmptyBlock
            icon={ShieldAlert}
            title="Nothing to correlate"
            text="No attacker-relevant behavior was extracted from this sample — nothing to correlate. This means the analysis found no crash/DoS, credential access, persistence, privilege escalation, network, process-execution or sensitive-file-write behavior, not that the sample is safe."
          />
        </section>
      ) : (
        <>
          <Card title="Extracted behavior" icon={ShieldAlert} sub={`${behaviors.length} behavior(s) found in the binary analysis`}>
            {behaviors.length === 0 ? (
              <EmptyBlock icon={ShieldAlert} title="No behaviors recorded" />
            ) : (
              <div className="an-stack" style={{ gap: 8 }}>
                {behaviors.map((b) => (
                  <div key={b.behavior_id} className="an-item" data-sev={normSeverity(b.severity)}>
                    <div className="an-item-head">
                      <span className="an-item-title">{b.mitre_technique} &middot; {kindLabel(b.kind)}</span>
                      <SeverityChip severity={b.severity} />
                    </div>
                    <p className="an-item-sub">{behaviorDetailText(b.detail)}</p>
                    <p className="an-item-sub" style={{ fontSize: 11 }}>
                      Source: {b.source} &middot; <RelTime value={b.created_at} seconds />
                    </p>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card
            title="Attack paths from this asset"
            icon={GitBranch}
            sub={
              analysis
                ? `Reasoning analysis ${analysis.analysis_id}: ${paths.length} path(s) found.`
                : 'No reasoning analysis is attached to this correlation yet.'
            }
          >
            {!analysis ? (
              <EmptyBlock icon={GitBranch} title="No attack-path analysis attached" />
            ) : paths.length === 0 ? (
              <EmptyBlock icon={GitBranch} title="No path was found" text="No path was found from this asset to any objective. That means none was derivable from the collected data, not that none exists." />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead>
                    <tr>
                      <th>Priority</th>
                      <th>Objective</th>
                      <th>Entry</th>
                      <th>Hops</th>
                      <th>Status</th>
                      <th>Evidence</th>
                      <th>Review</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paths.map((p: RsPathSummary) => (
                      <PathRow key={p.path_id} path={p} open={openPath === p.path_id} onToggle={() => setOpenPath(openPath === p.path_id ? null : p.path_id)} />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  );
}

function PathRow({ path, open, onToggle }: { path: RsPathSummary; open: boolean; onToggle: () => void }) {
  return (
    <>
      <tr className="tz-row" tabIndex={0} aria-expanded={open} onClick={onToggle} onKeyDown={(e) => { if (e.key === 'Enter') onToggle(); }}>
        <td><Tag tone={path.level === 'critical' || path.level === 'high' ? 'red' : path.level === 'medium' ? 'amber' : undefined}>{path.level} &middot; {path.score}</Tag></td>
        <td style={{ maxWidth: 320 }}><span className="tz-ellipsis" title={path.goal}>{path.goal}</span></td>
        <td style={{ maxWidth: 220 }}><span className="tz-ellipsis" title={path.entry}>{path.entry}</span></td>
        <td>{path.hops}</td>
        <td><StatusDot status={path.status} /></td>
        <td style={{ fontSize: 12 }}>{path.assessment.evidence_confidence}</td>
        <td><StatusDot status={path.review_status} /></td>
      </tr>
      {open && (
        <tr>
          <td colSpan={7}>
            <div className="an-item" style={{ margin: '4px 0 10px' }}>
              <p className="an-section-title">Steps</p>
              <ol style={{ margin: '4px 0 10px', paddingLeft: 18, fontSize: 13 }}>
                {path.steps.map((s, i) => <li key={i}>{s}</li>)}
              </ol>
              <p className="an-section-title">Assessment</p>
              <dl className="tz-kv">
                <dt>Evidence confidence</dt><dd>{path.assessment.evidence_confidence}</dd>
                <dt>Logical feasibility</dt><dd>{path.assessment.logical_feasibility}</dd>
                <dt>Environmental applicability</dt><dd>{path.assessment.environmental_applicability}</dd>
                <dt>Potential impact</dt><dd>{path.assessment.potential_impact}</dd>
              </dl>
              {path.assessment.uncertainty.assumptions.length > 0 && (
                <p className="an-item-sub">Assumptions: {path.assessment.uncertainty.assumptions.join('; ')}</p>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
