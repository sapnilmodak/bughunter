'use client';

import { useParams, useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { purpleTeamApi } from '@/lib/api/purple-team';
import Link from 'next/link';
import { ArrowLeft, Swords } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import {
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  StripCell,
  StripSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

export default function PurpleTeamScenarioDetailPage() {
  const params = useParams();
  const id = typeof params.id === 'string' ? params.id : '';
  const router = useRouter();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['purple-team-scenario', id],
    queryFn: () => purpleTeamApi.getScenario(id),
    enabled: !!id,
  });

  const s = data?.scenario;
  const tactics = s ? Array.from(new Set(s.phases.map((p) => p.mitre_tactic_id))) : [];
  const auto = s ? s.phases.filter((p) => p.execution_kind && p.execution_kind !== 'manual').length : 0;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Purple Team', 'Scenario']}
        title={s?.name ?? 'Scenario'}
        icon={Swords}
        subtitle={s?.description}
        actions={
          <>
            <Link href="/purple-team" className="tz-btn" aria-label="Back to purple team">
              <ArrowLeft /> Back
            </Link>
            {s && (
              <button type="button" className="tz-btn" data-tone="primary" onClick={() => router.push(`/purple-team`)}>
                Start from list
              </button>
            )}
          </>
        }
      />

      {isLoading ? (
        <>
          <StripSkeleton cells={4} />
          <PanelSkeleton rows={8} minHeight={260} />
        </>
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load scenario" message={errMsg(error, 'Failed to load scenario')} onRetry={() => refetch()} />
        </section>
      ) : !s ? (
        <section className="tz-card">
          <EmptyBlock icon={Swords} title="Scenario not found" />
        </section>
      ) : (
        <>
          <div className="tz-strip" aria-label="Scenario summary">
            <StripCell label="Phases">{s.phases.length}</StripCell>
            <StripCell label="MITRE tactics">{tactics.length}</StripCell>
            <StripCell label="Automated phases" sub="engine-backed">{auto}</StripCell>
            <StripCell label="Source" small>{s.is_builtin ? 'Built-in' : 'Custom'}</StripCell>
          </div>

          <section className="tz-card">
            <header className="tz-card-head">
              <div>
                <h2 className="tz-card-title">Phases</h2>
                <p className="tz-card-sub">Executed in order; each phase can link a binary analysis and notes.</p>
              </div>
            </header>
            <ol className="an-timeline" style={{ padding: '14px 16px' }}>
              {s.phases.map((p, i) => (
                <li key={p.phase_id} style={{ ['--st' as string]: 'var(--accent)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <span style={{ fontWeight: 500, color: 'rgb(var(--c-text))' }}>{i + 1}. {p.title}</span>
                    <Tag tone="blue">{p.mitre_tactic_id}</Tag>
                    {p.mitre_technique_id && <Tag tone="blue">{p.mitre_technique_id}</Tag>}
                    {p.execution_kind && p.execution_kind !== 'manual' && <Tag tone="accent">auto: {p.execution_kind}</Tag>}
                  </div>
                  <p className="an-item-sub">{p.description}</p>
                  <span className="when">Suggested profile: {p.recommended_analysis_profile}</span>
                </li>
              ))}
            </ol>
          </section>
        </>
      )}
    </div>
  );
}
