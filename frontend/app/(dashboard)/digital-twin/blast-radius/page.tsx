'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { AlertTriangle, Flame, Info, Shield, ShieldOff, XCircle } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import {
  digitalTwinApi,
  DT_BLAST_RADIUS_ENTITY_KINDS,
  type DtBlastRadiusAssessment,
  type DtBlastRadiusEntityKind,
  type DtTwin,
} from '@/lib/api/digital-twin';
import { asArray } from '@/lib/utils/asArray';
import {
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

/** This is the DIGITAL TWIN blast-radius assessment (POST /digital-twin/blast-radius, dispatches
 *  across identity-graph / malware-correlation / business-service-dependency / not-modeled
 *  engines — siorf/digital_twin/twin_blast_radius.py). It is a DIFFERENT, separate feature from the
 *  existing /blast-radius malware-correlation explorer built earlier this session — do not confuse
 *  the two or reuse that page's code. */

type Outcome = 'engine_ran' | 'insufficient_data' | 'not_modeled' | 'error';

function outcomeOf(a: DtBlastRadiusAssessment | undefined): Outcome | null {
  if (!a) return null;
  if (a.result?.status === 'not_modeled') return 'not_modeled';
  if (a.result?.status === 'insufficient_data') return 'insufficient_data';
  return 'engine_ran';
}

const OUTCOME_META: Record<Outcome, { label: string; tone: 'green' | 'amber' | 'red'; icon: typeof Shield; text: string }> = {
  engine_ran: { label: 'Real engine ran', tone: 'green', icon: Shield, text: 'A real reachability engine ran against real data for this entity.' },
  insufficient_data: { label: 'Insufficient data', tone: 'amber', icon: Info, text: 'This entity kind is in scope, but the dependency/graph data this engine needs does not exist yet for it.' },
  not_modeled: { label: 'Not modeled', tone: 'amber', icon: ShieldOff, text: 'No model of this entity kind exists anywhere in this platform — never fabricated.' },
  error: { label: 'Error', tone: 'red', icon: XCircle, text: 'The assessment request itself failed.' },
};

export default function DigitalTwinBlastRadiusPage() {
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');

  useEffect(() => {
    try { setWs(window.sessionStorage.getItem('ic.ws') || ''); } catch { /* storage unavailable */ }
  }, []);

  const { data: wsList } = useQuery({ queryKey: ['dt', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id); }, [ws, wsList]);
  const pickWs = (v: string) => { setWs(v); setTwinId(''); try { window.sessionStorage.setItem('ic.ws', v); } catch { /* ignore */ } };

  const models = useQuery({
    queryKey: ['dt', ws, 'models'],
    queryFn: () => digitalTwinApi.listModels(ws),
    enabled: Boolean(ws),
  });
  useEffect(() => {
    if (!twinId && models.data?.items?.length) setTwinId(models.data.items[0].twin_id);
  }, [twinId, models.data]);

  const [entityKind, setEntityKind] = useState<DtBlastRadiusEntityKind>('asset');
  const [entityId, setEntityId] = useState('');

  const assess = useMutation({
    mutationFn: () => digitalTwinApi.createBlastRadius(ws, { twin_id: twinId, entity_kind: entityKind, entity_id: entityId.trim() }),
  });

  const outcome: Outcome | null = assess.isError ? 'error' : outcomeOf(assess.data);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Digital Twin', 'Blast Radius Explorer']}
        title="Blast Radius Explorer"
        icon={Flame}
        subtitle="Twin-scoped blast-radius assessment. Dispatches to whichever real engine applies to the entity kind — identity-graph reachability, an existing malware correlation, or a business-service dependency lookup — and is honest about the two cases where no real engine can run (insufficient data vs. not modeled)."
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
        title="How dispatch works"
        steps={[
          { label: 'Pick entity', hint: 'asset / identity / business_service / network_segment / cloud_environment' },
          { label: 'Dispatch', hint: 'Backend picks the real engine for that kind, never a generic one' },
          { label: 'Read the outcome', hint: 'A real result, insufficient_data, not_modeled or an error — never collapsed into one state' },
        ]}
      />

      {!ws && (
        <section className="tz-card">
          <EmptyBlock icon={Info} title="No workspace selected" text="Pick a workspace above, or create one under Workspaces first." />
        </section>
      )}

      {ws && (
        <Card title="Digital twin model" icon={Shield} sub="A blast-radius assessment is always scoped to one digital twin model">
          {models.isLoading ? (
            <PanelSkeleton rows={2} title={false} />
          ) : models.isError ? (
            <ErrorBlock title="Could not load digital twin models" message={errMsg(models.error, 'Unknown error')} onRetry={() => models.refetch()} />
          ) : !models.data?.items?.length ? (
            <EmptyBlock icon={Info} title="No digital twin models in this workspace" text="Create one from the Digital Twin registry first." />
          ) : (
            <label className="flex items-center gap-2 text-sm text-text-secondary">Model
              <select
                aria-label="Digital twin model"
                value={twinId}
                onChange={(e) => setTwinId(e.target.value)}
                className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
              >
                {models.data.items.map((t: DtTwin) => <option key={t.twin_id} value={t.twin_id}>{t.name} ({t.twin_type})</option>)}
              </select>
            </label>
          )}
        </Card>
      )}

      {ws && twinId && (
        <Card title="Assess blast radius" icon={Flame}>
          <form
            className="an-opts"
            style={{ gridTemplateColumns: 'repeat(2, minmax(0,1fr)) auto', alignItems: 'end' }}
            onSubmit={(e) => { e.preventDefault(); if (entityId.trim()) assess.mutate(); }}
          >
            <label className="flex flex-col gap-1 text-xs text-text-secondary">Entity kind
              <select
                value={entityKind}
                onChange={(e) => setEntityKind(e.target.value as DtBlastRadiusEntityKind)}
                className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
              >
                {DT_BLAST_RADIUS_ENTITY_KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs text-text-secondary">Entity id
              <input
                type="text"
                value={entityId}
                onChange={(e) => setEntityId(e.target.value)}
                placeholder="asset_id / identity key / service_id"
                aria-label="Entity id"
                className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
              />
            </label>
            <button type="submit" className="tz-btn" disabled={!entityId.trim() || assess.isPending}>
              {assess.isPending ? 'Assessing…' : 'Assess'}
            </button>
          </form>

          {outcome && (
            <div className="an-callout" data-tone={OUTCOME_META[outcome].tone} role={outcome === 'error' ? 'alert' : undefined} style={{ marginTop: 14 }}>
              {(() => { const Icon = OUTCOME_META[outcome].icon; return <Icon aria-hidden />; })()}
              <div style={{ minWidth: 0 }}>
                <b>{OUTCOME_META[outcome].label}</b>
                <p style={{ margin: '2px 0 0' }}>{OUTCOME_META[outcome].text}</p>
              </div>
            </div>
          )}

          {assess.isError && <ErrorBlock title="Blast-radius request failed" message={errMsg(assess.error, 'Unknown error')} />}

          {assess.data && outcome === 'not_modeled' && (
            <EmptyBlock icon={ShieldOff} title="Not modeled" text={String(assess.data.result.reason ?? 'No model exists for this entity kind.')} />
          )}

          {assess.data && outcome === 'insufficient_data' && (
            <EmptyBlock icon={Info} title="Insufficient data" text={String(assess.data.result.reason ?? 'The data this engine needs does not exist yet.')} />
          )}

          {assess.data && outcome === 'engine_ran' && (
            <EngineResult assessment={assess.data} />
          )}

          {assess.data && (
            <p className="an-item-sub" style={{ fontSize: 11, marginTop: 10 }}>
              Assessment id: <span className="tz-mono">{assess.data.assessment_id}</span> — recorded below for later lookup.
            </p>
          )}
        </Card>
      )}

      {ws && <LookupById ws={ws} />}
    </div>
  );
}

/** GET /blast-radius/{id} - there is no list-all-assessments route, so a past assessment is only
 *  reachable by the id it was created with (shown above right after a real Assess call). */
function LookupById({ ws }: { ws: string }) {
  const [id, setId] = useState('');
  const [submittedId, setSubmittedId] = useState('');
  const lookup = useQuery({
    queryKey: ['dt', ws, 'blast-radius', submittedId],
    queryFn: () => digitalTwinApi.getBlastRadius(ws, submittedId),
    enabled: Boolean(ws && submittedId),
  });
  return (
    <Card title="Look up a previous assessment" icon={Flame} sub="GET /blast-radius/{id} - no list-all route exists, so paste the id a past assessment was created with.">
      <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); if (id.trim()) setSubmittedId(id.trim()); }}>
        <input
          type="text"
          value={id}
          onChange={(e) => setId(e.target.value)}
          placeholder="assessment_id"
          aria-label="Assessment id"
          className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary tz-mono"
        />
        <button type="submit" className="tz-btn" disabled={!id.trim()}>Look up</button>
      </form>
      {lookup.isLoading && <PanelSkeleton rows={2} title={false} />}
      {lookup.isError && <ErrorBlock title="Could not load this assessment" message={errMsg(lookup.error, 'Unknown error')} onRetry={() => lookup.refetch()} />}
      {lookup.data && (() => {
        const o: Outcome = lookup.data.result?.status === 'not_modeled' ? 'not_modeled' : lookup.data.result?.status === 'insufficient_data' ? 'insufficient_data' : 'engine_ran';
        return (
          <div style={{ marginTop: 10 }}>
            <div className="an-callout" data-tone={OUTCOME_META[o].tone}>
              {(() => { const Icon = OUTCOME_META[o].icon; return <Icon aria-hidden />; })()}
              <p style={{ margin: 0 }}><b>{OUTCOME_META[o].label}</b> — {lookup.data.entity_kind} <span className="tz-mono">{lookup.data.entity_id}</span></p>
            </div>
            {o === 'engine_ran' && <EngineResult assessment={lookup.data} />}
          </div>
        );
      })()}
    </Card>
  );
}

function EngineResult({ assessment }: { assessment: DtBlastRadiusAssessment }) {
  const r = assessment.result;
  return (
    <div className="an-stack" style={{ gap: 10, marginTop: 14 }}>
      <div className="tz-strip" aria-label="Engine summary">
        <div className="tz-strip-cell"><span className="tz-strip-label">Underlying engine</span><Tag tone="blue">{assessment.underlying_engine ?? 'unknown'}</Tag></div>
        <div className="tz-strip-cell">
          <span className="tz-strip-label">Confidence</span>
          <b>{assessment.confidence !== null ? assessment.confidence : <span className="tz-muted">not computed</span>}</b>
        </div>
        <div className="tz-strip-cell"><span className="tz-strip-label">Assessed</span><RelTime value={assessment.created_at} seconds /></div>
      </div>
      {typeof r.confidence_note === 'string' && (
        <p className="an-item-sub" style={{ fontSize: 12 }}><Info className="inline h-3 w-3" aria-hidden /> {r.confidence_note}</p>
      )}
      {typeof r.note === 'string' && (
        <p className="an-item-sub" style={{ fontSize: 12 }}><Info className="inline h-3 w-3" aria-hidden /> {r.note}</p>
      )}

      {/* identity_graph engine, identity entity: {reach, scopes, unknown} */}
      {Array.isArray(r.reach) && (
        <>
          <p className="an-section-title">Reachable identities ({r.reach.length})</p>
          {r.reach.length === 0 ? (
            <EmptyBlock icon={Flame} title="Nothing reachable" text="No other identity is reachable from this one." />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead><tr><th>Identity</th><th>Kind</th><th>Level</th><th>Hops</th><th>Weakest edge</th></tr></thead>
                <tbody>
                  {r.reach.map((x: Record<string, any>, i: number) => (
                    <tr key={i} className="tz-row">
                      <td><span className="tz-ellipsis tz-mono" title={x.identity}>{x.name ?? x.identity}</span></td>
                      <td>{x.kind}</td>
                      <td><Tag tone={x.level === 'direct' ? 'red' : x.level === 'conditional' ? 'amber' : undefined}>{x.level}</Tag></td>
                      <td>{x.hops}</td>
                      <td>{x.weakest_edge}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {Array.isArray(r.unknown) && r.unknown.length > 0 && (
            <p className="an-item-sub" style={{ fontSize: 12 }}>
              <AlertTriangle className="inline h-3 w-3" aria-hidden /> {r.unknown.length} unresolved reference(s) encountered while computing scope: {asArray<string>(r.unknown).join(', ')}
            </p>
          )}
          {Array.isArray(r.scopes) && (
            <p className="an-item-sub" style={{ fontSize: 12 }}>{r.scopes.length} effective permission scope(s) found across the reachable set.</p>
          )}
        </>
      )}

      {/* identity_graph engine, asset fallback: attack-path analysis summary */}
      {typeof r.paths === 'number' && (
        <>
          <p className="an-section-title">Attack-path analysis from this asset</p>
          <div className="tz-strip" aria-label="Attack path summary">
            <div className="tz-strip-cell"><span className="tz-strip-label">Paths found</span><b>{r.paths}</b></div>
            <div className="tz-strip-cell"><span className="tz-strip-label">Nodes visited</span><b>{r.nodes_visited ?? <span className="tz-muted">-</span>}</b></div>
            <div className="tz-strip-cell"><span className="tz-strip-label">Truncated</span><Tag tone={r.truncated ? 'amber' : 'green'}>{String(Boolean(r.truncated))}</Tag></div>
          </div>
          {r.by_level && (
            <div className="an-bars">
              {Object.entries(r.by_level as Record<string, number>).map(([lvl, n]) => (
                <div key={lvl} className="an-bar-row">
                  <span>{lvl}</span>
                  <div className="tz-meter"><i style={{ width: `${Math.min(100, (n / Math.max(1, r.paths)) * 100)}%` }} /></div>
                  <b>{n}</b>
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {/* malware_correlation engine: reused bz_correlations detail */}
      {r.correlation && (
        <>
          <p className="an-section-title">Reused malware-correlation result</p>
          <dl className="tz-kv">
            <dt>Correlation id</dt><dd>{r.correlation.correlation_id}</dd>
            <dt>Binary analysis</dt><dd>{r.correlation.binary_analysis_id}</dd>
            <dt>Status</dt><dd>{r.correlation.status}</dd>
            <dt>Behaviors</dt><dd>{Array.isArray(r.behaviors) ? r.behaviors.length : 0}</dd>
          </dl>
        </>
      )}
    </div>
  );
}
