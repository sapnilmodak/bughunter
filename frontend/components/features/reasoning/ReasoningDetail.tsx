'use client';

/** Workspace overview and the stored record of one analysis, with the two integrity actions: reproduce and re-verify. */
import { ReactNode, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GitBranch, Layers, ShieldAlert } from 'lucide-react';
import { ConfirmDialog } from '@/components/admin/AdminKit';
import { StatTile } from '@/components/console';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Badge, Drawer, Empty, ErrorBox, KV, SEV, usePermissions } from '@/components/features/platform-audit/shared';
import { REASONING_PERMISSIONS as P, reasoningApi } from '@/lib/api/reasoning';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const msg = (e: unknown) => (e as Error)?.message || 'request failed';
const LINK = 'text-accent underline';
const BTN = 'rounded border border-neon-cyan/50 px-3 py-1.5 text-sm text-neon-cyan disabled:opacity-40';
const H = ({ children }: { children: ReactNode }) => <h3 className="mb-1 mt-4 text-sm font-medium">{children}</h3>;
const counts = (m: Record<string, number>) => Object.entries(m).map(([k, v]) => `${v} ${k.replace(/_/g, ' ').toLowerCase()}`).join(', ') || 'none';

/** GET /reasoning/overview */
export function ReasoningOverview({ ws, onDetails, onPaths, onRun }: { ws: string; onDetails: (id: string) => void; onPaths: (id: string) => void; onRun: () => void }) {
  const q = useQuery({ queryKey: ['rs', ws, 'overview'], queryFn: () => reasoningApi.overview(ws) });
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error || !q.data) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const l = d.latest;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <StatTile label="Analyses stored" value={d.analyses} icon={Layers} tone="blue" onClick={onRun} />
        <StatTile label="Baseline rules" value={d.rules.baseline} icon={GitBranch} tone="accent" />
        <StatTile label="Approved workspace rules" value={d.rules.workspace_approved} icon={ShieldAlert} tone="violet" />
      </div>
      <GlassCard>
        <h2 className="mb-2 font-heading text-text-primary">Latest analysis</h2>
        {!l ? <Empty>No analysis has been run in this workspace. <button type="button" className={LINK} onClick={onRun}>Run one</button>.</Empty> : (
          <>
            <dl>
              <KV label="Run at">{fmt(l.created_at)} by {l.created_by}</KV>
              <KV label="Paths">{l.summary.paths}</KV>
              <KV label="By status">{counts(l.summary.by_status)}</KV>
              <KV label="By priority">{counts(l.summary.by_level)}</KV>
              <KV label="Search limits reached">{l.summary.truncated.join(', ') || 'none'}</KV>
            </dl>
            <div className="mt-2 flex gap-4 text-sm"><button type="button" className={LINK} onClick={() => onDetails(l.analysis_id)}>Analysis details</button><button type="button" className={LINK} onClick={() => onPaths(l.analysis_id)}>Attack paths</button></div>
          </>
        )}
        <p className="mt-3 text-xs text-text-secondary">Engine {d.engine_version} · priority model {d.priority_version}</p>
      </GlassCard>
    </div>
  );
}

/** GET /analyses/{id}, POST /analyses/{id}/reproduce and /reverify. */
export function AnalysisDrawer({ ws, id, onClose, onPaths, onPath }: { ws: string; id: string; onClose: () => void; onPaths: (analysisId: string) => void; onPath: (pathId: string) => void }) {
  const qc = useQueryClient();
  const perm = usePermissions();
  const [confirm, setConfirm] = useState(false);
  const q = useQuery({ queryKey: ['rs', ws, 'analysis', id], queryFn: () => reasoningApi.analysis(ws, id), retry: false });
  const reproduce = useMutation({ mutationFn: () => reasoningApi.reproduce(ws, id) });
  const reverify = useMutation({
    mutationFn: () => reasoningApi.reverify(ws, id),
    // changed steps are appended to the path history, so open path details must be re-read
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rs', ws, 'path'] }),
    onSettled: () => setConfirm(false),
  });
  const a = q.data;
  const rp = reproduce.data;
  const rv = reverify.data;
  const can = perm.has(P.analyze);
  const pathButtons = (ids: string[]) => ids.map((p) => <button key={p} type="button" className={`mr-2 font-mono ${LINK}`} onClick={() => onPath(p)}>{p.slice(0, 12)}</button>);
  return (
    <Drawer title="Analysis" onClose={onClose}>
      {q.isLoading ? <LoadingSpinner /> : q.error || !a ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : (
        <div className="text-sm">
          <dl>
            <KV label="Analysis id"><code className="break-all text-xs">{a.analysis_id}</code></KV>
            <KV label="Status">{a.status}</KV>
            <KV label="Run at">{fmt(a.created_at)} by {a.created_by}</KV>
            <KV label="Graph snapshot"><code className="break-all text-xs">{a.graph_id}</code></KV>
            <KV label="Starting point"><code className="break-all text-xs">{JSON.stringify(a.entry)}</code></KV>
            <KV label="Goals">{a.goals?.length ? <code className="break-all text-xs">{JSON.stringify(a.goals)}</code> : 'engine defaults'}</KV>
            <KV label="Engine">{a.engine_version}</KV>
          </dl>
          <button type="button" className={`mt-1 ${LINK}`} onClick={() => onPaths(a.analysis_id)}>Open the attack paths</button>

          <H>Result</H>
          <dl>
            <KV label="Paths">{a.summary.paths}</KV>
            <KV label="By status">{counts(a.summary.by_status)}</KV>
            <KV label="By priority">{counts(a.summary.by_level)}</KV>
            <KV label="Entries / goals">{a.summary.entries} / {a.summary.goals}</KV>
            <KV label="Nodes visited">{a.summary.nodes_visited} in {a.summary.elapsed_s}s</KV>
          </dl>
          {a.summary.truncated.length > 0 && <p><Badge tone={SEV.high}>search limits reached: {a.summary.truncated.join(', ')}</Badge></p>}
          {a.summary.graph_truncated.length > 0 && <p className="text-xs text-amber-300">Graph truncated: {a.summary.graph_truncated.join(', ')}</p>}
          {a.summary.notes.length > 0 && <ul className="mt-1 list-disc pl-5 text-xs text-text-secondary">{a.summary.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
          {a.summary.not_traversable.length > 0 && (
            <details className="mt-2 text-xs"><summary className="cursor-pointer">{a.summary.not_traversable.length} transition(s) not traversable</summary>
              <ul className="mt-1 space-y-1">{a.summary.not_traversable.map((n, i) => <li key={i}><code>{n.rule}</code> {n.label}<div className="text-text-secondary">{n.why.join('; ')}</div></li>)}</ul></details>
          )}
          <H>Intelligence sources</H>
          {Object.keys(a.summary.intel_sources).length === 0 ? <Empty>None recorded.</Empty> : <ul className="space-y-1 text-xs">{Object.entries(a.summary.intel_sources).map(([k, v]) => <li key={k}><code>{k}</code> {v.available ? `${v.records} record(s)` : 'unavailable'}{v.note ? ` · ${v.note}` : ''}</li>)}</ul>}
          <H>Limits and rules</H>
          <p className="text-xs text-text-secondary">{Object.entries(a.limits ?? {}).map(([k, v]) => `${k} ${v}`).join(', ')}</p>
          <details className="mt-1 text-xs"><summary className="cursor-pointer">{a.rule_ids?.length ?? 0} rule version(s) · digest <code title={a.ruleset_digest}>{a.ruleset_digest.slice(0, 16)}</code></summary>
            <ul className="mt-1">{(a.rule_ids ?? []).map(([rid, ver, dig]) => <li key={`${rid}@${ver}`}><code>{rid}</code> v{ver} <span className="text-text-secondary" title={dig}>{String(dig).slice(0, 12)}</span></li>)}</ul></details>

          <H>Integrity</H>
          {!can && <p className="mb-2 text-xs text-text-secondary">Requires the {P.analyze} permission.</p>}
          <p className="mb-2 text-xs text-text-secondary"><b>Reproduce</b> re-runs the engine on the stored snapshot, rules and parameters and compares the result. <b>Re-verify</b> checks the stored paths against the current workspace data; changed evidence is appended to each path&apos;s history, nothing is rewritten.</p>
          <div className="flex flex-wrap gap-2">
            <button type="button" className={BTN} disabled={!can || reproduce.isPending} onClick={() => reproduce.mutate()}>{reproduce.isPending ? 'Reproducing…' : 'Reproduce'}</button>
            <button type="button" className={BTN} disabled={!can || reverify.isPending} onClick={() => setConfirm(true)}>{reverify.isPending ? 'Re-verifying…' : 'Re-verify against current data'}</button>
          </div>
          {reproduce.error && <p role="alert" className="mt-2 text-xs text-red-300">{msg(reproduce.error)}</p>}
          {rp && (
            <div role="status" className="mt-3 rounded border border-veil/15 p-3 text-xs">
              <Badge tone={rp.identical ? 'text-emerald-300 border-emerald-400/40' : 'text-red-300 border-red-400/40'}>{rp.identical ? 'reproduced: identical' : 'NOT identical'}</Badge>
              <p className="mt-1">{rp.paths_stored} stored path(s), {rp.paths_recomputed} recomputed.</p>
              {rp.changed.length > 0 && <p className="mt-1">Score or status differs: {pathButtons(rp.changed)}</p>}
              {rp.only_stored.length > 0 && <p className="mt-1">Only in the stored result: {pathButtons(rp.only_stored)}</p>}
              {rp.only_recomputed.length > 0 && <p className="mt-1 break-all">Only in the recomputed result (not stored, cannot be opened): {rp.only_recomputed.join(', ')}</p>}
            </div>
          )}
          {reverify.error && <p role="alert" className="mt-2 text-xs text-red-300">{msg(reverify.error)}</p>}
          {rv && (
            <div role="status" className="mt-3 rounded border border-veil/15 p-3 text-xs">
              <p>{rv.checked} path(s) checked; <b>{rv.stale}</b> with changed evidence.</p>
              <ul className="mt-1 space-y-2">{rv.changes.map((c) => <li key={c.path_key}>{pathButtons([c.path_key])}<ul className="list-disc pl-5">{c.changed.map((s) => <li key={s.step}>step {s.step + 1}: {s.from} → {s.to}<span className="text-text-secondary"> {s.details.join('; ')}</span></li>)}</ul></li>)}</ul>
              {rv.stale > rv.changes.length && <p className="mt-1 text-text-secondary">Only the first {rv.changes.length} changed paths are returned; each path&apos;s timeline holds its own record.</p>}
            </div>
          )}
        </div>
      )}
      <ConfirmDialog open={confirm} title="Re-verify stored paths?" tone="primary" confirmLabel="Re-verify" busy={reverify.isPending} onCancel={() => setConfirm(false)} onConfirm={() => reverify.mutate()}>
        <p>Every stored path of this analysis is checked against the current data. Each path whose evidence changed gets a permanent history entry and the action is audited.</p>
      </ConfirmDialog>
    </Drawer>
  );
}
