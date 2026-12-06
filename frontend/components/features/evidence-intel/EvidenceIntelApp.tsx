'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Fingerprint } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox, usePermissions } from '@/components/features/platform-audit/shared';
import { ConsoleHeader, Panel, Pill, RadialWheel, StatTile, TabRail } from '@/components/console';
import { WorkspaceSelect, fmt, useWorkspace } from '@/components/features/campaigns/common';
import { EVIDENCE_PERMISSIONS as P, evidenceApi } from '@/lib/api/evidence-intel';
import { ExplorerTab } from './ExplorerTab';
import { ExportsTab } from './ExportsTab';
import { IntegrityTab } from './IntegrityTab';
import { PathEvidenceTab } from './PathEvidenceTab';
import { ReplayTab } from './ReplayTab';
import { Json, St, Table, bytes, short } from './ui';

const TABS = [['overview', 'Overview'], ['explorer', 'Explorer'], ['custody', 'Chain of custody'], ['integrity', 'Integrity'], ['paths', 'Path evidence'], ['replay', 'Replay studio'], ['exports', 'Exports']] as const;
type Tab = (typeof TABS)[number][0];
const COLORS: Record<string, string> = { VERIFIED: 'var(--green)', STORAGE_POLICY_UNVERIFIED: 'var(--amber)', ANCHOR_UNVERIFIED: 'var(--amber)', TAMPER_DETECTED: 'var(--red)', MISSING: 'var(--red)', SIGNATURE_INVALID: 'var(--red)', CUSTODY_CHAIN_BROKEN: 'var(--red)', VERIFICATION_FAILED: 'var(--red)' };

export function EvidenceIntelApp() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  const perm = usePermissions();
  const [tab, setTab] = useState<Tab>('overview');
  useEffect(() => { const h = window.location.hash.replace('#', ''); if (TABS.some(([id]) => id === h)) setTab(h as Tab); }, []);
  const go = (t: string) => { setTab(t as Tab); try { window.history.replaceState(null, '', `#${t}`); } catch { /* ignore */ } };
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', TABS.find(([id]) => id === tab)?.[1] ?? '']}
        title="Evidence Intelligence"
        icon={Fingerprint}
        subtitle="Content-addressed evidence with signed manifests, a hash-chained custody ledger pinned by externally anchored checkpoints, evidence-aware attack paths, and deterministic replay of recorded campaign events."
        pills={<><Pill tone="warn" dot>Replay executes nothing</Pill><Pill dot>Signed + anchored</Pill></>}
        actions={<WorkspaceSelect ws={ws} setWs={setWs} list={list} />}
      />
      <TabRail ariaLabel="Evidence sections" active={tab} onChange={go} tabs={TABS.map(([id, label]) => ({ id, label }))} />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available.</Empty></GlassCard> : (
        <main>
          {tab === 'overview' && <Overview ws={ws} go={go} />}
          {tab === 'explorer' && <ExplorerTab ws={ws} perm={perm} />}
          {tab === 'custody' && <CustodyTab ws={ws} />}
          {tab === 'integrity' && <IntegrityTab ws={ws} perm={perm} />}
          {tab === 'paths' && <PathEvidenceTab ws={ws} perm={perm} />}
          {tab === 'replay' && <ReplayTab ws={ws} perm={perm} />}
          {tab === 'exports' && <ExportsTab ws={ws} perm={perm} />}
          {!perm.loading && !perm.has(P.read) && <p className="mt-3 text-xs text-text-secondary">Your role lacks {P.read}; data requests will be refused by the API.</p>}
        </main>
      )}
    </div>
  );
}

function Overview({ ws, go }: { ws: string; go: (t: string) => void }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ei', ws, 'overview'], queryFn: () => evidenceApi.overview(ws), refetchInterval: 30000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const segs = Object.entries(data.integrity.latest_by_status).map(([id, value]) => ({ id, label: id.toLowerCase().replace(/_/g, ' '), value, color: COLORS[id] ?? 'var(--muted)' }));
  if (data.integrity.never_verified) segs.push({ id: 'NEVER', label: 'never verified', value: data.integrity.never_verified, color: 'var(--muted)' });
  const cov = data.evidence_coverage;
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile label="Evidence artifacts" value={data.artifacts.active} hint={`${bytes(data.artifacts.bytes)} stored · ${data.artifacts.deleted} deleted by policy`} />
        <StatTile label="Fully verified" value={data.verified} tone="green" hint={`${data.failed_integrity} latest results are not VERIFIED`} />
        <StatTile label="Pending verification" value={data.pending_verification} tone="amber" hint="never verified" />
        <StatTile label="Active legal holds" value={data.legal_holds_active} tone="blue" hint={`storage: ${data.storage.backend}${data.storage.immutability_enforced ? ' (write-once enforced)' : ' (NOT write-once)'}`} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Integrity by latest result" aside={<button type="button" className="text-xs text-neon-cyan underline" onClick={() => go('integrity')}>Open verification center</button>}>
          {segs.length ? <RadialWheel segments={segs} centerValue={data.integrity.live_artifacts} centerLabel="artifacts" height={240} /> : <Empty>No evidence has been stored yet.</Empty>}
        </Panel>
        <Panel title="Coverage and continuity">
          <ul className="space-y-2 text-sm">
            <li>Findings with evidence: <b>{cov.findings_with_evidence}</b> of {cov.findings} ({cov.findings ? Math.round((cov.findings_with_evidence / cov.findings) * 100) : 0}%) · {cov.artifacts_linked_to_findings} artifact(s) linked to a finding</li>
            <li>Campaigns replayable: <b>{data.replay.campaigns_with_events}</b> of {data.replay.campaigns} have recorded events <button type="button" className="text-xs text-neon-cyan underline" onClick={() => go('replay')}>Replay studio</button></li>
            <li>Custody checkpoints: <b>{data.checkpoints.count}</b>{data.checkpoints.last_at ? ` (last ${fmt(data.checkpoints.last_at)})` : ''} · anchor <b>{data.checkpoints.anchor.kind}</b> {data.checkpoints.anchor.independent ? '(independent)' : data.checkpoints.anchor.configured ? '(not independent of this host)' : <span className="text-amber-700 dark:text-amber-300">(none configured: a database owner could forge history)</span>}</li>
            <li>Exports: {Object.entries(data.exports).map(([k, v]) => `${v} ${k}`).join(' · ') || 'none'}</li>
          </ul>
        </Panel>
      </div>
      <p className="text-xs text-text-secondary">Every number is a count over stored records: {data.sources}.</p>
    </>
  );
}

function CustodyTab({ ws }: { ws: string }) {
  const [sel, setSel] = useState<number | null>(null);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ei', ws, 'custody-summary'], queryFn: () => evidenceApi.custodySummary(ws), refetchInterval: 30000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const ev = data.recent.find((e) => e.seq === sel);
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-3">
        <StatTile label="Ledger events checked" value={data.chain.checked} tone={data.chain.ok ? 'green' : 'amber'} hint={data.chain.ok ? 'hash chain intact' : `broken at #${data.chain.first_bad_seq}: ${data.chain.reason}`} />
        <StatTile label="Checkpoint status" value={data.checkpoints.replace(/_/g, ' ').toLowerCase()} tone={data.checkpoints === 'VERIFIED' ? 'green' : 'amber'} hint="signed heads pinned outside the database" />
        <StatTile label="Action types" value={Object.keys(data.by_action).length} tone="blue" hint={Object.entries(data.by_action).slice(0, 4).map(([k, v]) => `${v} ${k}`).join(' · ')} />
      </div>
      <Panel title="Recent custody events" subtitle="Collection, ingestion, access, verification, export, transfer, retention and hold changes, each hash-chained to the one before it.">
        {data.recent.length ? (
          <Table head={['#', 'Time', 'Action', 'Actor', 'Artifact', 'Chain hash']}>
            {data.recent.map((e) => <tr key={e.seq} className="cursor-pointer" onClick={() => setSel(e.seq)}><td>{e.seq}</td><td className="text-xs">{fmt(e.occurred_at)}</td><td><button type="button" className="underline" onClick={() => setSel(e.seq)}>{e.action}</button></td><td className="text-xs">{e.actor}</td><td className="font-mono text-xs">{short(e.artifact_id, 8)}</td><td className="font-mono text-xs">{short(e.entry_hash, 10)}</td></tr>)}
          </Table>
        ) : <Empty>No custody events yet.</Empty>}
        {ev && <div className="mt-3 rounded border border-veil/15 p-3"><p className="text-xs">prev <span className="font-mono">{short(ev.prev_hash ?? '', 16)}</span> → entry <span className="font-mono">{short(ev.entry_hash, 16)}</span> · correlation {short(ev.correlation_id, 10)} · <St v={ev.action === 'verification_failed' ? 'failed' : 'ok'} /></p><Json v={ev.detail} /></div>}
      </Panel>
    </>
  );
}
