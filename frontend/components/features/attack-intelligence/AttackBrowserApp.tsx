'use client';

/** ATT&CK reference browser over /api/v1/attack-intelligence: datasets, tactics, techniques, groups, campaigns and version differences. */
import { useCallback, useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BookOpen } from 'lucide-react';
import { ConsoleHeader, Pill, TabRail } from '@/components/console';
import { ConfirmDialog } from '@/components/admin/AdminKit';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Badge, Col, Empty, ErrorBox, PagedList, StatusBadge, usePermissions } from '@/components/features/platform-audit/shared';
import { AttackDomain, AttackObject, attackReferenceApi } from '@/lib/api/attack-intelligence';
import { useUIStore } from '@/lib/store/uiStore';
import { AttackDrawer, AttackScope, Flags, useAttackTrail } from './AttackDrawer';
import { queryableVersions } from './logic';

type Tab = 'datasets' | 'tactics' | 'techniques' | 'groups' | 'campaigns' | 'diff';
const TABS: { id: Tab; label: string }[] = [
  { id: 'datasets', label: 'Datasets' }, { id: 'tactics', label: 'Tactics' }, { id: 'techniques', label: 'Techniques' }, { id: 'groups', label: 'Groups' }, { id: 'campaigns', label: 'Campaigns' }, { id: 'diff', label: 'Version diff' },
];
const IDS = new Set<string>(TABS.map((t) => t.id));
const DOMAINS: [AttackDomain, string][] = [['enterprise-attack', 'Enterprise'], ['mobile-attack', 'Mobile'], ['ics-attack', 'ICS']];
const FIELD = 'rounded border border-veil/15 bg-transparent px-2 py-1 text-sm';
const BTN = 'rounded border border-accent/50 px-3 py-1.5 text-sm text-accent disabled:opacity-40';
const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const msg = (e: unknown) => (e as Error)?.message || 'request failed';

export function AttackBrowserApp() {
  const [tab, setTabState] = useState<Tab>('datasets');
  const [domain, setDomain] = useState<AttackDomain>('enterprise-attack');
  const [version, setVersion] = useState('');
  const [tactic, setTactic] = useState('');
  const trail = useAttackTrail();
  const perm = usePermissions();
  useEffect(() => {
    const read = () => { const h = window.location.hash.replace('#', ''); setTabState((IDS.has(h) ? h : 'datasets') as Tab); };
    read();
    window.addEventListener('hashchange', read);
    return () => window.removeEventListener('hashchange', read);
  }, []);
  const setTab = useCallback((t: Tab) => { window.location.hash = t; setTabState(t); }, []);
  const datasets = useQuery({ queryKey: ['attack', 'datasets'], queryFn: () => attackReferenceApi.datasets(), retry: false });
  const versions = queryableVersions(datasets.data?.items ?? [], domain);
  const scope: AttackScope = { domain, version: version || undefined };
  const loaded = versions.length > 0;
  const needsData = tab !== 'datasets';

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['ATT&CK Intelligence', TABS.find((t) => t.id === tab)?.label ?? '']}
        title="ATT&CK Intelligence"
        icon={BookOpen}
        subtitle="Browse the MITRE ATT&CK datasets stored on this platform. Everything shown comes from a synchronized, versioned dataset; it is reference knowledge about adversaries, not evidence about your environment."
        pills={<Pill tone="accent">Reference data</Pill>}
        actions={
          <div className="flex flex-wrap gap-3 text-xs text-text-secondary">
            <label className="flex items-center gap-2">Domain
              <select aria-label="ATT&CK domain" value={domain} onChange={(e) => { setDomain(e.target.value as AttackDomain); setVersion(''); setTactic(''); trail.close(); }} className={FIELD}>{DOMAINS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
            </label>
            <label className="flex items-center gap-2">Version
              <select aria-label="Dataset version" value={version} onChange={(e) => { setVersion(e.target.value); trail.close(); }} className={FIELD}>
                <option value="">active</option>
                {versions.map((v) => <option key={v.version} value={v.version}>{v.version}{v.active ? ' (active)' : ''}</option>)}
              </select>
            </label>
          </div>
        }
      />
      {!perm.loading && !perm.has('purple:read') && <GlassCard><Empty>Reading ATT&amp;CK data requires the purple:read permission.</Empty></GlassCard>}
      <TabRail ariaLabel="ATT&CK sections" active={tab} onChange={(id) => setTab(id as Tab)} tabs={TABS} />
      <main>
        {datasets.isLoading ? <LoadingSpinner /> : datasets.error ? <ErrorBox error={datasets.error} onRetry={() => datasets.refetch()} /> : needsData && !loaded ? (
          <GlassCard><Empty>No ATT&amp;CK dataset is loaded for this domain. A platform administrator can synchronize one on the <button type="button" className="text-accent underline" onClick={() => setTab('datasets')}>Datasets</button> tab.</Empty></GlassCard>
        ) : (
          <div key={`${domain}:${version}`}>
            {tab === 'datasets' && datasets.data && <Datasets domain={domain} data={datasets.data} />}
            {tab === 'tactics' && <Tactics scope={scope} onTechniques={(s) => { setTactic(s); setTab('techniques'); }} />}
            {tab === 'techniques' && <Techniques scope={scope} tactic={tactic} setTactic={setTactic} open={trail.open} />}
            {tab === 'groups' && <Entities key="groups" kind="groups" scope={scope} open={trail.open} />}
            {tab === 'campaigns' && <Entities key="campaigns" kind="campaigns" scope={scope} open={trail.open} />}
            {tab === 'diff' && <Diff domain={domain} versions={versions} />}
          </div>
        )}
      </main>
      <AttackDrawer scope={scope} trail={trail} />
    </div>
  );
}

function Datasets({ domain, data }: { domain: AttackDomain; data: Awaited<ReturnType<typeof attackReferenceApi.datasets>> }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const [version, setVersion] = useState('');
  const [confirm, setConfirm] = useState(false);
  const sync = useMutation({
    mutationFn: () => attackReferenceApi.sync(domain, version.trim() || undefined),
    onSuccess: (r) => { toast(`Synchronization ${r.outcome}: ${r.dataset.domain} ${r.dataset.version}`, 'success'); },
    onError: (e) => toast(msg(e), 'error'),
    // a failed import is also recorded in the sync log
    onSettled: () => { setConfirm(false); qc.invalidateQueries({ queryKey: ['attack'] }); },
  });
  const valid = !version.trim() || /^\d{1,3}\.\d{1,3}$/.test(version.trim());
  const rows = data.items.filter((d) => d.domain === domain);
  const log = data.recent_syncs.filter((l) => l.domain === domain);
  return (
    <div className="space-y-3">
      <GlassCard>
        <h2 className="mb-2 font-heading text-text-primary">Stored datasets</h2>
        {rows.length === 0 ? <Empty>No dataset has been imported for this domain.</Empty> : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead><tr className="text-left text-text-secondary"><th>Version</th><th>Status</th><th>Techniques</th><th>Sub-techniques</th><th>Size</th><th>SHA-256</th><th>Fetched</th><th>Activated</th></tr></thead>
            <tbody>{rows.map((d) => (
              <tr key={d.dataset_id} className="border-t border-veil/10 align-top">
                <td className="py-1">{d.version}</td><td><StatusBadge value={d.status} />{d.error && <div className="text-xs text-red-300">{d.error}</div>}</td>
                <td>{d.stats.techniques ?? '-'}</td><td>{d.stats.subtechniques ?? '-'}</td><td>{d.size_bytes} B</td>
                <td><code className="text-xs" title={d.sha256}>{d.sha256.slice(0, 16)}</code></td><td className="text-xs">{fmt(d.fetched_at)}</td><td className="text-xs">{fmt(d.activated_at)}</td>
              </tr>))}</tbody>
          </table></div>
        )}
        {rows[0] && <p className="mt-2 break-all text-xs text-text-secondary">Latest source: {rows[0].source_url}</p>}
      </GlassCard>
      <GlassCard>
        <h2 className="mb-2 font-heading text-text-primary">Synchronize</h2>
        {!has('purple:admin') && <p className="mb-2 text-xs text-text-secondary">Requires the purple:admin permission and a platform administrator.</p>}
        <div className="flex flex-wrap items-center gap-2">
          <input aria-label="Version to synchronize" placeholder="Version, e.g. 17.1 (blank = latest)" value={version} onChange={(e) => setVersion(e.target.value)} className={`w-72 ${FIELD}`} />
          <button type="button" className={BTN} disabled={!has('purple:admin') || !valid || sync.isPending} onClick={() => setConfirm(true)}>{sync.isPending ? 'Synchronizing…' : 'Synchronize'}</button>
        </div>
        {!valid && <p role="alert" className="mt-1 text-xs text-red-300">Use the form major.minor.</p>}
      </GlassCard>
      <GlassCard>
        <h2 className="mb-2 font-heading text-text-primary">Recent synchronizations</h2>
        {log.length === 0 ? <Empty>No synchronization recorded among the latest 20 entries.</Empty> : (
          <ul className="space-y-1 text-xs">{log.map((l, i) => <li key={i}><StatusBadge value={l.outcome} /> {fmt(l.finished_at)} · {l.requested_version ?? 'latest'} · {l.actor}<div className="text-text-secondary">{l.detail}</div></li>)}</ul>
        )}
      </GlassCard>
      <ConfirmDialog open={confirm} title="Synchronize ATT&CK?" tone="primary" confirmLabel="Synchronize" busy={sync.isPending} onCancel={() => setConfirm(false)} onConfirm={() => sync.mutate()}>
        <p>The server fetches {domain} {version.trim() || '(latest version)'} from its configured ATT&amp;CK source. If the import succeeds it becomes the active dataset and existing technique mappings are revalidated; if it fails the current dataset stays active.</p>
      </ConfirmDialog>
    </div>
  );
}

function Tactics({ scope, onTechniques }: { scope: AttackScope; onTechniques: (shortname: string) => void }) {
  const q = useQuery({ queryKey: ['attack', 'tactics', scope.domain, scope.version], queryFn: () => attackReferenceApi.tactics(scope.domain, scope.version), retry: false });
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error || !q.data) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data.items.length) return <GlassCard><Empty>This dataset defines no tactics.</Empty></GlassCard>;
  return (
    <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
      {q.data.items.map((t) => (
        <GlassCard key={t.stix_id}>
          <h3 className="text-sm font-medium"><code className="text-xs">{t.id}</code> {t.name}</h3>
          {t.description && <details className="mt-1 text-xs text-text-secondary"><summary className="cursor-pointer">Description</summary><p className="whitespace-pre-line">{t.description}</p></details>}
          <button type="button" className="mt-2 text-xs text-accent underline" onClick={() => onTechniques(t.shortname)}>{t.technique_count} techniques</button>
        </GlassCard>
      ))}
    </div>
  );
}

function Techniques({ scope, tactic, setTactic, open }: { scope: AttackScope; tactic: string; setTactic: (s: string) => void; open: (id: string) => void }) {
  const [platform, setPlatform] = useState('');
  const [applied, setApplied] = useState('');
  const [sub, setSub] = useState('');
  const [inactive, setInactive] = useState(false);
  const tactics = useQuery({ queryKey: ['attack', 'tactics', scope.domain, scope.version], queryFn: () => attackReferenceApi.tactics(scope.domain, scope.version), retry: false });
  const cols: Col<AttackObject>[] = [
    { header: 'Id', cell: (t) => <code className="text-xs">{t.id}</code>, exportValue: (t) => t.id },
    { header: 'Name', cell: (t) => <span>{t.is_subtechnique && <span className="text-text-secondary">sub · </span>}{t.name} <Flags o={t} /></span>, exportValue: (t) => t.name },
    { header: 'Tactics', cell: (t) => <span className="text-xs">{t.tactics.join(', ')}</span>, exportValue: (t) => t.tactics.join(' ') },
    { header: 'Platforms', cell: (t) => <span className="text-xs text-text-secondary">{t.platforms.join(', ')}</span>, exportValue: (t) => t.platforms.join('; ') },
  ];
  return (
    <div className="space-y-3">
      <GlassCard>
        <form className="flex flex-wrap items-center gap-3 text-xs text-text-secondary" onSubmit={(e) => { e.preventDefault(); setApplied(platform.trim()); }}>
          <label>Tactic<select value={tactic} onChange={(e) => setTactic(e.target.value)} className={`ml-2 ${FIELD}`}><option value="">all</option>{(tactics.data?.items ?? []).map((t) => <option key={t.stix_id} value={t.shortname}>{t.name}</option>)}</select></label>
          <label>Level<select value={sub} onChange={(e) => setSub(e.target.value)} className={`ml-2 ${FIELD}`}><option value="">all</option><option value="false">techniques</option><option value="true">sub-techniques</option></select></label>
          <label>Platform (exact name)<input value={platform} onChange={(e) => setPlatform(e.target.value)} placeholder="e.g. Windows" className={`ml-2 w-40 ${FIELD}`} /></label>
          <button type="submit" className={BTN}>Apply platform</button>
          <label className="flex items-center gap-1"><input type="checkbox" checked={inactive} onChange={(e) => setInactive(e.target.checked)} />include revoked and deprecated</label>
        </form>
      </GlassCard>
      <PagedList<AttackObject>
        key={`${tactic}|${applied}|${sub}|${inactive}`}
        queryKey={['attack', 'techniques', scope.domain, scope.version, tactic, applied, sub, inactive]}
        columns={cols} onSelect={(t) => t.id && open(t.id)} exportName={`attack-techniques-${scope.domain}`} emptyHint="No technique matches these filters."
        fetcher={(p) => attackReferenceApi.techniques(scope.domain, { version: scope.version, q: p.q?.slice(0, 100), tactic: tactic || undefined, platform: applied || undefined, subtechniques: sub ? sub === 'true' : undefined, include_inactive: inactive || undefined, limit: p.limit, offset: p.offset })}
      />
    </div>
  );
}

type Entity = AttackObject & { aliases: string[] };

function Entities({ kind, scope, open }: { kind: 'groups' | 'campaigns'; scope: AttackScope; open: (id: string) => void }) {
  const cols: Col<Entity>[] = [
    { header: 'Id', cell: (e) => <code className="text-xs">{e.id}</code>, exportValue: (e) => e.id },
    { header: 'Name', cell: (e) => e.name, exportValue: (e) => e.name },
    { header: 'Aliases', cell: (e) => <span className="text-xs text-text-secondary">{e.aliases.join(', ') || '-'}</span>, exportValue: (e) => e.aliases.join('; ') },
  ];
  return (
    <PagedList<Entity> queryKey={['attack', kind, scope.domain, scope.version]} columns={cols} onSelect={(e) => e.id && open(e.id)} exportName={`attack-${kind}-${scope.domain}`} emptyHint={`No ${kind} match.`}
      fetcher={(p) => attackReferenceApi[kind](scope.domain, { version: scope.version, q: p.q?.slice(0, 100), limit: p.limit, offset: p.offset })} />
  );
}

function Diff({ domain, versions }: { domain: AttackDomain; versions: { version: string; active: boolean }[] }) {
  const [from, setFrom] = useState(versions[1]?.version ?? '');
  const [to, setTo] = useState(versions[0]?.version ?? '');
  const [run, setRun] = useState<{ from: string; to: string } | null>(null);
  const trail = useAttackTrail();
  const [openVersion, setOpenVersion] = useState('');
  const q = useQuery({ queryKey: ['attack', 'diff', domain, run?.from, run?.to], queryFn: () => attackReferenceApi.diff(domain, run!.from, run!.to), enabled: !!run, retry: false });
  const show = (id: string, v: string) => { setOpenVersion(v); trail.close(); trail.open(id); };
  const pick = (label: string, value: string, set: (v: string) => void) => (
    <label className="text-text-secondary">{label}<select value={value} onChange={(e) => set(e.target.value)} className={`ml-2 ${FIELD}`}><option value="">select</option>{versions.map((v) => <option key={v.version} value={v.version}>{v.version}{v.active ? ' (active)' : ''}</option>)}</select></label>
  );
  const section = (title: string, rows: { id: string; label: string }[], v: string) => (
    <GlassCard>
      <h3 className="mb-1 text-sm font-medium">{title} <Badge>{rows.length}</Badge></h3>
      {rows.length === 0 ? <Empty>None.</Empty> : <ul className="max-h-72 space-y-1 overflow-auto text-xs">{rows.map((r) => <li key={r.id}><button type="button" className="text-accent underline" onClick={() => show(r.id, v)}>{r.id}</button> {r.label}</li>)}</ul>}
    </GlassCard>
  );
  if (versions.length < 2) return <GlassCard><Empty>Comparing needs two stored versions of this domain; {versions.length} is stored. Synchronize another version first.</Empty></GlassCard>;
  const d = q.data;
  return (
    <div className="space-y-3">
      <GlassCard>
        <div className="flex flex-wrap items-center gap-3 text-sm">
          {pick('From', from, setFrom)}{pick('To', to, setTo)}
          <button type="button" className={BTN} disabled={!from || !to || from === to} onClick={() => setRun({ from, to })}>Compare techniques</button>
        </div>
      </GlassCard>
      {q.isLoading ? <LoadingSpinner /> : q.error ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : d && (
        <>
          <p className="text-xs text-text-secondary">{d.domain}: {d.from} to {d.to}</p>
          <div className="grid gap-3 md:grid-cols-2">
            {section('Added', d.added.map((r) => ({ id: r.id, label: r.name })), d.to)}
            {section('Newly revoked', d.newly_revoked.map((r) => ({ id: r.id, label: r.name })), d.to)}
            {section('Newly deprecated', d.newly_deprecated.map((r) => ({ id: r.id, label: r.name })), d.to)}
            {section('Removed', d.removed.map((r) => ({ id: r.id, label: r.name })), d.from)}
            {section('Renamed', d.renamed.map((r) => ({ id: r.id, label: `${r.from} → ${r.to}` })), d.to)}
            {section('Tactics changed', d.tactics_changed.map((r) => ({ id: r.id, label: `${r.from.join(', ') || 'none'} → ${r.to.join(', ') || 'none'}` })), d.to)}
          </div>
        </>
      )}
      <AttackDrawer scope={{ domain, version: openVersion || undefined }} trail={trail} />
    </div>
  );
}
