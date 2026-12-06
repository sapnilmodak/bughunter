'use client';

/** Technique and entity detail (groups, campaigns, software) with a back stack, so one can walk the ATT&CK graph. All dataset text is rendered as text. */
import { ReactNode, useCallback, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Badge, Drawer, Empty, ErrorBox, KV } from '@/components/features/platform-audit/shared';
import { AttackDomain, AttackObject, AttackReference, AttackRelated, attackReferenceApi } from '@/lib/api/attack-intelligence';
import { isTechniqueId, safeUrl } from './logic';

export interface AttackScope { domain: AttackDomain; version?: string }

const LINK = 'text-accent underline';
const H = ({ children }: { children: ReactNode }) => <h3 className="mb-1 mt-4 text-sm font-medium">{children}</h3>;
const Text = ({ v }: { v?: string | null }) => (v ? <p className="whitespace-pre-line break-words text-sm">{v}</p> : <p className="text-xs text-text-secondary">The dataset publishes no description.</p>);

export function Flags({ o }: { o: Pick<AttackObject, 'revoked' | 'deprecated'> }) {
  return <>{o.revoked && <Badge tone="text-red-300 border-red-400/40">revoked</Badge>} {o.deprecated && <Badge tone="text-amber-300 border-amber-400/40">deprecated</Badge>}</>;
}

function Url({ url, label }: { url: unknown; label?: string }) {
  const u = safeUrl(url);
  return u ? <a href={u} target="_blank" rel="noopener noreferrer nofollow" className={`break-all ${LINK}`}>{label ?? u}</a> : null;
}

function References({ items }: { items?: AttackReference[] }) {
  if (!items?.length) return null;
  return (
    <details className="mt-1 text-xs text-text-secondary">
      <summary className="cursor-pointer">{items.length} reference(s)</summary>
      <ul className="mt-1 space-y-1">{items.map((r, i) => <li key={i}>{r.source_name} {r.description} <Url url={r.url} /></li>)}</ul>
    </details>
  );
}

/** A relationship list: each row opens the related object when it can be looked up. */
function Related({ title, items, open, empty }: { title: string; items: AttackRelated[]; open?: (id: string) => void; empty: string }) {
  return (
    <>
      <H>{title} ({items.length})</H>
      {items.length === 0 ? <Empty>{empty}</Empty> : (
        <ul className="space-y-2 text-xs">{items.map((r) => (
          <li key={r.stix_id} className="rounded border border-veil/10 p-2">
            {open && r.id ? <button type="button" className={LINK} onClick={() => open(r.id as string)}>{r.id} {r.name}</button> : <b>{r.id} {r.name}</b>} <Flags o={r} />
            {r.relationship_description && <p className="mt-1 whitespace-pre-line break-words text-text-secondary">{r.relationship_description}</p>}
            <References items={r.references} />
          </li>))}</ul>
      )}
    </>
  );
}

function TechniqueDetail({ scope, id, open }: { scope: AttackScope; id: string; open: (id: string) => void }) {
  const q = useQuery({ queryKey: ['attack', 'technique', scope.domain, scope.version, id], queryFn: () => attackReferenceApi.technique(id, scope.domain, scope.version), retry: false });
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error || !q.data) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const t = d.technique;
  const extra = t.data ?? {};
  return (
    <>
      <dl>
        <KV label="Id"><code>{t.id}</code> <Flags o={t} /></KV>
        <KV label="Name">{t.name}</KV>
        <KV label="Dataset">{d.domain} {d.version}</KV>
        <KV label="Tactics">{t.tactics.join(', ') || '-'}</KV>
        <KV label="Platforms">{t.platforms.join(', ') || '-'}</KV>
        {t.parent_id && <KV label="Parent"><button type="button" className={LINK} onClick={() => open(t.parent_id as string)}>{t.parent_id}</button></KV>}
        {d.revoked_by.length > 0 && <KV label="Revoked by">{d.revoked_by.map((r) => <button key={r} type="button" className={`mr-2 ${LINK}`} onClick={() => open(r)}>{r}</button>)}</KV>}
        <KV label="Created / modified">{t.created ?? '-'} / {t.modified ?? '-'}</KV>
        {safeUrl(t.url) && <KV label="Source"><Url url={t.url} /></KV>}
      </dl>
      <H>Description</H><Text v={t.description} />
      {extra.detection && <><H>Detection notes</H><Text v={String(extra.detection)} /></>}
      {Array.isArray(extra.data_sources) && <><H>Data sources</H><p className="text-xs">{extra.data_sources.join(', ')}</p></>}
      {Array.isArray(extra.permissions_required) && <><H>Permissions required</H><p className="text-xs">{extra.permissions_required.join(', ')}</p></>}
      <H>Sub-techniques ({d.subtechniques.length})</H>
      {d.subtechniques.length === 0 ? <Empty>None.</Empty> : <ul className="space-y-1 text-xs">{d.subtechniques.map((s) => <li key={s.stix_id}><button type="button" className={LINK} onClick={() => s.id && open(s.id)}>{s.id} {s.name}</button></li>)}</ul>}
      <Related title="Mitigations" items={d.mitigations} empty="No mitigation is related to this technique in this dataset." />
      <H>Detection strategies ({d.detection_strategies.length})</H>
      {d.detection_strategies.length === 0 ? <Empty>This dataset publishes no detection strategy for it.</Empty> : d.detection_strategies.map((s, i) => (
        <section key={s.id ?? i} className="mb-2 rounded border border-veil/10 p-2 text-xs">
          <b>{s.id} {s.name}</b> <Url url={s.url} label="source" />
          {s.analytics.map((a, j) => (
            <div key={a.id ?? j} className="mt-2 border-t border-veil/10 pt-1">
              <div>{a.id} {a.name} <span className="text-text-secondary">{a.platforms.join(', ')}</span></div>
              {a.description && <p className="whitespace-pre-line text-text-secondary">{a.description}</p>}
              {a.log_sources.length > 0 && <ul className="list-disc pl-5">{a.log_sources.map((l, k) => <li key={k}>{[l.data_component, l.name, l.channel].filter(Boolean).join(' · ')}</li>)}</ul>}
              {a.mutable_elements.length > 0 && <ul className="list-disc pl-5 text-text-secondary">{a.mutable_elements.map((m, k) => <li key={k}><code>{m.field}</code> {m.description}</li>)}</ul>}
            </div>
          ))}
        </section>
      ))}
      {d.data_components.length > 0 && <Related title="Data components (older dataset format)" items={d.data_components} empty="" />}
      <Related title="Groups using it" items={d.groups} open={open} empty="No group is recorded using this technique." />
      <Related title="Software using it" items={d.software} open={open} empty="No software is recorded using this technique." />
      <Related title="Campaigns using it" items={d.campaigns} open={open} empty="No campaign is recorded using this technique." />
      <H>References</H><References items={extra.references} />
    </>
  );
}

function EntityDetail({ scope, id, open }: { scope: AttackScope; id: string; open: (id: string) => void }) {
  const q = useQuery({ queryKey: ['attack', 'entity', scope.domain, scope.version, id], queryFn: () => attackReferenceApi.entity(id, scope.domain, scope.version), retry: false });
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error || !q.data) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  const o = q.data.object;
  const extra = o.data ?? {};
  return (
    <>
      <dl>
        <KV label="Id"><code>{o.id}</code> <Flags o={o} /></KV>
        <KV label="Name">{o.name}</KV>
        <KV label="Kind">{o.type.replace('intrusion-set', 'group')}</KV>
        <KV label="Dataset">{q.data.domain} {q.data.version}</KV>
        <KV label="Aliases">{(extra.aliases ?? []).join(', ') || '-'}</KV>
        {(extra.first_seen || extra.last_seen) && <KV label="First / last seen">{extra.first_seen ?? '-'} / {extra.last_seen ?? '-'}</KV>}
        {safeUrl(o.url) && <KV label="Source"><Url url={o.url} /></KV>}
      </dl>
      <H>Description</H><Text v={o.description} />
      <Related title="Techniques used" items={q.data.techniques} open={open} empty="No technique relationship is recorded." />
      <H>References</H><References items={extra.references} />
    </>
  );
}

/** `stack` holds the trail of opened ids; the last one is shown. */
export function useAttackTrail() {
  const [stack, setStack] = useState<string[]>([]);
  return {
    stack,
    open: useCallback((id: string) => setStack((s) => [...s, id]), []),
    back: useCallback(() => setStack((s) => s.slice(0, -1)), []),
    close: useCallback(() => setStack([]), []),
  };
}

export function AttackDrawer({ scope, trail }: { scope: AttackScope; trail: ReturnType<typeof useAttackTrail> }) {
  const id = trail.stack[trail.stack.length - 1];
  if (!id) return null;
  return (
    <Drawer title={id} onClose={trail.close}>
      {trail.stack.length > 1 && <button type="button" className={`mb-3 text-xs ${LINK}`} onClick={trail.back}>Back to {trail.stack[trail.stack.length - 2]}</button>}
      {isTechniqueId(id) ? <TechniqueDetail key={id} scope={scope} id={id} open={trail.open} /> : <EntityDetail key={id} scope={scope} id={id} open={trail.open} />}
    </Drawer>
  );
}
