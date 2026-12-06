'use client';

import { useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { KeyRound, Plus } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { Banner, Btn, ErrorBlock, FilterChips, LoadingBlock, Panel, SearchBox, Tag } from '@/components/admin/AdminKit';
import { WorkspaceSelect, useWorkspace } from '@/components/features/campaigns/common';
import { IncidentDrawer, label, when } from '@/components/features/leaked-credentials/IncidentDrawer';
import { SubmitDrawer } from '@/components/features/leaked-credentials/SubmitDrawer';
import { STATUSES, leakedCredentialsApi } from '@/lib/api/leakedCredentials';
import { errorText } from '@/lib/admin/areaLogic';

const PAGE = 50;

function Register({ ws }: { ws: string }) {
  const [status, setStatus] = useState<'all' | (typeof STATUSES)[number]>('all');
  const [q, setQ] = useState('');
  const [offset, setOffset] = useState(0);
  const [adding, setAdding] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const list = useQuery({
    queryKey: ['leaked-credentials', ws, 'list', status, q, offset],
    queryFn: () => leakedCredentialsApi.list(ws, { status: status === 'all' ? undefined : status, q: q.trim() || undefined, limit: PAGE, offset }),
    placeholderData: keepPreviousData,
    retry: false,
  });

  if (list.isLoading) return <LoadingBlock cells={0} rows={6} cols={6} />;
  if (list.isError || !list.data) {
    return <ErrorBlock title="Unable to load the register" error={errorText(list.error)} onRetry={() => list.refetch()} />;
  }
  const { items, total, counts_by_status: counts, can, fingerprinting_available: ready } = list.data;
  const all = Object.values(counts).reduce((a, b) => a + b, 0);

  return (
    <>
      {!ready && (
        <Banner tone="amber">Submissions are disabled: the server has no CREDENTIAL_ENCRYPTION_KEY, which is needed to fingerprint credentials.</Banner>
      )}
      {!can.submit && <Banner tone="neutral">Your role can read the register. Recording incidents needs the secrets:create permission.</Banner>}
      <Panel
        title="Incidents"
        sub="Only masked values are stored."
        aside={<Btn tone="primary" icon={Plus} disabled={!can.submit || !ready} onClick={() => setAdding(true)}>Record leak</Btn>}
      >
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={(v) => { setQ(v.slice(0, 100)); setOffset(0); }} placeholder="Search source, service or account..." />
          <FilterChips
            label="Status"
            value={status}
            onChange={(v) => { setStatus(v); setOffset(0); }}
            options={[{ key: 'all' as const, label: 'All', count: all }, ...STATUSES.map((s) => ({ key: s, label: label(s), count: counts[s] ?? 0 }))]}
          />
        </div>
        {items.length === 0 ? (
          <p className="tz-muted">{all === 0 ? 'No leaked-credential incidents are recorded in this workspace.' : 'No incidents match.'}</p>
        ) : (
          <div className="adm-tablewrap">
            <table className="tz-table">
              <thead>
                <tr><th>Secret</th><th>Account</th><th>Service</th><th>Source</th><th>Severity</th><th>Status</th><th>Seen</th><th>Last seen</th><th /></tr>
              </thead>
              <tbody>
                {items.map((i) => (
                  <tr key={i.incident_id}>
                    <td className="font-code">{i.masked_secret}<br /><span className="tz-muted">{label(i.credential_type)}</span></td>
                    <td>{i.masked_identifier || '-'}</td>
                    <td>{i.service || '-'}</td>
                    <td style={{ maxWidth: 260, overflowWrap: 'anywhere' }}>{i.source}</td>
                    <td><Tag tone={i.severity === 'critical' || i.severity === 'high' ? 'red' : 'amber'}>{i.severity}</Tag></td>
                    <td><Tag tone={i.status === 'closed' || i.status === 'rotated' ? 'green' : 'accent'}>{label(i.status)}</Tag></td>
                    <td>{i.occurrence_count}</td>
                    <td>{when(i.last_seen_at)}</td>
                    <td><Btn onClick={() => setSelected(i.incident_id)} ariaLabel={`Open incident ${i.incident_id}`}>Open</Btn></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {(offset > 0 || total > offset + items.length) && (
          <div className="flex items-center gap-2 pt-3">
            <Btn disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</Btn>
            <span className="tz-muted">{items.length ? offset + 1 : 0}-{offset + items.length} of {total}</span>
            <Btn disabled={offset + items.length >= total} onClick={() => setOffset(offset + PAGE)}>Next</Btn>
          </div>
        )}
      </Panel>
      {adding && <SubmitDrawer ws={ws} onClose={() => setAdding(false)} />}
      {selected && <IncidentDrawer key={selected} ws={ws} id={selected} can={can} onClose={() => setSelected(null)} />}
    </>
  );
}

export default function LeakedCredentialIncidentsPage() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Secrets', 'Leaked credentials']}
        title="Leaked credentials"
        icon={KeyRound}
        subtitle="Defensive incident register. Credentials are redacted on arrival and are never validated or used."
        actions={<><Btn href="/secrets">Secret scans</Btn>{list.length > 0 && <WorkspaceSelect ws={ws} setWs={setWs} list={list} />}</>}
      />
      {isLoading ? (
        <LoadingBlock cells={0} rows={6} cols={6} />
      ) : error ? (
        <ErrorBlock title="Unable to load workspaces" error={errorText(error)} onRetry={refetch} />
      ) : !ws ? (
        <Banner tone="neutral">This register is kept per workspace. Create or join a workspace first.</Banner>
      ) : (
        <Register key={ws} ws={ws} />
      )}
    </div>
  );
}
