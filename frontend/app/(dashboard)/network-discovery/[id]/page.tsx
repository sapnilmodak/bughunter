'use client';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { networkDiscoveryApi } from '@/lib/api/network-discovery';
import { Network, Server, ShieldQuestion } from 'lucide-react';
import {
  Callout,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  SearchBox,
  StatusDot,
  StripCell,
  StripSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';
import { useRouter } from 'next/navigation';
import { DeleteScanButton, useLiveProgress } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { isLiveStatus, progressPercent } from '@/components/features/scan-lifecycle/logic';

export default function NetworkDiscoveryResultsPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [hostQuery, setHostQuery] = useState('');
  const [selectedIp, setSelectedIp] = useState<string | null>(null);

  const { data: scan, isLoading, error, refetch } = useQuery({
    queryKey: ['network-discovery', params.id],
    queryFn: () => networkDiscoveryApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      // Live updates come from /progress below; this slow refetch is only a fallback.
      return status === 'completed' || status === 'failed' ? false : 15000;
    },
  });
  const router = useRouter();
  const live = useLiveProgress({
    queryKey: ['network-discovery', params.id],
    status: scan?.status,
    fetchProgress: () => networkDiscoveryApi.getProgress(params.id),
  });
  const progress = live.progress ?? scan?.progress;
  const percent = progressPercent(progress);

  const results = scan?.results;
  const hosts = useMemo(() => (Array.isArray(results?.hosts) ? results.hosts : []), [results]);
  const q = hostQuery.trim().toLowerCase();
  const filtered = useMemo(
    () =>
      hosts.filter(
        (h) =>
          !q ||
          h.ip.toLowerCase().includes(q) ||
          (h.os_guess || '').toLowerCase().includes(q) ||
          (h.ports || []).some((p) => String(p.port).includes(q) || (p.service_guess || '').toLowerCase().includes(q))
      ),
    [hosts, q]
  );
  const selected = hosts.find((h) => h.ip === selectedIp) || filtered[0] || null;
  const openPorts = results?.counts?.open_ports ?? hosts.reduce((n, h) => n + (h.ports?.length || 0), 0);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Network Discovery', 'Detail']}
        title="Network Discovery"
        icon={Network}
        subtitle={scan?.target}
        actions={
          scan ? (
            <div className="tz-group" style={{ gap: 10 }}>
              <DeleteScanButton
                noun="scan"
                name={scan.target}
                status={scan.status}
                onDelete={() => networkDiscoveryApi.delete(params.id)}
                invalidate={[['network-discovery-list']]}
                onDeleted={() => router.push('/network-discovery/new')}
              />
              <StatusDot status={scan.status} />
            </div>
          ) : undefined
        }
      />

      {isLoading ? (
        <>
          <StripSkeleton cells={4} />
          <PanelSkeleton rows={8} minHeight={280} />
        </>
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load scan" message={errMsg(error, 'Failed to load network discovery scan')} onRetry={() => refetch()} />
        </section>
      ) : !scan ? (
        <section className="tz-card">
          <EmptyBlock icon={Network} title="Scan not found" text="Network discovery scan not found." />
        </section>
      ) : (
        <>
          {isLiveStatus(scan.status) && (
            <section className="tz-card">
              <div className="tz-card-body">
                <div className="an-progress" role="status" aria-label="Scan progress">
                  <span style={{ fontSize: 12.5, textTransform: 'capitalize' }}>{progress?.stage || 'processing'}...</span>
                  <div className="tz-meter" style={{ ['--st' as string]: 'var(--accent)' }}>
                    <i style={{ width: `${percent ?? 0}%` }} />
                  </div>
                  <b>{percent === null ? '-' : `${percent}%`}</b>
                </div>
              </div>
            </section>
          )}

          {live.error && <Callout tone="amber">Live progress unavailable: {live.error}</Callout>}

          {scan.status === 'failed' && (
            <Callout tone="red">
              <b>Network discovery failed</b>
              <div style={{ marginTop: 4 }}>{scan.progress?.error || 'Unknown error'}</div>
            </Callout>
          )}

          <div className="tz-strip" aria-label="Scan summary">
            <StripCell label="Status" small sub={<>{scan.created_by ? `by ${scan.created_by} · ` : ''}<RelTime value={scan.created_at} seconds /></>}>
              <StatusDot status={scan.status} />
            </StripCell>
            <StripCell label="Hosts swept">{results ? results.counts?.hosts_swept ?? results.hosts_swept ?? 0 : '-'}</StripCell>
            <StripCell label="Hosts alive">{results ? results.counts?.hosts_alive ?? hosts.length : '-'}</StripCell>
            <StripCell label="Open ports">{results ? openPorts : '-'}</StripCell>
          </div>

          {scan.status === 'completed' && results && (
            <>
              {(results.summary || results.truncated) && (
                <Callout tone={results.truncated ? 'amber' : undefined} icon={results.truncated ? ShieldQuestion : undefined}>
                  {results.summary && <div>{results.summary}</div>}
                  {results.truncated && <div style={{ marginTop: results.summary ? 4 : 0 }}>Range was larger than the configured host cap - results are truncated.</div>}
                </Callout>
              )}

              <div className="an-split is-left-aside">
                <section className="tz-card" style={{ minWidth: 0 }}>
                  <header className="tz-card-head">
                    <h2 className="tz-card-title"><Server /> Live hosts</h2>
                    <span className="tz-muted" style={{ fontSize: 12 }}>{filtered.length} of {hosts.length}</span>
                  </header>
                  <div className="tz-toolbar">
                    <SearchBox value={hostQuery} onChange={setHostQuery} placeholder="IP, OS, port or service" ariaLabel="Filter hosts" />
                  </div>
                  {filtered.length === 0 ? (
                    <EmptyBlock icon={Server} title={hosts.length === 0 ? 'No live hosts discovered' : 'No hosts match'} text={hosts.length === 0 ? 'No live hosts discovered in this range.' : 'Try a different filter.'} />
                  ) : (
                    <div className="an-table-wrap">
                      <table className="tz-table">
                        <thead>
                          <tr>
                            <th>Host</th>
                            <th className="tz-num">Ports</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filtered.map((host) => (
                            <tr
                              key={host.ip}
                              className="tz-row"
                              tabIndex={0}
                              aria-selected={selected?.ip === host.ip}
                              onClick={() => setSelectedIp(host.ip)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') setSelectedIp(host.ip);
                              }}
                            >
                              <td>
                                <span className="tz-cell-title tz-mono">{host.ip}</span>
                                <span className="tz-cell-sub" title={host.os_guess || undefined}>{host.os_guess || 'OS unknown'}</span>
                              </td>
                              <td className="tz-num">{host.ports?.length || 0}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>

                <section className="tz-card" style={{ minWidth: 0 }}>
                  {selected ? (
                    <>
                      <header className="tz-card-head">
                        <div style={{ minWidth: 0 }}>
                          <h2 className="tz-card-title tz-mono">{selected.ip}</h2>
                          <p className="tz-card-sub">via {(selected.discovered_via || []).join(', ') || 'unknown'}</p>
                        </div>
                        <div className="tz-group">
                          {selected.ttl != null && <Tag>TTL {selected.ttl}</Tag>}
                          {selected.os_guess && <Tag tone="blue" title="Heuristic, low confidence">{selected.os_guess} (heuristic)</Tag>}
                        </div>
                      </header>
                      {(selected.ports || []).length === 0 ? (
                        <EmptyBlock icon={Server} title="No open ports found" />
                      ) : (
                        <div className="an-table-wrap">
                          <table className="tz-table is-min-640">
                            <thead>
                              <tr>
                                <th className="tz-num">Port</th>
                                <th>Proto</th>
                                <th>State</th>
                                <th>Service</th>
                                <th>Banner</th>
                              </tr>
                            </thead>
                            <tbody>
                              {selected.ports.map((p, idx) => (
                                <tr key={`${p.port}-${p.protocol}-${idx}`} className="tz-row-static">
                                  <td className="tz-num tz-mono">{p.port}</td>
                                  <td style={{ textTransform: 'uppercase' }}>{p.protocol}</td>
                                  <td><StatusDot status={p.state === 'open' ? 'completed' : p.state} label={p.state} /></td>
                                  <td>{p.service_guess || <span className="tz-muted">-</span>}</td>
                                  <td style={{ maxWidth: 360 }}>
                                    {p.banner ? <span className="tz-ellipsis tz-mono" title={p.banner}>{p.banner}</span> : <span className="tz-muted">-</span>}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </>
                  ) : (
                    <EmptyBlock icon={Server} title="Select a host" text="Pick a host on the left to see its open ports." />
                  )}
                </section>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
