'use client';

import { ConsoleHeader } from '@/components/console';
import Link from 'next/link';
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { reconApi } from '@/lib/api/recon';
import { Radar, Plus, Globe, Network, Link2, FolderTree } from 'lucide-react';
import {
  Card,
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

export default function ReconDashboardPage() {
  const [filter, setFilter] = useState('');

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['recon-list'],
    queryFn: () => reconApi.list(100, 0),
    refetchInterval: (query) =>
      (query.state.data?.scans || []).some((s) => s.status === 'running') ? 3000 : false,
  });

  const scans = data?.scans || [];
  const q = filter.trim().toLowerCase();
  const filtered = useMemo(
    () => scans.filter((s) => !q || [s.target, s.status, s.created_by].join(' ').toLowerCase().includes(q)),
    [scans, q]
  );

  const totals = useMemo(() => {
    const sum = (k: 'subdomains' | 'open_ports' | 'endpoints' | 'directories') =>
      scans.reduce((acc, s) => acc + (s.statistics?.[k] || 0), 0);
    return {
      scans: scans.length,
      running: scans.filter((s) => s.status === 'running').length,
      subdomains: sum('subdomains'),
      endpoints: sum('endpoints'),
      directories: sum('directories'),
      ports: sum('open_ports'),
    };
  }, [scans]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Recon']}
        title="Recon"
        icon={Radar}
        subtitle="Attack-surface discovery across your authorized targets"
        actions={
          <Link href="/recon/new" className="tz-btn tz-btn-primary">
            <Plus /> New recon
          </Link>
        }
      />

      {isLoading ? (
        <>
          <StripSkeleton cells={6} />
          <PanelSkeleton rows={8} minHeight={320} />
        </>
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load recon scans" message={errMsg(error, 'Failed to load recon scans')} onRetry={() => refetch()} />
        </section>
      ) : (
        <>
          <div className="tz-strip" aria-label="Recon totals">
            <StripCell label="Recon runs">{totals.scans}</StripCell>
            <StripCell label="Running">{totals.running}</StripCell>
            <StripCell label="Subdomains"><span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}><Globe style={{ width: 14, height: 14, opacity: 0.6 }} />{totals.subdomains}</span></StripCell>
            <StripCell label="Open ports"><span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}><Network style={{ width: 14, height: 14, opacity: 0.6 }} />{totals.ports}</span></StripCell>
            <StripCell label="Endpoints"><span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}><Link2 style={{ width: 14, height: 14, opacity: 0.6 }} />{totals.endpoints}</span></StripCell>
            <StripCell label="Directories"><span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}><FolderTree style={{ width: 14, height: 14, opacity: 0.6 }} />{totals.directories}</span></StripCell>
          </div>

          <section className="tz-card">
            <header className="tz-card-head">
              <div>
                <h2 className="tz-card-title">Recon runs</h2>
                <p className="tz-card-sub">Each run only discovers attack surface. Chained web scans are opt-in per run, not automatic.</p>
              </div>
            </header>
            <div className="tz-toolbar">
              <SearchBox value={filter} onChange={setFilter} placeholder="Filter by target, status, owner..." ariaLabel="Filter recon runs" />
            </div>

            {filtered.length === 0 ? (
              <EmptyBlock
                icon={Radar}
                title={scans.length ? 'No runs match' : 'No recon runs yet'}
                text={scans.length ? undefined : 'Start a recon run against an authorized target to map its attack surface.'}
              />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-760">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Status</th>
                      <th className="tz-num">Subdomains</th>
                      <th className="tz-num">Ports</th>
                      <th className="tz-num">Endpoints</th>
                      <th className="tz-num">Directories</th>
                      <th>Started</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((s) => (
                      <tr key={s.scan_id} className="tz-row">
                        <td style={{ maxWidth: 320 }}>
                          <Link href={`/recon/${s.scan_id}`} className="an-link tz-mono tz-cell-title">
                            <span className="tz-ellipsis" title={s.target}>{s.target}</span>
                          </Link>
                          {s.created_by ? <div className="tz-muted" style={{ fontSize: 11.5 }}>by {s.created_by}</div> : null}
                        </td>
                        <td><StatusDot status={s.status} /></td>
                        <td className="tz-num">{s.statistics?.subdomains ?? 0}</td>
                        <td className="tz-num">{s.statistics?.open_ports ?? 0}</td>
                        <td className="tz-num">{s.statistics?.endpoints ?? 0}</td>
                        <td className="tz-num">{s.statistics?.directories ?? 0}</td>
                        <td><RelTime value={s.created_at} seconds /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
