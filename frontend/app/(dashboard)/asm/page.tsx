'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Database, History, Radar, ShieldAlert, Target } from 'lucide-react';
import { asmApi, ASMAsset } from '@/lib/api/asm';
import { useUIStore } from '@/lib/store/uiStore';
import { PassiveLookup } from '@/components/features/asm/PassiveLookup';
import { ReconIngest } from '@/components/features/asm/ReconIngest';
import {
  Bars,
  Card,
  Chips,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  ScoreChip,
  SearchBox,
  SeverityChip,
  StripCell,
  StripSkeleton,
  TableSkeleton,
  Tag,
  errMsg,
  normSeverity,
} from '@/components/features/analysis-kit';

const TYPE_OPTIONS = ['all', 'domain', 'subdomain', 'ip', 'service', 'endpoint', 'directory'];
const SEVERITY_OPTIONS = ['all', 'critical', 'high', 'medium', 'low', 'info'];

function normalizeTarget(value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) return '';
  try {
    if (trimmed.includes('://')) {
      return new URL(trimmed).hostname.replace(/^\*\./, '');
    }
  } catch {
    // Fall through to host-only cleanup for partially typed URLs.
  }
  return trimmed.split('/')[0].split(':')[0].replace(/^\*\./, '');
}

function formatDate(ts?: number): string {
  if (!ts) return 'Never';
  return new Date(ts * 1000).toLocaleString();
}

function passiveInfo(asset: ASMAsset) {
  if (asset.asset_type !== 'domain') return null;
  const asnRanges = (asset.metadata?.asn_ranges || []) as Array<{ query: string; asn: string | null; prefixes?: string[] }>;
  const whois = asset.metadata?.whois_info as { registrar?: string; created?: string; expires?: string } | null | undefined;
  return asnRanges.length > 0 || whois ? { asnRanges, whois } : null;
}

export default function ASMPage() {
  const queryClient = useQueryClient();
  const addToast = useUIStore((state) => state.addToast);
  const [targetInput, setTargetInput] = useState('');
  const [rootTarget, setRootTarget] = useState('');
  const [assetType, setAssetType] = useState('');
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');

  const normalizedTarget = normalizeTarget(targetInput);
  const queryTarget = rootTarget || undefined;

  const overviewQuery = useQuery({
    queryKey: ['asm-overview', queryTarget],
    queryFn: () => asmApi.overview(queryTarget),
    refetchInterval: 15_000,
  });

  const assetsQuery = useQuery({
    queryKey: ['asm-assets', queryTarget, assetType, severity, search],
    queryFn: () =>
      asmApi.assets({
        root_target: queryTarget,
        asset_type: assetType || undefined,
        severity: severity || undefined,
        q: search || undefined,
        status: 'active',
        limit: 100,
      }),
    refetchInterval: 15_000,
  });

  const snapshotsQuery = useQuery({
    queryKey: ['asm-snapshots', queryTarget],
    queryFn: () => asmApi.snapshots(queryTarget),
    refetchInterval: 20_000,
  });

  const alertsQuery = useQuery({
    queryKey: ['asm-alerts', queryTarget],
    queryFn: () => asmApi.alerts({ root_target: queryTarget, status: 'open', limit: 25 }),
    refetchInterval: 15_000,
  });

  const startMutation = useMutation({
    mutationFn: () => asmApi.startScan(normalizedTarget),
    onSuccess: async (result) => {
      setRootTarget(result.target);
      addToast('ASM inventory scan started', 'success');
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['asm-overview'] }),
        queryClient.invalidateQueries({ queryKey: ['asm-assets'] }),
        queryClient.invalidateQueries({ queryKey: ['asm-snapshots'] }),
        queryClient.invalidateQueries({ queryKey: ['asm-alerts'] }),
      ]);
    },
    onError: (error: any) => {
      addToast(error?.message || 'Failed to start ASM scan', 'error');
    },
  });

  const closeAlertMutation = useMutation({
    mutationFn: (alertId: string) => asmApi.closeAlert(alertId),
    onSuccess: async () => {
      addToast('ASM alert closed', 'success');
      await alertsQuery.refetch();
    },
    onError: (error: any) => addToast(error?.message || 'Failed to close alert', 'error'),
  });

  const overview = overviewQuery.data;
  const assets = assetsQuery.data?.items || [];
  const alerts = alertsQuery.data?.items || [];
  const snapshots = snapshotsQuery.data?.items || [];
  const topTypes = useMemo(
    () =>
      Object.entries(overview?.by_type || {})
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6),
    [overview?.by_type]
  );
  const maxRisk = overview?.max_risk ?? 0;
  const riskTone = maxRisk >= 85 ? 'var(--red)' : maxRisk >= 65 ? 'var(--amber)' : undefined;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Attack Surface Management']}
        title="Attack Surface Management"
        icon={Radar}
        subtitle="External asset inventory, exposure risk, snapshot diffing, and alert triage from authorized recon."
        actions={
          <div className="an-row" style={{ flexWrap: 'nowrap' }}>
            <input
              value={targetInput}
              onChange={(event) => setTargetInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && normalizedTarget && !startMutation.isPending) startMutation.mutate();
              }}
              placeholder="example.com"
              aria-label="Scan target"
              style={{ height: 34, width: 220, padding: '0 12px' }}
            />
            <button type="button" className="tz-btn" data-tone="primary" style={{ height: 34 }} onClick={() => startMutation.mutate()} disabled={!normalizedTarget || startMutation.isPending}>
              <Radar /> {startMutation.isPending ? 'Starting...' : 'Scan'}
            </button>
            <Link href="/asm/monitoring" className="tz-btn" style={{ height: 34 }}>
              <History /> Change monitoring
            </Link>
          </div>
        }
      />

      {overviewQuery.isLoading ? (
        <StripSkeleton cells={4} />
      ) : (
        <div className="tz-strip" aria-label="Attack surface summary">
          <StripCell label="Active assets" sub={queryTarget ? `for ${queryTarget}` : 'all targets'}>{overview?.total_assets ?? 0}</StripCell>
          <StripCell label="Open alerts">
            <span style={(overview?.open_alerts ?? 0) > 0 ? { color: 'var(--amber)' } : undefined}>{overview?.open_alerts ?? 0}</span>
          </StripCell>
          <StripCell label="Max risk" sub="out of 100">
            <span style={riskTone ? { color: riskTone } : undefined}>{maxRisk}</span>
          </StripCell>
          <StripCell label="Average risk">{overview?.average_risk ?? 0}</StripCell>
        </div>
      )}

      <div className="an-split is-wide-aside">
        <section className="tz-card" style={{ minWidth: 0 }}>
          <header className="tz-card-head">
            <div style={{ minWidth: 0 }}>
              <h2 className="tz-card-title"><Database /> Asset inventory</h2>
              <p className="tz-card-sub">{assetsQuery.data?.total ?? 0} active asset(s)</p>
            </div>
          </header>
          <div className="tz-toolbar">
            <SearchBox value={search} onChange={setSearch} placeholder="Search assets..." ariaLabel="Search assets" />
            <Chips
              label="Type"
              value={assetType || 'all'}
              onChange={(v) => setAssetType(v === 'all' ? '' : v)}
              options={TYPE_OPTIONS.map((t) => ({ id: t, label: t }))}
            />
            <Chips
              label="Severity"
              value={severity || 'all'}
              onChange={(v) => setSeverity(v === 'all' ? '' : v)}
              options={SEVERITY_OPTIONS.map((s) => ({ id: s, label: s, dot: s === 'all' ? undefined : { sev: s } }))}
            />
          </div>

          {assetsQuery.isLoading ? (
            <TableSkeleton rows={8} cols={5} />
          ) : assetsQuery.error ? (
            <ErrorBlock title="Could not load assets" message={errMsg(assetsQuery.error, 'Failed to load ASM assets')} onRetry={() => assetsQuery.refetch()} />
          ) : assets.length === 0 ? (
            <EmptyBlock
              icon={Database}
              title={search || assetType || severity ? 'No assets match these filters' : 'No ASM assets yet'}
              text={search || assetType || severity ? 'Try a different search term or clear a filter.' : 'Start an authorized scan to build the inventory.'}
            />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Type</th>
                    <th>Risk</th>
                    <th>Reason</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((asset) => {
                    const passive = passiveInfo(asset);
                    return (
                      <tr key={asset.asset_id} className="tz-row-static">
                        <td style={{ maxWidth: 320 }}>
                          <span className="tz-cell-title tz-mono tz-ellipsis" title={asset.value}>{asset.value}</span>
                          {asset.root_target && asset.root_target !== asset.value && (
                            <span className="tz-cell-sub" title={asset.root_target}>{asset.root_target}</span>
                          )}
                        </td>
                        <td><Tag>{asset.asset_type}</Tag></td>
                        <td>
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            <ScoreChip score={asset.risk_score} severity={normSeverity(asset.severity)} />
                            <span className="tz-muted" style={{ fontSize: 12, textTransform: 'capitalize' }}>{normSeverity(asset.severity)}</span>
                          </span>
                        </td>
                        <td style={{ maxWidth: 340 }}>
                          <span className="tz-ellipsis" title={asset.evidence?.risk_reason || 'Inventory signal'}>{asset.evidence?.risk_reason || 'Inventory signal'}</span>
                          {passive && (
                            <span className="tz-cell-sub">
                              {passive.asnRanges.slice(0, 2).map((entry) => `${entry.asn ? `AS${entry.asn}` : 'ASN unknown'}${entry.prefixes?.length ? ` · ${entry.prefixes.join(', ')}` : ''}`).join('  |  ')}
                              {passive.whois?.registrar ? `${passive.asnRanges.length ? '  |  ' : ''}Registrar: ${passive.whois.registrar}` : ''}
                            </span>
                          )}
                        </td>
                        <td style={{ whiteSpace: 'nowrap' }} title={formatDate(asset.last_seen)}>
                          {asset.last_seen ? <RelTime value={asset.last_seen} seconds /> : <span className="tz-muted">Never</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <aside className="an-stack">
          <Card title="Open alerts" icon={ShieldAlert} sub={`${alerts.length} open`} bodyClass="">
            {alertsQuery.isLoading ? (
              <PanelSkeleton rows={3} title={false} />
            ) : alertsQuery.error ? (
              <ErrorBlock title="Could not load alerts" message={errMsg(alertsQuery.error, 'Failed to load alerts')} onRetry={() => alertsQuery.refetch()} />
            ) : alerts.length === 0 ? (
              <EmptyBlock icon={Check} title="No open ASM alerts" />
            ) : (
              alerts.map((alert) => (
                <div key={alert.alert_id} className="an-item">
                  <div className="an-item-head">
                    <span className="an-item-title">{alert.title}</span>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flex: 'none' }}>
                      <SeverityChip severity={alert.severity} />
                      <button type="button" className="tz-icon-btn" onClick={() => closeAlertMutation.mutate(alert.alert_id)} title="Close alert" aria-label="Close alert">
                        <Check />
                      </button>
                    </span>
                  </div>
                  {alert.detail && <p className="an-item-sub">{alert.detail}</p>}
                </div>
              ))
            )}
          </Card>

          <Card title="Asset mix" icon={Target}>
            {topTypes.length ? <Bars rows={topTypes} total={Math.max(1, overview?.total_assets || 1)} /> : <p className="an-hint">No asset distribution yet.</p>}
          </Card>

          <Card title="Snapshots" icon={History} bodyClass="">
            {snapshotsQuery.isLoading ? (
              <PanelSkeleton rows={3} title={false} />
            ) : snapshots.length === 0 ? (
              <p className="an-hint" style={{ padding: 14 }}>Snapshots will appear after the first ASM scan completes.</p>
            ) : (
              snapshots.slice(0, 6).map((snapshot) => (
                <div key={snapshot.snapshot_id} className="an-item">
                  <div className="an-item-head">
                    <span className="an-item-title tz-mono tz-ellipsis" title={snapshot.root_target}>{snapshot.root_target}</span>
                    <span className="tz-muted" style={{ fontSize: 12, flex: 'none' }} title={formatDate(snapshot.created_at)}>
                      <RelTime value={snapshot.created_at} seconds />
                    </span>
                  </div>
                  <p className="an-item-sub">
                    <span style={{ color: 'var(--green)' }}>+{snapshot.diff?.new_count || 0} new</span>
                    {' · '}
                    <span style={{ color: 'var(--amber)' }}>{snapshot.diff?.changed_count || 0} changed</span>
                    {' · '}
                    <span style={{ color: 'var(--red)' }}>{snapshot.diff?.removed_count || 0} removed</span>
                  </p>
                </div>
              ))
            )}
          </Card>
        </aside>
      </div>

      <ReconIngest onIngested={setRootTarget} />

      <PassiveLookup defaultDomain={queryTarget || undefined} />
    </div>
  );
}
