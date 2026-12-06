'use client';

import { ConsoleHeader } from '@/components/console';
import { Fragment, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { auditsApi, AuditEntry, AuditAnomaly } from '@/lib/api/audits';
import { NeonButton } from '@/components/ui/NeonButton';
import { Shield, ShieldCheck, ShieldAlert, Download, ChevronRight, RefreshCw, AlertTriangle, Check, Link2 } from 'lucide-react';
import { asArray } from '@/lib/utils/asArray';
import { useUIStore } from '@/lib/store/uiStore';
import Link from 'next/link';
import { RecordDrawer, when } from '@/components/features/records/RecordDrawer';
import { Card, CodeBlock, EmptyBlock, RelTime, SeverityChip, SkeletonRows, StripCell, Tag, pretty } from '@/components/features/scans/TriageKit';
import { Actor, Chip, Pager, SearchBox } from '../_ops/ops';

function ChainIntegrityBadge() {
  const { data: verification, isLoading } = useQuery({
    queryKey: ['audits', 'verify'],
    queryFn: () => auditsApi.verifyChain(),
    refetchInterval: 60000,
  });

  if (isLoading || !verification) {
    return <Tag title="Verifying hash chain">Checking chain integrity...</Tag>;
  }

  const isValid = verification.valid;
  return (
    <Tag
      tone={isValid ? 'green' : 'red'}
      title={
        isValid
          ? `${verification.entries_verified} entries verified, ${verification.legacy_unverified_count} legacy/unverifiable`
          : `Broken at entry #${verification.broken_entry_id}`
      }
    >
      {isValid ? <ShieldCheck style={{ width: 12, height: 12, marginRight: 5 }} /> : <ShieldAlert style={{ width: 12, height: 12, marginRight: 5 }} />}
      {isValid ? 'Chain verified' : `Chain broken at #${verification.broken_entry_id}`}
    </Tag>
  );
}

function AnomaliesPanel({ onOpenEntry }: { onOpenEntry: (id: number) => void }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((state) => state.addToast);
  const [showAcknowledged, setShowAcknowledged] = useState(false);

  const { data, isLoading } = useQuery({
    queryKey: ['audits', 'anomalies', showAcknowledged],
    queryFn: () => auditsApi.listAnomalies({ acknowledged: showAcknowledged ? undefined : false }),
    refetchInterval: 60000,
  });

  const acknowledgeMutation = useMutation({
    mutationFn: (anomalyId: string) => auditsApi.acknowledgeAnomaly(anomalyId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['audits', 'anomalies'] });
    },
    onError: (error: any) => {
      addToast(error.message || 'Failed to acknowledge anomaly', 'error');
    },
  });

  const anomalies = asArray<AuditAnomaly>(data, 'items');

  return (
    <Card
      title="Anomalies"
      icon={AlertTriangle}
      sub="Behavioural signals detected over the audit trail."
      bodyClass=""
      aside={
        <button type="button" className="tz-btn" onClick={() => setShowAcknowledged((v) => !v)}>
          {showAcknowledged ? 'Show unacknowledged only' : 'Show all'}
        </button>
      }
    >
      {isLoading ? (
        <div style={{ padding: 16, display: 'grid', gap: 10 }} aria-busy>
          <span className="tz-skel" style={{ width: '60%' }} />
          <span className="tz-skel" style={{ width: '80%' }} />
        </div>
      ) : anomalies.length === 0 ? (
        <div className="tz-note" data-tone="green" style={{ margin: 12, display: 'flex', alignItems: 'center', gap: 8 }}>
          <Check style={{ width: 15, height: 15, color: 'var(--green)' }} /> No anomalies detected in the current window.
        </div>
      ) : (
        <ul className="ops-inbox">
          {anomalies.map((a: AuditAnomaly) => (
            <li key={a.anomaly_id} className="ops-inbox-row" style={{ gridTemplateColumns: 'auto minmax(0,1fr) auto' }}>
              <SeverityChip severity={a.severity} />
              <div style={{ minWidth: 0 }}>
                <p className="ops-inbox-title">{a.description}</p>
                <p className="ops-inbox-msg">
                  <span className="tz-mono">{a.anomaly_type}</span>
                  {a.actor && <> &middot; actor: {a.actor}</>}
                  {a.detected_at ? <> &middot; <RelTime value={a.detected_at} seconds /></> : null}
                </p>
                {a.entries_involved?.length > 0 && (
                  <span className="tz-group" style={{ flexWrap: 'wrap' }}>
                    {a.entries_involved.slice(0, 12).map((id) => (
                      <button key={id} type="button" className="tz-chip" onClick={() => onOpenEntry(id)}>
                        Entry #{id}
                      </button>
                    ))}
                  </span>
                )}
              </div>
              {!a.acknowledged ? (
                <button
                  type="button"
                  className="tz-btn"
                  disabled={acknowledgeMutation.isPending && acknowledgeMutation.variables === a.anomaly_id}
                  onClick={() => acknowledgeMutation.mutate(a.anomaly_id)}
                >
                  Acknowledge
                </button>
              ) : (
                <Tag tone="green">Acknowledged</Tag>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function actionTone(action: string): 'red' | 'green' | 'amber' | 'blue' | undefined {
  if (action.includes('delete') || action.includes('remove')) return 'red';
  if (action.includes('create') || action.includes('add')) return 'green';
  if (action.includes('update') || action.includes('modify')) return 'amber';
  if (action.includes('login') || action.includes('auth')) return 'blue';
  return undefined;
}

function targetOf(detail: Record<string, any> | null | undefined): string {
  if (!detail) return '';
  const v = detail.target ?? detail.resource ?? detail.entity_id ?? detail.scan_id ?? detail.url ?? detail.id ?? detail.name;
  return v === undefined || v === null ? '' : String(v);
}

const RANGES = [
  { id: 'all', label: 'All time', secs: 0 },
  { id: '24h', label: '24 hours', secs: 86400 },
  { id: '7d', label: '7 days', secs: 86400 * 7 },
  { id: '30d', label: '30 days', secs: 86400 * 30 },
];

export default function AuditsPage() {
  const [filters, setFilters] = useState({
    actor: '',
    action: '',
    limit: 100,
    offset: 0,
  });
  const [range, setRange] = useState('all');
  const [open, setOpen] = useState<number | null>(null);
  const [viewing, setViewing] = useState<number | null>(null);

  const { data: audits, isLoading, isError, refetch, isFetching } = useQuery({
    queryKey: ['audits', filters],
    queryFn: () => auditsApi.list(filters),
    refetchInterval: 30000, // Auto-refresh every 30 seconds
  });
  const auditRows = asArray<AuditEntry>(audits, 'items');
  const total = audits?.total || 0;

  const rows = useMemo(() => {
    const r = RANGES.find((x) => x.id === range);
    if (!r || !r.secs) return auditRows;
    const min = Date.now() / 1000 - r.secs;
    return auditRows.filter((a) => a.created_at >= min);
  }, [auditRows, range]);

  const actors = new Set(auditRows.map((a) => a.actor)).size;
  const destructive = auditRows.filter((a) => actionTone(a.action) === 'red').length;
  const filtered = Boolean(filters.actor || filters.action || range !== 'all');

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Audit Logs']}
        title="Audit Logs"
        icon={Shield}
        subtitle={`Security trail · ${audits?.total || 0} entries`}
        /* div, not p: ChainIntegrityBadge renders inline tags only. */
        pills={<ChainIntegrityBadge />}
        actions={
          <Link href="/audits/evidence-pack">
            <NeonButton variant="secondary">
              <Download className="w-4 h-4 mr-2" />
              Evidence Pack
            </NeonButton>
          </Link>
        }
      />

      <div className="tz-strip" aria-label="Audit summary">
        <StripCell label="Entries" sub="In the audit trail">{isLoading ? '-' : total.toLocaleString()}</StripCell>
        <StripCell label="Actors" sub="On this page">{isLoading ? '-' : actors}</StripCell>
        <StripCell label="Destructive actions" sub="Deletes and removals on this page">
          <span style={destructive > 0 ? { color: 'var(--red)' } : undefined}>{isLoading ? '-' : destructive}</span>
        </StripCell>
        <StripCell label="Refresh" sub="Polls every 30 seconds" small>
          {isFetching ? 'Refreshing...' : 'Live'}
        </StripCell>
      </div>

      <AnomaliesPanel onOpenEntry={setViewing} />

      <RecordDrawer
        id={viewing}
        queryKey="audits"
        fetcher={() => auditsApi.get(viewing!)}
        title="Audit entry"
        onClose={() => setViewing(null)}
        rows={(a) => [
          { label: 'Entry', value: `#${a.id}`, mono: true },
          { label: 'Actor', value: a.actor },
          { label: 'Action', value: a.action, mono: true },
          { label: 'Timestamp', value: when(a.created_at) },
          { label: 'Entry hash', value: a.entry_hash || 'legacy (unverifiable)', mono: true },
          { label: 'Previous hash', value: a.previous_hash || '-', mono: true },
        ]}
      >
        {(a) => <CodeBlock title="Detail" code={pretty(a.detail)} maxHeight={320} />}
      </RecordDrawer>

      <section className="tz-card" aria-label="Audit log">
        <div className="tz-toolbar">
          <SearchBox
            value={filters.actor}
            onChange={(v) => setFilters({ ...filters, actor: v, offset: 0 })}
            placeholder="Filter by actor..."
            label="Filter by actor"
          />
          <div className="tz-search" style={{ maxWidth: 280 }}>
            <input
              type="text"
              style={{ paddingLeft: 12 }}
              placeholder="Filter by action..."
              aria-label="Filter by action"
              value={filters.action}
              onChange={(e) => setFilters({ ...filters, action: e.target.value, offset: 0 })}
            />
          </div>
          <span className="tz-group" role="group" aria-label="Time range">
            <span className="tz-group-label">Range</span>
            {RANGES.map((r) => (
              <Chip key={r.id} active={range === r.id} onClick={() => setRange(r.id)}>
                {r.label}
              </Chip>
            ))}
          </span>
          <span className="tz-spacer" />
          {filtered && (
            <button
              type="button"
              className="tz-btn"
              onClick={() => {
                setFilters({ actor: '', action: '', limit: 100, offset: 0 });
                setRange('all');
              }}
            >
              Reset
            </button>
          )}
        </div>

        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load audit logs" text="The API did not respond. Check the connection and try again.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && rows.length === 0 ? (
          <EmptyBlock icon={Shield} title="No Audit Logs" text={filtered ? 'No entries match these filters. Widen the range or clear the actor/action filters.' : 'No audit entries found'} />
        ) : (
          <>
            <div className="tz-scroll">
              <table className="tz-table ops-table">
                <thead>
                  <tr>
                    <th style={{ width: 28 }}>
                      <span className="sr-only">Expand</span>
                    </th>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Details</th>
                  </tr>
                </thead>
                {isLoading ? (
                  <SkeletonRows rows={10} cols={6} />
                ) : (
                  <tbody>
                    {rows.map((audit) => {
                      const isOpen = open === audit.id;
                      const target = targetOf(audit.detail);
                      return (
                        <Fragment key={audit.id}>
                          <tr
                            className="tz-row"
                            tabIndex={0}
                            aria-expanded={isOpen}
                            onClick={() => setOpen(isOpen ? null : audit.id)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.preventDefault();
                                setOpen(isOpen ? null : audit.id);
                              }
                            }}
                          >
                            <td>
                              <ChevronRight className="ops-chev" data-open={isOpen} />
                            </td>
                            <td>
                              <RelTime value={audit.created_at} seconds />
                            </td>
                            <td>
                              <Actor name={audit.actor} />
                            </td>
                            <td>
                              <Tag tone={actionTone(audit.action)}>{audit.action}</Tag>
                            </td>
                            <td>
                              <span className="tz-mono tz-ellipsis" style={{ maxWidth: 220 }} title={target}>
                                {target || <span className="tz-muted">-</span>}
                              </span>
                            </td>
                            <td>
                              <span className="tz-muted tz-ellipsis" style={{ maxWidth: 360 }}>
                                {JSON.stringify(audit.detail)}
                              </span>
                            </td>
                          </tr>
                          {isOpen && (
                            <tr className="ops-expand">
                              <td />
                              <td colSpan={5}>
                                <div style={{ display: 'grid', gap: 10, padding: '6px 0 12px' }}>
                                  <CodeBlock title="Detail" code={pretty(audit.detail)} maxHeight={220} />
                                  <button type="button" className="tz-btn" style={{ justifySelf: 'start' }} onClick={() => setViewing(audit.id)}>
                                    Open entry
                                  </button>
                                  <dl className="ops-kvgrid">
                                    <div>
                                      <dt>Entry</dt>
                                      <dd className="tz-mono">#{audit.id}</dd>
                                    </div>
                                    <div>
                                      <dt>Timestamp</dt>
                                      <dd>{new Date(audit.created_at * 1000).toLocaleString()}</dd>
                                    </div>
                                    <div>
                                      <dt>
                                        <Link2 style={{ width: 11, height: 11, display: 'inline', marginRight: 4 }} />
                                        Entry hash
                                      </dt>
                                      <dd className="tz-mono">{audit.entry_hash || 'legacy (unverifiable)'}</dd>
                                    </div>
                                    <div>
                                      <dt>Previous hash</dt>
                                      <dd className="tz-mono">{audit.previous_hash || '-'}</dd>
                                    </div>
                                  </dl>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                )}
              </table>
            </div>
            <Pager
              from={rows.length === 0 ? 0 : filters.offset + 1}
              to={filters.offset + rows.length}
              total={total}
              noun="entries"
              canPrev={filters.offset > 0}
              canNext={filters.offset + auditRows.length < total}
              busy={isLoading}
              onPrev={() => setFilters({ ...filters, offset: Math.max(0, filters.offset - filters.limit) })}
              onNext={() => setFilters({ ...filters, offset: filters.offset + filters.limit })}
            />
          </>
        )}
      </section>
    </div>
  );
}
