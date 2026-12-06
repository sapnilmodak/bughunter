'use client';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { mobileApi, type MobileFinding } from '@/lib/api/mobile';
import { AlertTriangle, ShieldCheck } from 'lucide-react';
import { DeviceTesting } from '@/components/features/mobile/DeviceTesting';
import { TenantGate } from '@/components/features/workspaces/TenantGate';
import { AndroidIntelligence, ScanStages } from '@/components/features/mobile/AndroidIntelligence';
import {
  Block,
  Card,
  CategoryTiles,
  type Col,
  DetailSkeleton,
  DownloadButton,
  EmptyBlock,
  ExpandTable,
  FailedPanel,
  FilterBar,
  HeaderActions,
  NotFoundCard,
  ProgressPanel,
  Sev,
  SummaryStrip,
  Tag,
} from '@/components/features/scanner/ScannerKit';
import { DeleteScanButton, useLiveProgress } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { useRouter } from 'next/navigation';

type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info';
type CategoryFilter =
  | 'all'
  | 'permissions'
  | 'exposure'
  | 'transport_security'
  | 'hardcoded_secret'
  | 'binary_hardening';

const CATEGORY_LABEL: Record<string, string> = {
  permissions: 'Permissions',
  exposure: 'Exposure',
  transport_security: 'Transport Security',
  hardcoded_secret: 'Hardcoded Secrets',
  binary_hardening: 'Binary Hardening',
};

const SEVS = ['critical', 'high', 'medium', 'low', 'info'] as const;

function DeepAnalysisCard({ deep }: { deep: any }) {
  if (!deep || typeof deep !== 'object') return null;
  const surf = deep.attack_surface || {};
  const scan = deep.exhaustive_scan || {};
  const native: any[] = Array.isArray(deep.native_inventory) ? deep.native_inventory : [];
  const secrets: any[] = Array.isArray(scan.secrets) ? scan.secrets : [];
  const endpoints: string[] = Array.isArray(scan.endpoints) ? scan.endpoints : [];
  const entries: any[] = Array.isArray(surf.exported_entry_points) ? surf.exported_entry_points : [];
  const riskColor = surf.overall_risk === 'high' ? '#f87171' : surf.overall_risk === 'medium' ? '#fbbf24' : '#34d399';
  const unsafeNative = native.filter((n) => n.overflow_surface);

  return (
    <Card title="Deep analysis — attack surface & leaks" sub="Where an attacker could reach, and what leaked (decompile + per-file scan)">
      <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <span className="tz-tag" style={{ borderColor: riskColor, color: riskColor }}>attack surface: {surf.overall_risk || 'n/a'}</span>
          <span className="tz-muted" style={{ fontSize: 12 }}>
            {surf.exported_count ?? 0} exported · {secrets.length} secret(s) · {endpoints.length} endpoint(s) · {unsafeNative.length} native overflow-surface lib(s)
          </span>
        </div>

        {entries.length > 0 && (
          <div>
            <div className="tz-muted" style={{ fontSize: 12, marginBottom: 4 }}>Exported entry points (attacker-reachable)</div>
            <div className="sk-chips">
              {entries.slice(0, 40).map((e, i) => (
                <span key={i} className="tz-tag tz-mono" title={e.reason}
                  style={{ borderColor: e.risk === 'high' ? '#f87171' : '#fbbf24' }}>
                  {e.component}{e.permission_guarded ? ' 🔒' : ' ⚠'}
                </span>
              ))}
            </div>
            <div style={{ display: 'flex', gap: 8, marginTop: 6, flexWrap: 'wrap' }}>
              {surf.deeplink_capable && <span className="tz-tag">deeplink-capable</span>}
              {surf.webview_js_bridge?.exposed && <span className="tz-tag" style={{ borderColor: '#f87171' }}>WebView JS bridge</span>}
              {(surf.dangerous_flags || []).map((f: any, i: number) => <span key={i} className="tz-tag" title={f.label}>{f.flag}</span>)}
            </div>
          </div>
        )}

        {(surf.dangerous_permissions || []).length > 0 && (
          <div>
            <div className="tz-muted" style={{ fontSize: 12, marginBottom: 4 }}>Dangerous permissions</div>
            <div className="sk-chips">{surf.dangerous_permissions.map((p: string) => <span key={p} className="tz-tag tz-mono">{p.replace('android.permission.', '')}</span>)}</div>
          </div>
        )}

        {secrets.length > 0 && (
          <div>
            <div className="tz-muted" style={{ fontSize: 12, marginBottom: 4 }}>Leaked secrets (redacted)</div>
            <div className="an-table-wrap">
              <table className="tz-table is-min-640"><thead><tr><th>Type</th><th>Value</th><th>Source</th></tr></thead>
                <tbody>{secrets.slice(0, 60).map((s, i) => (
                  <tr key={i} className="tz-row-static"><td><span className="tz-tag">{s.kind}</span></td>
                    <td className="tz-mono">{s.redacted}</td>
                    <td className="tz-mono" style={{ maxWidth: 280 }}><span className="tz-ellipsis" title={s.source}>{s.source}</span></td></tr>
                ))}</tbody>
              </table>
            </div>
          </div>
        )}

        {endpoints.length > 0 && (
          <details>
            <summary className="tz-muted" style={{ fontSize: 12, cursor: 'pointer' }}>Network endpoints ({endpoints.length})</summary>
            <div className="sk-chips" style={{ marginTop: 6 }}>{endpoints.slice(0, 80).map((u) => <span key={u} className="tz-tag tz-mono" title={u}>{u.length > 60 ? u.slice(0, 57) + '…' : u}</span>)}</div>
          </details>
        )}

        {unsafeNative.length > 0 && (
          <div>
            <div className="tz-muted" style={{ fontSize: 12, marginBottom: 4 }}>Native overflow surface (feeds gated exploit engine)</div>
            {unsafeNative.slice(0, 20).map((n, i) => (
              <div key={i} style={{ fontSize: 12.5, marginBottom: 3 }}>
                <span className="tz-mono">{n.lib}</span> — <span style={{ color: '#f87171' }}>{(n.unsafe_imports || []).join(', ')}</span>
              </div>
            ))}
          </div>
        )}

        {(deep.deeplinks || []).length > 0 && (
          <div>
            <div className="tz-muted" style={{ fontSize: 12, marginBottom: 4 }}>Deeplinks (attacker/web-reachable URIs)</div>
            <div className="an-table-wrap">
              <table className="tz-table is-min-640"><thead><tr><th>URI</th><th>Component</th><th>Web</th></tr></thead>
                <tbody>{deep.deeplinks.slice(0, 50).map((d: any, i: number) => (
                  <tr key={i} className="tz-row-static"><td className="tz-mono">{d.uri}</td>
                    <td className="tz-mono" style={{ maxWidth: 240 }}><span className="tz-ellipsis" title={d.component}>{d.component}</span></td>
                    <td>{d.web_reachable ? <span className="tz-tag" style={{ borderColor: '#f87171' }}>browsable</span> : ''}</td></tr>
                ))}</tbody>
              </table>
            </div>
          </div>
        )}

        {(deep.exported_triggers || []).length > 0 && (
          <details>
            <summary className="tz-muted" style={{ fontSize: 12, cursor: 'pointer' }}>How to trigger exported components ({deep.exported_triggers.length})</summary>
            <div style={{ marginTop: 6 }}>{deep.exported_triggers.slice(0, 40).map((t: any, i: number) => (
              <div key={i} style={{ fontSize: 12, marginBottom: 4 }}>
                <span className="tz-tag">{t.type}</span>{t.permission_guarded ? ' 🔒' : ' ⚠'}{' '}
                <code className="tz-mono">{t.adb_hint}</code>
              </div>
            ))}</div>
          </details>
        )}

        {deep.firebase && deep.firebase.project_id && (
          <div>
            <div className="tz-muted" style={{ fontSize: 12, marginBottom: 4 }}>Firebase config</div>
            <div style={{ fontSize: 12.5 }}>
              <div>project: <span className="tz-mono">{deep.firebase.project_id}</span></div>
              {deep.firebase.database_url && <div>DB: <span className="tz-mono">{deep.firebase.database_url}</span> {deep.firebase.open_db_check && <span className="tz-tag" style={{ borderColor: '#fbbf24' }} title={deep.firebase.open_db_check}>check open DB</span>}</div>}
              {deep.firebase.storage_bucket && <div>bucket: <span className="tz-mono">{deep.firebase.storage_bucket}</span></div>}
            </div>
          </div>
        )}

        {(deep.trackers || []).length > 0 && (
          <div>
            <div className="tz-muted" style={{ fontSize: 12, marginBottom: 4 }}>Third-party SDKs / trackers</div>
            <div className="sk-chips">{deep.trackers.map((t: any) => <span key={t.sdk} className="tz-tag">{t.sdk}</span>)}</div>
          </div>
        )}

        {deep.endpoint_classification?.cleartext_count > 0 && (
          <div style={{ fontSize: 12.5, color: '#fbbf24' }}>
            ⚠ {deep.endpoint_classification.cleartext_count} cleartext (http://) endpoint(s) across {deep.endpoint_classification.host_count} host(s)
          </div>
        )}
      </div>
    </Card>
  );
}

export default function MobileResultsPage(props: { params: Promise<{ id: string }> }) {
  return (
    <TenantGate>
      <MobileResultsView {...props} />
    </TenantGate>
  );
}

function MobileResultsView({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');
  const [isDownloading, setIsDownloading] = useState(false);

  const { data: scan, isLoading } = useQuery({
    queryKey: ['mobile-scan', params.id],
    queryFn: () => mobileApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      // the light /progress poll below drives live updates; this is only its fallback
      return status === 'completed' || status === 'failed' ? false : 15000;
    },
  });

  const router = useRouter();
  const live = useLiveProgress({
    queryKey: ['mobile-scan', params.id],
    status: scan?.status,
    fetchProgress: () => mobileApi.getProgress(params.id),
  });

  const results = scan?.results;

  const downloadReport = async () => {
    setIsDownloading(true);
    try {
      const blob = await mobileApi.exportPdf(params.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `anaveshak-mobile-${params.id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloading(false);
    }
  };

  const visibleFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (results?.findings || []).filter((f: MobileFinding) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        f.location.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q)
      );
    });
  }, [results, searchQuery, severityFilter, categoryFilter]);

  const columns: Col<MobileFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    { key: 'cat', header: 'Category', cell: (f) => <Tag>{CATEGORY_LABEL[f.category] || f.category}</Tag> },
    {
      key: 'status',
      header: 'Validation',
      cell: (f) => (f.validation_status ? <Tag>{f.validation_status.replace(/_/g, ' ')}</Tag> : <span className="tz-muted">-</span>),
    },
    { key: 'rule', header: 'Rule', cell: (f) => <span className="tz-mono tz-muted">{f.rule_id}</span> },
    { key: 'loc', header: 'Location', cell: (f) => <span className="tz-ellipsis tz-mono" style={{ maxWidth: 300 }} title={f.location}>{f.location}</span> },
    { key: 'desc', header: 'Description', cell: (f) => <span className="sk-clamp" style={{ minWidth: 240, maxWidth: 420 }} title={f.description}>{f.description}</span> },
  ];

  const header = (
    <ConsoleHeader
      crumbs={['Analysis', 'Mobile', 'Detail']}
      title="Mobile Scan"
      subtitle={scan ? `${results?.package_identifier || scan.file_path}${results?.version ? ` · v${results.version}` : ''}` : isLoading ? 'Loading scan...' : undefined}
      pills={scan ? <Tag>{scan.platform === 'android' ? 'Android (APK)' : 'iOS (IPA)'}</Tag> : undefined}
      actions={
        scan ? (
          <HeaderActions status={scan.status}>
            {scan.status === 'completed' && <DownloadButton onClick={downloadReport} busy={isDownloading} />}
            <DeleteScanButton
              name={results?.package_identifier || scan.file_path || params.id}
              status={scan.status}
              onDelete={() => mobileApi.delete(params.id)}
              invalidate={[['mobile-scans']]}
              onDeleted={() => router.push('/mobile')}
            />
          </HeaderActions>
        ) : undefined
      }
    />
  );

  if (isLoading) {
    return (
      <div className="console-stack">
        {header}
        <DetailSkeleton />
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="console-stack">
        {header}
        <NotFoundCard noun="Scan" />
      </div>
    );
  }

  return (
    <div className="console-stack">
      {header}

      {scan.status === 'running' && (
        <>
          <ProgressPanel stage={(live.progress ?? scan.progress)?.stage} percentage={(live.progress ?? scan.progress)?.percentage} />
          {live.error && <p role="alert" className="tz-muted">Live progress unavailable: {live.error}</p>}
        </>
      )}
      {scan.status === 'failed' && <FailedPanel error={scan.progress?.error} />}
      {scan.status === 'failed' && scan.progress?.stages && <ScanStages stages={scan.progress.stages} />}

      {scan.status === 'completed' && results && (
        <>
          <SummaryStrip
            status={scan.status}
            target={results.package_identifier || scan.file_path}
            createdAt={scan.created_at}
            updatedAt={scan.updated_at}
            riskScore={results.risk_score}
            riskLabel={results.risk ? (results.risk.provisional ? 'Safety score (provisional)' : 'Safety score') : 'Risk score'}
            durationMs={results.duration_ms}
            riskBand={results.risk_band}
            findingCount={results.findings.length}
            counts={results.counts_by_severity}
            summaryText={results.truncated ? 'Findings list truncated' : scan.file_path}
            extra={[
              {
                label: 'Surface',
                value: `${results.permissions.length} permission(s)`,
                sub: `${results.capabilities.length} capabilit${results.capabilities.length === 1 ? 'y' : 'ies'}`,
              },
            ]}
          />

          <Card title="Summary">
            <p className="tz-lead">{results.summary}</p>
          </Card>

          {scan.platform === 'android' && <DeviceTesting packageName={results.package_identifier} />}

          <AndroidIntelligence results={results} />

          {scan.platform === 'android' && <DeepAnalysisCard deep={(results.metadata as any)?.deep_analysis} />}

          {!results.permission_details && results.permissions.length > 0 && (
            <Card title="Requested permissions" sub={`${results.permissions.length} declared by the package`}>
              <div className="sk-chips">
                {results.permissions.map((perm) => (
                  <span key={perm} className="tz-tag tz-mono" title={perm}>
                    {perm}
                  </span>
                ))}
              </div>
            </Card>
          )}

          {results.findings.length === 0 ? (
            <section className="tz-card">
              <EmptyBlock icon={ShieldCheck} title="No findings" text="No findings." />
            </section>
          ) : (
            <section className="tz-card">
              <div className="tz-card-head">
                <h2 className="tz-card-title">Findings ({visibleFindings.length})</h2>
              </div>
              <div style={{ padding: 12 }}>
                <CategoryTiles
                  active={categoryFilter === 'all' ? null : categoryFilter}
                  onToggle={(id) => setCategoryFilter(categoryFilter === id ? 'all' : (id as CategoryFilter))}
                  items={(['permissions', 'exposure', 'transport_security', 'hardcoded_secret', 'binary_hardening'] as const).map((cat) => ({
                    id: cat,
                    label: CATEGORY_LABEL[cat],
                    count: results.counts_by_category[cat] || 0,
                    icon: AlertTriangle,
                  }))}
                />
              </div>
              <FilterBar
                search={searchQuery}
                onSearch={setSearchQuery}
                placeholder="Search findings..."
                severities={SEVS}
                counts={results.counts_by_severity}
                severity={severityFilter}
                onSeverity={(v) => setSeverityFilter(v as SeverityFilter)}
                shown={visibleFindings.length}
                total={results.findings.length}
              />
              <ExpandTable
                label="Mobile findings"
                rows={visibleFindings}
                columns={columns}
                minWidth={820}
                maxHeight={640}
                rowKey={(f, i) => `${f.rule_id}-${f.location}-${i}`}
                renderDetail={(f) => (
                  <>
                    <Block label="Description">
                      <p>{f.description}</p>
                    </Block>
                    <Block label="Location">
                      <span className="sk-file">{f.location}</span>
                    </Block>
                    {f.validation_status && (
                      <Block label="Assessment">
                        <p>
                          Validation: {f.validation_status.replace(/_/g, ' ')} - Confidence: {f.confidence} - Exploitability:{' '}
                          {(f.exploitability || 'not assessed').replace(/_/g, ' ')}
                        </p>
                      </Block>
                    )}
                    {f.evidence_items && f.evidence_items.length > 0 ? (
                      <Block label="Evidence">
                        {f.evidence_items.map((e, i) => (
                          <p key={i} className="tz-mono">
                            {[e.file, e.line ? `line ${e.line}` : '', e.class ? `${e.class}->${e.method} @${e.offset_units}` : '', e.detail]
                              .filter(Boolean)
                              .join(' - ')}
                          </p>
                        ))}
                        {f.evidence_sha256 && <p className="tz-mono tz-muted">sha256 {f.evidence_sha256}</p>}
                      </Block>
                    ) : (
                      f.evidence && (
                        <Block label="Evidence">
                          <p className="tz-mono">{f.evidence}</p>
                        </Block>
                      )
                    )}
                    {f.remediation && (
                      <Block label="Fix">
                        <p>{f.remediation}</p>
                      </Block>
                    )}
                  </>
                )}
              />
            </section>
          )}
        </>
      )}
    </div>
  );
}
