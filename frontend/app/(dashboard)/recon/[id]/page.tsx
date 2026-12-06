'use client';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { reconApi, ReconReport } from '@/lib/api/recon';
import { Download, FileText, AlertTriangle, Radar, Rocket, KeyRound, Server, SlidersHorizontal } from 'lucide-react';
import {
  Callout,
  Card,
  DetailTabs,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  SearchBox,
  StatusDot,
  StripCell,
  StripSkeleton,
  TableSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

type Tab = 'subdomains' | 'ports' | 'endpoints' | 'parameters' | 'directories' | 'vhosts' | 'secrets' | 'nuclei' | 'passive';

const TABS: { key: Tab; label: string }[] = [
  { key: 'subdomains', label: 'Subdomains' },
  { key: 'ports', label: 'Open Ports' },
  { key: 'endpoints', label: 'API Endpoints' },
  { key: 'parameters', label: 'Parameters' },
  { key: 'directories', label: 'Directories' },
  { key: 'vhosts', label: 'Virtual Hosts' },
  { key: 'secrets', label: 'Leaked Secrets' },
  { key: 'nuclei', label: 'Vulnerabilities' },
  { key: 'passive', label: 'Passive Intel' },
];

function severityTone(s?: string): 'red' | 'amber' | 'blue' | undefined {
  const v = (s || '').toLowerCase();
  if (v === 'critical' || v === 'high') return 'red';
  if (v === 'medium') return 'amber';
  if (v === 'low' || v === 'info') return 'blue';
  return undefined;
}

function confidenceTone(c?: string): 'red' | 'amber' | 'blue' | undefined {
  if (c === 'high') return 'red';
  if (c === 'medium') return 'amber';
  if (c === 'low') return 'blue';
  return undefined;
}

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function buildReportHtml(report: ReconReport): string {
  const rows = (items: Array<Record<string, any>>, keys: string[]) =>
    items
      .slice(0, 200)
      .map(
        (item) =>
          `<tr>${keys.map((key) => `<td>${escapeHtml(item[key])}</td>`).join('')}</tr>`
      )
      .join('');

  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Anaveshak Recon Report - ${escapeHtml(report.target)}</title>
  <style>
    body{font-family:Arial,sans-serif;margin:32px;color:#111827;line-height:1.45}
    h1,h2{color:#0f172a} .muted{color:#64748b}
    .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}
    .card{border:1px solid #dbe3ef;border-radius:8px;padding:14px;background:#f8fafc}
    .num{font-size:28px;font-weight:700;color:#0f766e}
    table{width:100%;border-collapse:collapse;margin:12px 0 24px}
    th,td{border-bottom:1px solid #e5e7eb;padding:8px;text-align:left;font-size:13px;vertical-align:top}
    th{background:#f1f5f9}
  </style>
</head>
<body>
  <h1>Anaveshak Recon Report</h1>
  <p class="muted">Target: ${escapeHtml(report.target)} | Scan: ${escapeHtml(report.scan_id)} | Status: ${escapeHtml(report.status)}</p>
  <h2>Executive Summary</h2>
  <p>${escapeHtml(report.executive_summary)}</p>
  <div class="grid">
    ${Object.entries(report.totals)
      .map(([key, value]) => `<div class="card"><div class="muted">${escapeHtml(key.replace(/_/g, ' '))}</div><div class="num">${escapeHtml(value)}</div></div>`)
      .join('')}
  </div>
  <h2>Key Findings</h2>
  <ul>${report.key_findings.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>
  <h2>Recommendations</h2>
  <ul>${report.recommendations.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>
  <h2>Subdomains</h2>
  <table><thead><tr><th>Name</th><th>IPs</th><th>Source</th></tr></thead><tbody>${rows(report.attack_surface.subdomains.map((s) => ({...s, ips: s.ips?.join(', ')})), ['name', 'ips', 'discovered_via'])}</tbody></table>
  <h2>Open Services</h2>
  <table><thead><tr><th>Host</th><th>IP</th><th>Port</th><th>Service</th></tr></thead><tbody>${rows(report.attack_surface.open_services, ['host', 'ip', 'port', 'service_guess'])}</tbody></table>
  <h2>API Endpoints</h2>
  <table><thead><tr><th>URL</th><th>Method</th><th>Status</th><th>Source</th></tr></thead><tbody>${rows(report.attack_surface.api_endpoints, ['url', 'method', 'status_code', 'source'])}</tbody></table>
  <h2>Directories</h2>
  <table><thead><tr><th>URL</th><th>Status</th><th>Source</th></tr></thead><tbody>${rows(report.attack_surface.directories, ['url', 'status_code', 'source'])}</tbody></table>
  <h2>Chained Web Scans</h2>
  <table><thead><tr><th>Target</th><th>Scan ID</th><th>Status</th></tr></thead><tbody>${rows(report.deep_scan?.scans || [], ['target', 'scan_id', 'reused_existing'])}</tbody></table>
</body>
</html>`;
}

// Kept for parity with the previous page (HTML export helper).
function downloadReport(report: ReconReport): void {
  const blob = new Blob([buildReportHtml(report)], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `anaveshak-recon-${report.target}-${report.scan_id}.html`.replace(/[^a-z0-9_.-]+/gi, '-');
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function statusTone(code?: number): 'green' | 'amber' | 'red' | undefined {
  if (!code) return undefined;
  if (code >= 500) return 'red';
  if (code >= 400) return 'amber';
  if (code >= 200 && code < 400) return 'green';
  return undefined;
}

function KV({ label, value, mono = true }: { label: string; value?: string | null; mono?: boolean }) {
  return (
    <>
      <dt>{label}</dt>
      <dd className={mono ? 'tz-mono' : undefined}>{value || 'unknown'}</dd>
    </>
  );
}

export default function ReconResultsPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [activeTab, setActiveTab] = useState<Tab>('subdomains');
  const [filter, setFilter] = useState('');
  const [isDownloadingReport, setIsDownloadingReport] = useState(false);

  const { data: scan, isLoading, error, refetch } = useQuery({
    queryKey: ['recon', params.id],
    queryFn: () => reconApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'completed' || status === 'failed' ? false : 2000;
    },
  });

  const { data: report } = useQuery({
    queryKey: ['recon-report', params.id],
    queryFn: () => reconApi.getReport(params.id),
    enabled: scan?.status === 'completed',
  });

  const downloadPdfReport = async () => {
    setIsDownloadingReport(true);
    try {
      const blob = await reconApi.exportPdf(params.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `anaveshak-recon-${params.id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloadingReport(false);
    }
  };

  const results = scan?.results;
  const q = filter.trim().toLowerCase();
  const subdomains = useMemo(() => (results?.subdomains || []).filter((s) => !q || [s.name, (s.ips || []).join(' '), s.discovered_via, s.parent].join(' ').toLowerCase().includes(q)), [results, q]);
  const ports = useMemo(() => (results?.ports || []).filter((p) => !q || [p.host, p.ip, p.port, p.service_guess].join(' ').toLowerCase().includes(q)), [results, q]);
  const endpoints = useMemo(() => (results?.endpoints || []).filter((e) => !q || [e.url, e.method, e.status_code, e.source].join(' ').toLowerCase().includes(q)), [results, q]);
  const directories = useMemo(() => (results?.directories || []).filter((d) => !q || [d.url, d.status_code, d.source].join(' ').toLowerCase().includes(q)), [results, q]);
  const secrets = useMemo(() => (results?.secrets || []).filter((s) => !q || [s.kind, s.redacted, s.source, s.confidence, s.context].join(' ').toLowerCase().includes(q)), [results, q]);
  const parameters = useMemo(() => (results?.parameters || []).filter((p) => !q || p.toLowerCase().includes(q)), [results, q]);
  const vhosts = useMemo(() => (results?.vhosts || []).filter((v) => !q || [v.ip, v.hostname, v.status_code, v.reason].join(' ').toLowerCase().includes(q)), [results, q]);
  const nuclei = useMemo(() => (results?.nuclei_findings || []).filter((n) => !q || [n.rule_id, n.name, n.severity, n.matched_at, n.cve, n.description].join(' ').toLowerCase().includes(q)), [results, q]);

  const counts: Record<Tab, number | string | undefined> = {
    subdomains: results?.counts?.subdomains ?? results?.subdomains?.length ?? 0,
    ports: results?.counts?.open_ports ?? results?.ports?.length ?? 0,
    endpoints: results?.counts?.endpoints ?? results?.endpoints?.length ?? 0,
    parameters: results?.counts?.parameters ?? results?.parameters?.length ?? 0,
    directories: results?.counts?.directories ?? results?.directories?.length ?? 0,
    vhosts: results?.counts?.vhosts ?? results?.vhosts?.length ?? 0,
    secrets: results?.counts?.secrets ?? results?.secrets?.length ?? 0,
    nuclei: results?.counts?.nuclei_findings ?? results?.nuclei_findings?.length ?? 0,
    passive: undefined,
  };

  const switchTab = (t: string) => {
    setActiveTab(t as Tab);
    setFilter('');
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Recon', 'Detail']}
        title="Recon"
        icon={Radar}
        subtitle={scan?.target}
        actions={scan ? <StatusDot status={scan.status} /> : undefined}
      />

      {isLoading ? (
        <>
          <StripSkeleton cells={5} />
          <PanelSkeleton rows={8} minHeight={300} />
        </>
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load recon scan" message={errMsg(error, 'Failed to load recon scan')} onRetry={() => refetch()} />
        </section>
      ) : !scan ? (
        <section className="tz-card">
          <EmptyBlock icon={Radar} title="Scan not found" text="Recon scan not found." />
        </section>
      ) : (
        <>
          {scan.status === 'running' && (
            <section className="tz-card">
              <div className="tz-card-body">
                <div className="an-progress" role="status" aria-label="Scan progress">
                  <span style={{ fontSize: 12.5, textTransform: 'capitalize' }}>{scan.progress?.stage || 'processing'}...</span>
                  <div className="tz-meter" style={{ ['--st' as string]: 'var(--accent)' }}>
                    <i style={{ width: `${Math.min(100, scan.progress?.percentage ?? 0)}%` }} />
                  </div>
                  <b>{Math.round(scan.progress?.percentage ?? 0)}%</b>
                </div>
              </div>
            </section>
          )}

          {scan.status === 'failed' && (
            <Callout tone="red">
              <b>Recon failed</b>
              <div style={{ marginTop: 4 }}>{scan.progress?.error || 'Unknown error'}</div>
            </Callout>
          )}

          <div className="tz-strip" aria-label="Recon summary">
            <StripCell label="Status" small sub={<>{scan.created_by ? `by ${scan.created_by} · ` : ''}<RelTime value={scan.created_at} seconds /></>}>
              <StatusDot status={scan.status} />
            </StripCell>
            {report
              ? Object.entries(report.totals).map(([key, value]) => (
                  <StripCell key={key} label={key.replace(/_/g, ' ')}>{value}</StripCell>
                ))
              : results && scan.status === 'completed'
                ? (
                    <>
                      <StripCell label="Subdomains">{counts.subdomains}</StripCell>
                      <StripCell label="Open ports">{counts.ports}</StripCell>
                      <StripCell label="Endpoints">{counts.endpoints}</StripCell>
                      <StripCell label="Directories">{counts.directories}</StripCell>
                    </>
                  )
                : null}
          </div>

          {scan.status === 'completed' && results && (
            <>
              <div className="an-split">
                <Card
                  title="Recon report"
                  icon={FileText}
                  sub={report ? undefined : 'Report is being generated...'}
                  aside={
                    report ? (
                      <button type="button" className="tz-btn" onClick={downloadPdfReport} disabled={isDownloadingReport}>
                        <Download /> {isDownloadingReport ? 'Preparing...' : 'Download Report'}
                      </button>
                    ) : undefined
                  }
                >
                  <div className="an-stack" style={{ gap: 12 }}>
                    {report?.executive_summary && <p className="tz-lead">{report.executive_summary}</p>}
                    {results.summary && <p className="tz-lead" style={{ color: 'rgb(var(--c-muted))' }}>{results.summary}</p>}
                    {results.root_ips?.length > 0 && (
                      <p className="an-hint">
                        Root IPs: <span className="an-mono">{results.root_ips.join(', ')}</span>
                      </p>
                    )}
                    {report && report.key_findings.length > 0 && (
                      <div>
                        <p className="an-section-title">Key findings</p>
                        <div className="an-stack" style={{ gap: 6 }}>
                          {report.key_findings.map((finding) => (
                            <div key={finding} style={{ display: 'flex', gap: 8, fontSize: 13, color: 'rgb(var(--c-text-2))' }}>
                              <AlertTriangle style={{ width: 15, height: 15, flex: 'none', marginTop: 2, color: 'var(--amber)' }} />
                              <span>{finding}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </Card>

                <Card title="Recommended next actions" icon={Rocket} bodyClass="">
                  {report?.recommendations?.length ? (
                    report.recommendations.map((item) => (
                      <div key={item} className="an-item">
                        <p className="an-item-title" style={{ fontWeight: 400 }}>{item}</p>
                      </div>
                    ))
                  ) : (
                    <p className="an-hint" style={{ padding: 14 }}>No recommendations yet.</p>
                  )}
                </Card>
              </div>

              {results.deep_scan?.enabled && (
                <section className="tz-card">
                  <header className="tz-card-head">
                    <div>
                      <h2 className="tz-card-title">Deep web scan fan-out</h2>
                      <p className="tz-card-sub">
                        {results.deep_scan.launched_count} web scan(s) launched from {results.deep_scan.candidate_targets} discovered target(s); {results.deep_scan.skipped_count} skipped by scope, limits, or active-scan checks.
                      </p>
                    </div>
                  </header>
                  {results.deep_scan.scans?.length > 0 && (
                    <div className="an-table-wrap">
                      <table className="tz-table is-min-640">
                        <thead>
                          <tr>
                            <th>Target</th>
                            <th>Scan</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {results.deep_scan.scans.map((item) => (
                            <tr key={item.scan_id} className="tz-row-static">
                              <td style={{ maxWidth: 360 }}><span className="tz-ellipsis tz-mono" title={item.target}>{item.target}</span></td>
                              <td>
                                <a className="an-link tz-mono" href={`/scans/${item.scan_id}`}>{item.scan_id}</a>
                              </td>
                              <td>{item.reused_existing ? <Tag tone="amber">existing active scan</Tag> : <Tag tone="blue">queued</Tag>}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              )}

              <section className="tz-card">
                <DetailTabs
                  ariaLabel="Recon results"
                  value={activeTab}
                  onChange={switchTab}
                  tabs={TABS.map((t) => ({ id: t.key, label: t.label, count: counts[t.key] }))}
                />
                {activeTab !== 'passive' && (
                  <div className="tz-toolbar">
                    <SearchBox value={filter} onChange={setFilter} placeholder={`Filter ${TABS.find((t) => t.key === activeTab)?.label.toLowerCase()}...`} ariaLabel="Filter results" />
                  </div>
                )}

                {activeTab === 'subdomains' &&
                  (subdomains.length === 0 ? (
                    <EmptyBlock icon={Radar} title={(results.subdomains || []).length ? 'No subdomains match' : 'No subdomains discovered'} />
                  ) : (
                    <div className="an-table-wrap">
                      <table className="tz-table is-min-760">
                        <thead>
                          <tr>
                            <th>Subdomain</th>
                            <th>IPs</th>
                            <th>Discovered via</th>
                            <th className="tz-num">Depth</th>
                            <th>Parent</th>
                          </tr>
                        </thead>
                        <tbody>
                          {subdomains.map((s, idx) => (
                            <tr key={idx} className="tz-row-static">
                              <td style={{ maxWidth: 320 }}><span className="tz-ellipsis tz-mono tz-cell-title" title={s.name}>{s.name}</span></td>
                              <td style={{ maxWidth: 240 }}><span className="tz-ellipsis tz-mono" title={(s.ips || []).join(', ')}>{(s.ips || []).join(', ') || '-'}</span></td>
                              <td><Tag>{s.discovered_via}</Tag></td>
                              <td className="tz-num">{s.depth}</td>
                              <td style={{ maxWidth: 240 }}>{s.parent ? <span className="tz-ellipsis tz-mono" title={s.parent}>{s.parent}</span> : <span className="tz-muted">-</span>}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}

                {activeTab === 'ports' &&
                  (ports.length === 0 ? (
                    <EmptyBlock icon={Radar} title={(results.ports || []).length ? 'No ports match' : 'No open ports found'} />
                  ) : (
                    <div className="an-table-wrap">
                      <table className="tz-table is-min-640">
                        <thead>
                          <tr>
                            <th>Host</th>
                            <th>IP</th>
                            <th className="tz-num">Port</th>
                            <th>State</th>
                            <th>Service guess</th>
                          </tr>
                        </thead>
                        <tbody>
                          {ports.map((p, idx) => (
                            <tr key={idx} className="tz-row-static">
                              <td style={{ maxWidth: 300 }}><span className="tz-ellipsis tz-mono tz-cell-title" title={p.host}>{p.host}</span></td>
                              <td className="tz-mono">{p.ip}</td>
                              <td className="tz-num tz-mono">{p.port}</td>
                              <td><StatusDot status={p.state === 'open' ? 'completed' : p.state} label={p.state} /></td>
                              <td>{p.service_guess || <span className="tz-muted">-</span>}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}

                {activeTab === 'endpoints' &&
                  (endpoints.length === 0 ? (
                    <EmptyBlock icon={Radar} title={(results.endpoints || []).length ? 'No endpoints match' : 'No API endpoints discovered'} />
                  ) : (
                    <div className="an-table-wrap">
                      <table className="tz-table is-min-760">
                        <thead>
                          <tr>
                            <th>URL</th>
                            <th>Method</th>
                            <th>Status</th>
                            <th className="tz-num">Content length</th>
                            <th>Source</th>
                          </tr>
                        </thead>
                        <tbody>
                          {endpoints.map((e, idx) => (
                            <tr key={idx} className="tz-row-static">
                              <td style={{ maxWidth: 420 }}><span className="tz-ellipsis tz-mono tz-cell-title" title={e.url}>{e.url}</span></td>
                              <td><span className="tz-method">{e.method}</span></td>
                              <td><Tag tone={statusTone(e.status_code)}>{e.status_code}</Tag></td>
                              <td className="tz-num">{e.content_length?.toLocaleString?.() ?? e.content_length}</td>
                              <td><Tag>{e.source}</Tag></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}

                {activeTab === 'parameters' &&
                  (parameters.length === 0 ? (
                    <EmptyBlock icon={SlidersHorizontal} title={(results.parameters || []).length ? 'No parameters match' : 'No parameters discovered'} text="Request parameter names mined from the target's JS bundles (0 extra requests). Use these for hidden-parameter / IDOR testing." />
                  ) : (
                    <div className="tz-card-body">
                      <p className="an-hint" style={{ marginBottom: 12 }}>{parameters.length} parameter name(s) mined from JS bundles — candidates for hidden-parameter and mass-assignment testing.</p>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                        {parameters.map((p, idx) => (
                          <span key={idx} className="tz-mono" style={{ fontSize: 12.5, padding: '4px 10px', borderRadius: 6, border: '1px solid var(--hair)', background: 'rgb(var(--c-surface-2, 30 41 59) / 0.4)' }}>{p}</span>
                        ))}
                      </div>
                    </div>
                  ))}

                {activeTab === 'directories' &&
                  (directories.length === 0 ? (
                    <EmptyBlock icon={Radar} title={(results.directories || []).length ? 'No directories match' : 'No directories discovered'} />
                  ) : (
                    <div className="an-table-wrap">
                      <table className="tz-table is-min-640">
                        <thead>
                          <tr>
                            <th>URL</th>
                            <th>Status</th>
                            <th>Source</th>
                          </tr>
                        </thead>
                        <tbody>
                          {directories.map((d, idx) => (
                            <tr key={idx} className="tz-row-static">
                              <td style={{ maxWidth: 520 }}><span className="tz-ellipsis tz-mono tz-cell-title" title={d.url}>{d.url}</span></td>
                              <td><Tag tone={statusTone(d.status_code)}>{d.status_code}</Tag></td>
                              <td><Tag>{d.source}</Tag></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}

                {activeTab === 'vhosts' &&
                  (vhosts.length === 0 ? (
                    <EmptyBlock icon={Server} title={(results.vhosts || []).length ? 'No virtual hosts match' : 'No virtual hosts found'} text="Websites served on a scanned IP via the Host header but not resolvable by DNS (shared hosting / reverse-proxy backends)." />
                  ) : (
                    <div className="an-table-wrap">
                      <table className="tz-table is-min-760">
                        <thead>
                          <tr>
                            <th>Hostname</th>
                            <th>IP</th>
                            <th>Status</th>
                            <th className="tz-num">Content length</th>
                            <th>Why flagged</th>
                          </tr>
                        </thead>
                        <tbody>
                          {vhosts.map((v, idx) => (
                            <tr key={idx} className="tz-row-static">
                              <td style={{ maxWidth: 320 }}><span className="tz-ellipsis tz-mono tz-cell-title" title={v.hostname}>{v.hostname}</span></td>
                              <td className="tz-mono">{v.ip}</td>
                              <td><Tag tone={statusTone(v.status_code)}>{v.status_code}</Tag></td>
                              <td className="tz-num">{v.content_length?.toLocaleString?.() ?? v.content_length}</td>
                              <td style={{ maxWidth: 300 }}><span className="tz-ellipsis" title={v.reason} style={{ color: 'rgb(var(--c-muted))' }}>{v.reason}</span></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}

                {activeTab === 'secrets' &&
                  (secrets.length === 0 ? (
                    <EmptyBlock icon={KeyRound} title={(results.secrets || []).length ? 'No secrets match' : 'No leaked secrets found'} text="Credentials and API keys exposed in the target's own client-side JS bundles appear here." />
                  ) : (
                    <>
                      <Callout tone="amber">
                        <b>{secrets.length} secret(s) exposed in client-side JS.</b>
                        <div style={{ marginTop: 4 }}>JS bundles are world-readable. Treat anything here as compromised: rotate the credential and move it server-side. Values are shown redacted.</div>
                      </Callout>
                      <div className="an-table-wrap">
                        <table className="tz-table is-min-760">
                          <thead>
                            <tr>
                              <th>Type</th>
                              <th>Confidence</th>
                              <th>Value (redacted)</th>
                              <th>Context</th>
                              <th>Source bundle</th>
                            </tr>
                          </thead>
                          <tbody>
                            {secrets.map((s, idx) => (
                              <tr key={idx} className="tz-row-static">
                                <td><Tag tone={confidenceTone(s.confidence)}>{s.kind}</Tag></td>
                                <td><Tag tone={confidenceTone(s.confidence)}>{s.confidence}</Tag></td>
                                <td className="tz-mono" style={{ maxWidth: 220 }}><span className="tz-ellipsis" title={s.redacted}>{s.redacted}</span></td>
                                <td style={{ maxWidth: 300 }}><span className="tz-ellipsis tz-mono" title={s.context} style={{ color: 'rgb(var(--c-muted))' }}>{s.context || '—'}</span></td>
                                <td style={{ maxWidth: 320 }}><span className="tz-ellipsis tz-mono" title={s.source}>{s.source || '—'}</span></td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  ))}

                {activeTab === 'nuclei' &&
                  (nuclei.length === 0 ? (
                    <EmptyBlock icon={AlertTriangle} title={(results.nuclei_findings || []).length ? 'No findings match' : 'No nuclei findings'} text="ProjectDiscovery nuclei template matches (CVEs, exposures, misconfigurations) against authorized web hosts. Destructive/DoS/brute-force templates are excluded." />
                  ) : (
                    <div className="an-table-wrap">
                      <table className="tz-table is-min-760">
                        <thead>
                          <tr>
                            <th>Severity</th>
                            <th>Template</th>
                            <th>CVE / CWE</th>
                            <th>Matched at</th>
                          </tr>
                        </thead>
                        <tbody>
                          {nuclei.map((n, idx) => (
                            <tr key={idx} className="tz-row-static">
                              <td><Tag tone={severityTone(n.severity)}>{n.severity}</Tag></td>
                              <td style={{ maxWidth: 320 }}>
                                <div className="tz-cell-title"><span className="tz-ellipsis" title={n.name}>{n.name || n.rule_id}</span></div>
                                <div className="tz-mono" style={{ fontSize: 11.5, color: 'rgb(var(--c-muted))' }}>{n.rule_id}</div>
                              </td>
                              <td className="tz-mono" style={{ fontSize: 12 }}>{[n.cve, n.cwe].filter(Boolean).join(' · ') || '—'}</td>
                              <td style={{ maxWidth: 340 }}><span className="tz-ellipsis tz-mono" title={n.matched_at}>{n.matched_at}</span></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}

                {activeTab === 'passive' && (
                  <div className="tz-card-body an-stack" style={{ gap: 22 }}>
                    <div>
                      <p className="an-section-title">ASN / announced prefixes</p>
                      {(results.asn_ranges || []).length === 0 ? (
                        <p className="an-hint">No ASN data (root IP not resolved, or lookup unavailable).</p>
                      ) : (
                        <div className="an-table-wrap" style={{ border: '1px solid var(--hair)', borderRadius: 10 }}>
                          <table className="tz-table is-min-640">
                            <thead>
                              <tr>
                                <th>IP</th>
                                <th>ASN</th>
                                <th>Announced prefixes</th>
                              </tr>
                            </thead>
                            <tbody>
                              {(results.asn_ranges || []).map((entry, idx) => (
                                <tr key={idx} className="tz-row-static">
                                  <td className="tz-mono">{entry.query}</td>
                                  <td>{entry.asn ? `AS${entry.asn}` : '—'}</td>
                                  <td style={{ maxWidth: 420 }}><span className="tz-ellipsis tz-mono" title={(entry.prefixes || []).join(', ')}>{(entry.prefixes || []).join(', ') || '—'}</span></td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>

                    <div>
                      <p className="an-section-title">WHOIS / RDAP</p>
                      {!results.whois_info || results.whois_info.error ? (
                        <p className="an-hint">{results.whois_info?.error ? `Lookup unavailable: ${results.whois_info.error}` : 'No WHOIS data.'}</p>
                      ) : (
                        <dl className="tz-kv" style={{ maxWidth: 640 }}>
                          <KV label="Registrar" value={results.whois_info.registrar} />
                          <KV label="Created" value={results.whois_info.created} />
                          <KV label="Updated" value={results.whois_info.updated} />
                          <KV label="Expires" value={results.whois_info.expires} />
                          {results.whois_info.nameservers?.length ? <KV label="Nameservers" value={results.whois_info.nameservers.join(', ')} /> : null}
                        </dl>
                      )}
                    </div>

                    <div>
                      <p className="an-section-title">DNS history</p>
                      {!results.dns_history || results.dns_history.error ? (
                        <p className="an-hint">
                          {results.dns_history?.error === 'unconfigured'
                            ? 'DNS history requires a configured provider API key (SIORF_RECON_DNS_HISTORY_API_KEY) - not set on this instance.'
                            : results.dns_history?.error
                              ? `Lookup unavailable: ${results.dns_history.error}`
                              : 'No DNS history data.'}
                        </p>
                      ) : (
                        <p className="an-hint">{results.dns_history.records.length} historical record(s) found.</p>
                      )}
                    </div>
                  </div>
                )}
              </section>
            </>
          )}
        </>
      )}
    </div>
  );
}
