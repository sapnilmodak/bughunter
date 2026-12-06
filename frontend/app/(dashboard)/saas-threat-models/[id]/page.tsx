'use client';

import { ConsoleHeader } from '@/components/console';
import Link from 'next/link';
import { Fragment, useMemo, useState } from 'react';
import { useParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { ArrowLeft, Bug, ChevronRight, Network, ShieldAlert } from 'lucide-react';
import { saasThreatModelsApi, type DfdNode } from '@/lib/api/saas-threat-models';
import { DfdGraph } from '@/components/threat-model/DfdGraph';
import { TenantGate } from '@/components/features/workspaces/TenantGate';
import {
  Card,
  DetailTabs,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  ScoreChip,
  StatusDot,
  StripCell,
  StripSkeleton,
  Tag,
  errMsg,
  normSeverity,
} from '@/components/features/analysis-kit';
import { CatalogCard } from './CatalogCard';

type Tab = 'risks' | 'cves' | 'history';

export default function SaaSThreatModelDetailPage() {
  return (
    <TenantGate>
      <ThreatModelDetail />
    </TenantGate>
  );
}

function ThreatModelDetail() {
  const params = useParams<{ id: string }>();
  const id = String(params.id || '');
  const [tab, setTab] = useState<Tab>('risks');
  const [selectedNode, setSelectedNode] = useState<DfdNode | null>(null);
  const [openThreat, setOpenThreat] = useState<string | null>(null);

  const modelQuery = useQuery({ queryKey: ['saas-threat-model', id], queryFn: () => saasThreatModelsApi.get(id), enabled: Boolean(id) });
  const historyQuery = useQuery({ queryKey: ['saas-threat-model-history', id], queryFn: () => saasThreatModelsApi.history(id), enabled: Boolean(id) });

  const model = modelQuery.data;

  const nodeEdges = useMemo(() => {
    if (!model || !selectedNode) return [];
    return model.dfd.edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id);
  }, [model, selectedNode]);
  const nodeThreats = useMemo(() => {
    if (!model || !selectedNode) return [];
    return model.stride_threats.filter((t) => t.asset === selectedNode.label || t.asset === selectedNode.id);
  }, [model, selectedNode]);

  const header = (
    <ConsoleHeader
      crumbs={['Security', 'SaaS Threat Models', 'Detail']}
      title={model?.name || 'Threat model'}
      icon={Network}
      subtitle={model ? `Version ${model.version} · ${model.generation_context?.capability_tags?.join(', ') || 'No stack signals declared'}` : undefined}
      actions={
        <Link href="/saas-intake" className="tz-btn">
          <ArrowLeft /> Back to SaaS intake
        </Link>
      }
      pills={
        model ? (
          <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 6 }}>
            <Tag tone={model.generation_context?.catalog_source === 'synced_attack_feed' ? 'green' : 'amber'}>
              {model.generation_context?.catalog_source === 'synced_attack_feed' ? 'Full ATT&CK catalog' : 'Curated ATT&CK subset'}
            </Tag>
            <StatusDot status={model.status} />
          </span>
        ) : undefined
      }
    />
  );

  if (modelQuery.isLoading) {
    return (
      <div className="console-stack">
        {header}
        <StripSkeleton cells={6} />
        <PanelSkeleton rows={8} minHeight={420} />
      </div>
    );
  }
  if (modelQuery.isError || !model) {
    return (
      <div className="console-stack">
        {header}
        <section className="tz-card">
          <ErrorBlock title="Unable to load this threat model." message={errMsg(modelQuery.error, 'The threat model could not be loaded.')} onRetry={() => modelQuery.refetch()} />
        </section>
      </div>
    );
  }

  const critical = model.risk_register.filter((r) => r.severity === 'critical' || r.severity === 'high').length;
  const maxScore = model.risk_register.reduce((m, r) => Math.max(m, r.score || 0), 0);
  const history = historyQuery.data || [model];

  return (
    <div className="console-stack">
      {header}

      <div className="tz-strip" aria-label="Threat model summary">
        <StripCell label="Version" sub={model.status}>v{model.version}</StripCell>
        <StripCell label="Components" sub={`${model.dfd.edges.length} data flows`}>{model.dfd.nodes.length}</StripCell>
        <StripCell label="STRIDE threats" sub={`${model.risk_register.length} in risk register`}>{model.stride_threats.length}</StripCell>
        <StripCell label="High + critical" sub={`max score ${maxScore}/25`}>
          <span style={critical ? { color: 'var(--red)' } : undefined}>{critical}</span>
        </StripCell>
        <StripCell label="CVE matches">{model.cve_correlation.length}</StripCell>
        <StripCell label="Updated" small>
          <RelTime value={model.updated_at} seconds />
        </StripCell>
      </div>

      <div className="an-split is-wide-aside">
        <DfdGraph dfd={model.dfd} onNodeSelect={setSelectedNode} selectedId={selectedNode?.id} />

        <aside className="an-side an-stack">
          <CatalogCard />
          {selectedNode ? (
            <Card
              title="Component detail"
              icon={Network}
              aside={<button type="button" className="tz-btn" onClick={() => setSelectedNode(null)}>Clear</button>}
            >
              <p style={{ margin: '0 0 10px', fontSize: 14, fontWeight: 500, overflowWrap: 'anywhere' }}>{selectedNode.label}</p>
              <dl className="tz-kv">
                <dt>Kind</dt>
                <dd>{selectedNode.kind.replace(/_/g, ' ')}</dd>
                <dt>Zone</dt>
                <dd>{selectedNode.zone}</dd>
                <dt>Criticality</dt>
                <dd style={selectedNode.criticality === 'critical' ? { color: 'var(--red)' } : undefined}>{selectedNode.criticality}</dd>
                {selectedNode.capability_tags?.length ? (
                  <>
                    <dt>Tags</dt>
                    <dd style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                      {selectedNode.capability_tags.map((t) => <Tag key={t}>{t}</Tag>)}
                    </dd>
                  </>
                ) : null}
              </dl>
              <div style={{ marginTop: 12 }}>
                <p className="an-section-title">Data flows ({nodeEdges.length})</p>
                {nodeEdges.length === 0 ? (
                  <p className="an-hint">No flows touch this component.</p>
                ) : (
                  <div className="an-stack" style={{ gap: 4 }}>
                    {nodeEdges.map((e, i) => {
                      const outgoing = e.source === selectedNode.id;
                      const other = model.dfd.nodes.find((n) => n.id === (outgoing ? e.target : e.source));
                      return (
                        <p key={i} className="an-hint" style={{ overflowWrap: 'anywhere' }}>
                          {outgoing ? '→' : '←'} <b style={{ color: 'rgb(var(--c-text))', fontWeight: 500 }}>{other?.label || (outgoing ? e.target : e.source)}</b> · {e.protocol} · {e.boundary}
                        </p>
                      );
                    })}
                  </div>
                )}
              </div>
              {nodeThreats.length > 0 && (
                <div style={{ marginTop: 12 }}>
                  <p className="an-section-title">Threats on this component ({nodeThreats.length})</p>
                  <div className="an-stack" style={{ gap: 6 }}>
                    {nodeThreats.map((t) => (
                      <p key={t.id} className="an-hint" style={{ overflowWrap: 'anywhere' }}>
                        <b style={{ color: 'rgb(var(--c-text))', fontWeight: 500 }}>{t.stride}</b> · {t.scenario}
                      </p>
                    ))}
                  </div>
                </div>
              )}
            </Card>
          ) : (
            <Card title="Select a component" icon={Network} sub="Click a node in the diagram to see its flows and threats.">
              <p className="an-section-title">Canonical flow</p>
              {model.dfd.canonical_flow.length ? (
                <ol className="an-hint" style={{ margin: 0, paddingLeft: 20, listStyle: 'decimal', display: 'flex', flexDirection: 'column', gap: 4 }}>
                  {model.dfd.canonical_flow.map((step, i) => <li key={i}>{step}</li>)}
                </ol>
              ) : (
                <p className="an-hint">No canonical flow recorded.</p>
              )}
            </Card>
          )}
        </aside>
      </div>

      <section className="tz-card">
        <DetailTabs
          ariaLabel="Threat model sections"
          value={tab}
          onChange={(v) => setTab(v as Tab)}
          tabs={[
            { id: 'risks', label: 'Dynamic risks & ATT&CK', count: model.stride_threats.length },
            { id: 'cves', label: 'Known CVE correlation', count: model.cve_correlation.length },
            { id: 'history', label: 'Version history', count: history.length },
          ]}
        />

        {tab === 'risks' &&
          (model.stride_threats.length === 0 ? (
            <EmptyBlock icon={ShieldAlert} title="No threats generated" />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-760">
                <thead>
                  <tr>
                    <th style={{ width: 28 }} aria-label="Expand" />
                    <th>Threat</th>
                    <th>Scenario</th>
                    <th>ATT&amp;CK</th>
                    <th className="tz-num">Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {model.stride_threats.map((threat) => {
                    const risk = model.risk_register.find((item) => item.linked_threat_id === threat.id);
                    const open = openThreat === threat.id;
                    const sev = normSeverity(risk?.severity || 'low');
                    return (
                      <Fragment key={threat.id}>
                        <tr
                          className="tz-row"
                          tabIndex={0}
                          aria-expanded={open}
                          onClick={() => setOpenThreat(open ? null : threat.id)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') setOpenThreat(open ? null : threat.id);
                          }}
                        >
                          <td><ChevronRight style={{ width: 14, height: 14, transform: open ? 'rotate(90deg)' : undefined, transition: 'transform .12s' }} /></td>
                          <td style={{ maxWidth: 240 }}>
                            <span className="tz-cell-title tz-ellipsis" title={`${threat.stride}: ${threat.asset}`}>{threat.stride}</span>
                            <span className="tz-cell-sub" title={threat.asset}>{threat.asset}</span>
                          </td>
                          <td style={{ maxWidth: 420 }}><span className="tz-ellipsis" title={threat.scenario}>{threat.scenario}</span></td>
                          <td>
                            <span style={{ display: 'inline-flex', gap: 4, flexWrap: 'wrap' }}>
                              {threat.mitre_techniques.slice(0, 2).map((t) => <Tag key={t.technique_id} tone="blue" title={t.name}>{t.technique_id}</Tag>)}
                              {threat.mitre_techniques.length > 2 && <Tag>+{threat.mitre_techniques.length - 2}</Tag>}
                            </span>
                          </td>
                          <td className="tz-num"><span title={`${risk?.severity || 'low'} ${risk?.score || 0}/25`}><ScoreChip score={risk?.score || 0} severity={sev} /></span></td>
                        </tr>
                        {open && (
                          <tr className="tz-row-static">
                            <td />
                            <td colSpan={4} style={{ whiteSpace: 'normal', padding: '10px 14px 14px' }}>
                              <div className="an-stack" style={{ gap: 10 }}>
                                <p className="tz-lead">{threat.scenario}</p>
                                {risk?.rationale && <p className="an-hint">{risk.rationale}</p>}
                                {risk?.financial_exposure ? (
                                  <p className="an-hint">
                                    Estimated annualized loss exposure: {risk.financial_exposure.currency} {risk.financial_exposure.annualized_loss_expectancy.toLocaleString()} ({Math.round(risk.financial_exposure.annual_likelihood * 100)}% annual likelihood · illustrative industry-average constants, not this org&apos;s actuarial data)
                                  </p>
                                ) : null}
                                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                  {threat.mitre_techniques.map((technique) => (
                                    <Tag key={technique.technique_id} tone="blue">{technique.technique_id} {technique.name}</Tag>
                                  ))}
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ))}

        {tab === 'cves' &&
          (model.cve_correlation.length === 0 ? (
            <EmptyBlock icon={Bug} title="No known CVEs correlated" text="Either the declared stack has none on record, or this deployment's CVE feed sync hasn't been run yet." />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Component</th>
                    <th>Severity</th>
                    <th className="tz-num">CVSS</th>
                  </tr>
                </thead>
                <tbody>
                  {model.cve_correlation.map((match) => (
                    <tr key={`${match.cve_id}-${match.matched_component}`} className="tz-row-static">
                      <td><span className="tz-cell-title tz-mono">{match.cve_id}</span>{match.title && <span className="tz-cell-sub" title={match.title}>{match.title}</span>}</td>
                      <td>{match.matched_component}</td>
                      <td>{match.severity ? <span className="tz-sev" data-sev={normSeverity(match.severity)}>{match.severity}</span> : <span className="tz-muted">unknown severity</span>}</td>
                      <td className="tz-num">{match.cvss_score ?? '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}

        {tab === 'history' && (
          <div>
            {history.map((item) => (
              <Link
                href={`/saas-threat-models/${item.id}`}
                key={item.id}
                className="an-item"
                style={{ display: 'block', textDecoration: 'none', background: item.id === model.id ? 'var(--accent-soft)' : undefined }}
              >
                <div className="an-item-head">
                  <span className="an-item-title">v{item.version} · {item.status}</span>
                  <span className="tz-muted" style={{ fontSize: 12 }} title={new Date(item.created_at * 1000).toLocaleString()}>
                    <RelTime value={item.created_at} seconds />
                  </span>
                </div>
              </Link>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
