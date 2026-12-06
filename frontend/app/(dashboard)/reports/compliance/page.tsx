'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, ArrowLeft, Download, FileCheck2, RefreshCw, ScrollText, SearchX } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { Card, EmptyBlock, SeverityChip, SkeletonRows, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { reportsApi, type CompliancePack } from '@/lib/api/reports';
import { SearchBox } from '../../_ops/ops';
import { ComplianceMapper } from '@/components/features/reports/ComplianceMapper';

function errorText(err: unknown): string {
  const e = err as any;
  const detail = e?.response?.data?.detail ?? e?.detail ?? e?.message;
  return typeof detail === 'string' ? detail : 'Request failed.';
}

function pretty(cat: string) {
  return cat === '*' ? 'any category' : cat.replace(/_/g, ' ');
}

function downloadCsv(pack: CompliancePack) {
  const esc = (v: string) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [
    ['control_id', 'title', 'requirement', 'min_severity', 'categories'].join(','),
    ...pack.controls.map((c) =>
      [esc(c.id), esc(c.title), esc(c.language), esc(c.min_severity), esc((c.categories || []).join('; '))].join(',')
    ),
  ];
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${pack.id}-controls.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function CompliancePacksPage() {
  const [selected, setSelected] = useState<string | null>(null);
  const [q, setQ] = useState('');

  const list = useQuery({ queryKey: ['compliance-packs'], queryFn: () => reportsApi.listCompliancePacks() });
  const packs = Array.isArray(list.data?.packs) ? list.data!.packs : [];

  useEffect(() => {
    if (!selected && packs.length > 0) setSelected(packs[0].id);
  }, [selected, packs]);

  const detail = useQuery({
    queryKey: ['compliance-pack', selected],
    queryFn: () => reportsApi.getCompliancePack(selected as string),
    enabled: Boolean(selected),
  });

  const controls = useMemo(() => {
    const all = detail.data?.controls ?? [];
    const needle = q.trim().toLowerCase();
    if (!needle) return all;
    return all.filter((c) => `${c.id} ${c.title} ${c.language} ${(c.categories || []).join(' ')}`.toLowerCase().includes(needle));
  }, [detail.data, q]);

  const totalControls = packs.reduce((n, p) => n + (p.control_count || 0), 0);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Reports', 'Compliance packs']}
        title="Compliance packs"
        icon={FileCheck2}
        subtitle="Built-in control frameworks used to map findings into audit evidence."
        actions={
          <Link href="/reports" className="tz-btn">
            <ArrowLeft /> Reports
          </Link>
        }
      />

      <div className="tz-strip" aria-label="Compliance summary">
        <StripCell label="Frameworks" sub="Built in">{list.isLoading ? '-' : packs.length}</StripCell>
        <StripCell label="Controls" sub="Across all frameworks">{list.isLoading ? '-' : totalControls}</StripCell>
        <StripCell label="Selected" sub={detail.data ? `Version ${detail.data.version}` : 'Pick a framework'} small>
          {detail.data ? detail.data.name : '-'}
        </StripCell>
      </div>

      {list.isError ? (
        <section className="tz-card">
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load compliance packs" text={errorText(list.error)}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void list.refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        </section>
      ) : !list.isLoading && packs.length === 0 ? (
        <section className="tz-card">
          <EmptyBlock icon={FileCheck2} title="No compliance packs" text="This server did not report any control frameworks." />
        </section>
      ) : (
        <>
          <section className="tz-card" aria-label="Frameworks">
            <div className="ops-gallery">
              {list.isLoading
                ? [0, 1, 2].map((i) => <span key={i} className="tz-skel" style={{ height: 112, width: '100%', borderRadius: 10 }} />)
                : packs.map((p) => (
                    <button key={p.id} type="button" className="ops-tile" aria-pressed={selected === p.id} onClick={() => setSelected(p.id)}>
                      <span className="ops-tile-head">
                        <span className="ops-tile-ico" data-tone="blue">
                          <ScrollText />
                        </span>
                        <h3 title={p.name}>{p.name}</h3>
                      </span>
                      <p>{p.description}</p>
                      <span className="ops-tile-foot">
                        <span className="tz-group">
                          <Tag tone="accent">v{p.version}</Tag>
                          <Tag>{p.control_count} control{p.control_count === 1 ? '' : 's'}</Tag>
                        </span>
                      </span>
                    </button>
                  ))}
            </div>
          </section>

          {packs.length > 0 && <ComplianceMapper packs={packs} />}

          <Card
            title={detail.data ? detail.data.name : 'Controls'}
            icon={FileCheck2}
            sub={detail.data?.description}
            bodyClass=""
            aside={
              detail.data ? (
                <button type="button" className="tz-btn" onClick={() => downloadCsv(detail.data!)}>
                  <Download /> Export CSV
                </button>
              ) : undefined
            }
          >
            <div className="tz-toolbar">
              <SearchBox value={q} onChange={setQ} placeholder="Search controls..." label="Search controls" />
            </div>
            {detail.isError ? (
              <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load this framework" text={errorText(detail.error)}>
                <button type="button" className="tz-btn" data-tone="primary" onClick={() => void detail.refetch()}>
                  <RefreshCw /> Try again
                </button>
              </EmptyBlock>
            ) : !detail.isLoading && controls.length === 0 ? (
              <EmptyBlock icon={q ? SearchX : FileCheck2} title={q ? 'No controls match' : 'No controls'} text={q ? 'Try a different search.' : 'This framework has no mapped controls.'} />
            ) : (
              <div className="tz-scroll">
                <table className="tz-table ops-table" style={{ minWidth: 760 }}>
                  <thead>
                    <tr>
                      <th style={{ width: 90 }}>Control</th>
                      <th>Requirement</th>
                      <th>Maps findings in</th>
                      <th>From severity</th>
                    </tr>
                  </thead>
                  {detail.isLoading ? (
                    <SkeletonRows rows={6} cols={4} />
                  ) : (
                    <tbody>
                      {controls.map((c) => (
                        <tr key={c.id}>
                          <td>
                            <span className="tz-mono">{c.id}</span>
                          </td>
                          <td style={{ whiteSpace: 'normal', maxWidth: 420 }}>
                            <div className="tz-cell-title">{c.title}</div>
                            <div className="tz-muted" style={{ fontSize: 12.5, lineHeight: 1.45, whiteSpace: 'normal' }}>{c.language}</div>
                          </td>
                          <td>
                            <span className="tz-group" style={{ flexWrap: 'wrap' }}>
                              {(c.categories || []).slice(0, 4).map((cat) => (
                                <Tag key={cat}>{pretty(cat)}</Tag>
                              ))}
                              {(c.categories || []).length > 4 && <Tag title={(c.categories || []).slice(4).map(pretty).join(', ')}>+{c.categories.length - 4}</Tag>}
                            </span>
                          </td>
                          <td>
                            <SeverityChip severity={c.min_severity} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  )}
                </table>
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  );
}
