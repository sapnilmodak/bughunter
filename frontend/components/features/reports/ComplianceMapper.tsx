'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Download, Workflow } from 'lucide-react';
import { Card, EmptyBlock, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { findingsApi } from '@/lib/api/findings';
import { scansApi } from '@/lib/api/scans';
import { reportsApi, type CompliancePackSummary } from '@/lib/api/reports';
import { errorText, findingKey, parseFindingId } from '@/lib/findings/workflow';
import { complianceInput, mappingCsv } from '@/lib/reports/compliance';

const LIMIT = 1000;

/** Map one scan's findings onto the built-in control frameworks. */
export function ComplianceMapper({ packs }: { packs: CompliancePackSummary[] }) {
  const [scanId, setScanId] = useState('');
  const [chosen, setChosen] = useState<string[]>([]);
  const scans = useQuery({ queryKey: ['scans', 'compliance-mapper'], queryFn: () => scansApi.list({ limit: 100 }) });

  const run = useMutation({
    mutationFn: async (input: { scanId: string; packIds: string[] }) => {
      const page = await findingsApi.list({ scan_id: input.scanId, limit: LIMIT, offset: 0 });
      if (!page.items.length) return { page, mapping: null, scanId: input.scanId };
      const mapping = await reportsApi.mapCompliance(page.items.map((f) => complianceInput(f, findingKey(f))), input.packIds);
      return { page, mapping, scanId: input.scanId };
    },
  });

  const result = run.data;
  const mapping = result?.mapping;
  const hits = Object.entries(mapping?.control_hit_counts || {}).sort((a, b) => b[1] - a[1]);
  const matched = mapping?.findings_mapped.filter((f) => f.controls.length > 0) || [];

  const download = () => {
    if (!mapping || !result) return;
    const url = URL.createObjectURL(new Blob([mappingCsv(mapping)], { type: 'text/csv;charset=utf-8' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `compliance-mapping-${result.scanId}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <Card
      title="Map findings to controls"
      icon={Workflow}
      sub="Matches each finding's category (or vulnerability type) and title against control rules, gated by minimum severity. A match is a pointer for review, not an audit verdict."
      bodyClass=""
      aside={mapping ? <button type="button" className="tz-btn" onClick={download}><Download /> Export mapping CSV</button> : undefined}
    >
      <form
        className="tz-card-body"
        onSubmit={(e) => {
          e.preventDefault();
          if (scanId) run.mutate({ scanId, packIds: chosen });
        }}
      >
        <label className="tz-field">
          <span>Scan</span>
          <select value={scanId} onChange={(e) => setScanId(e.target.value)}>
            <option value="">{scans.isLoading ? 'Loading scans...' : scans.isError ? 'Scans unavailable' : 'Select a scan'}</option>
            {(scans.data?.items || []).map((s) => <option key={s.id} value={s.id}>{s.target} ({s.status})</option>)}
          </select>
        </label>
        {scans.isError && <div className="tz-note" data-tone="red" role="alert">{errorText(scans.error)}</div>}
        <div className="tz-group" role="group" aria-label="Frameworks" style={{ flexWrap: 'wrap', marginBottom: 12 }}>
          <span className="tz-group-label">Frameworks</span>
          {packs.map((p) => (
            <button key={p.id} type="button" className="tz-chip" aria-pressed={chosen.includes(p.id)} onClick={() => setChosen(chosen.includes(p.id) ? chosen.filter((c) => c !== p.id) : [...chosen, p.id])}>
              {p.name}
            </button>
          ))}
          <span className="tz-muted" style={{ fontSize: 12 }}>{chosen.length ? '' : 'None selected = all'}</span>
        </div>
        <button type="submit" className="tz-btn" data-tone="primary" disabled={!scanId || run.isPending}>
          {run.isPending ? 'Mapping...' : 'Map findings'}
        </button>
      </form>

      {run.isError && <div className="tz-note" data-tone="red" role="alert" style={{ margin: 12 }}>{errorText(run.error)}</div>}
      {result && !mapping && <EmptyBlock icon={Workflow} title="This scan has no findings to map" />}
      {result && mapping && (
        <>
          {result.page.has_more && (
            <div className="tz-note" data-tone="amber" style={{ margin: 12 }}>Only the first {LIMIT} findings of this scan were mapped.</div>
          )}
          <div className="tz-strip" aria-label="Mapping summary">
            <StripCell label="Findings sent">{mapping.findings_mapped.length}</StripCell>
            <StripCell label="With a control">{matched.length}</StripCell>
            <StripCell label="Controls hit">{hits.length}</StripCell>
          </div>
          {hits.length === 0 ? (
            <EmptyBlock icon={Workflow} title="No control matched" />
          ) : (
            <>
              <div className="tz-scroll">
                <table className="tz-table ops-table">
                  <thead><tr><th>Control</th><th>Findings</th></tr></thead>
                  <tbody>
                    {hits.map(([control, count]) => (
                      <tr key={control}><td className="tz-mono">{control}</td><td>{count}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="tz-scroll" style={{ maxHeight: 420 }}>
                <table className="tz-table ops-table">
                  <thead><tr><th>Finding</th><th>Controls</th></tr></thead>
                  <tbody>
                    {matched.map((f, i) => {
                      const ref = parseFindingId(String(f.finding_id || ''));
                      return (
                        <tr key={`${f.finding_id}-${i}`}>
                          <td style={{ whiteSpace: 'normal', maxWidth: 360 }}>
                            {ref ? <Link href={`/findings/${encodeURIComponent(ref.scanId)}/${ref.index}`}>{f.title}</Link> : f.title}
                          </td>
                          <td>
                            <span className="tz-group" style={{ flexWrap: 'wrap' }}>
                              {f.controls.map((c) => <Tag key={`${c.pack_id}:${c.control_id}`} title={c.control_title}>{c.pack_id}:{c.control_id}</Tag>)}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
    </Card>
  );
}
