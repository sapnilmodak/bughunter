'use client';

import { use, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ScanSearch, ShieldCheck, Play } from 'lucide-react';
import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import type { InternalRuleScanResponse } from '@/types';
import { Callout, Chips, EmptyBlock, ErrorBlock, SeverityChip, StripCell, Tag, errMsg } from '@/components/features/analysis-kit';

const PRESETS: Array<{ id: string; label: string; name: string; patterns: string; condition: string; severity: string }> = [
  { id: 'urls', label: 'Embedded URLs', name: 'embedded_urls', patterns: '/https?:\\/\\/[a-z0-9.-]+/', condition: 'any', severity: 'info' },
  { id: 'upx', label: 'UPX packer', name: 'upx_packed', patterns: 'UPX0\nUPX1\nUPX!', condition: 'any', severity: 'medium' },
  { id: 'creds', label: 'Credential words', name: 'credential_strings', patterns: 'password=\napi_key\nsecret_key', condition: 'any', severity: 'medium' },
  { id: 'elf', label: 'ELF header', name: 'elf_magic', patterns: '{7F 45 4C 46}', condition: 'all', severity: 'info' },
];

interface Hit { id?: string; pattern?: string; type?: string; matched?: boolean; offsets?: number[] }

export default function RulesPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [name, setName] = useState('my_rule');
  const [patterns, setPatterns] = useState('');
  const [condition, setCondition] = useState('any');
  const [severity, setSeverity] = useState('info');
  const [tag, setTag] = useState('');
  const [nocase, setNocase] = useState(false);

  const { data: analysis } = useQuery({ queryKey: ['binary-analysis', params.id], queryFn: () => binaryAnalysisApi.get(params.id) });

  const scan = useMutation<InternalRuleScanResponse, unknown, void>({
    mutationFn: () => {
      const strings = patterns
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean)
        .map((value) => (nocase ? { value, nocase: true } : value));
      return binaryAnalysisApi.scanInternalRules(params.id, {
        rules: [{ name: name.trim() || 'unnamed', strings, condition, severity, tag: tag.trim() || undefined }],
      });
    },
  });

  const lines = patterns.split('\n').filter((l) => l.trim()).length;
  const res = scan.data;

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="rules"
        analysis={analysis}
        icon={ScanSearch}
        crumb="Rules"
        title="Rule scan"
        subtitle="YARA-style string, hex and regex rules run over the original bytes"
        extraCells={
          <>
            <StripCell label="Last scan" sub={res ? (res.matched ? 'rule matched' : 'no match') : 'not run'}>{res ? res.match_count : '-'}</StripCell>
          </>
        }
      />

      <div className="tz-layout" style={{ alignItems: 'start' }}>
        <section className="tz-card">
          <header className="tz-card-head">
            <div>
              <h2 className="tz-card-title"><ScanSearch /> Rule</h2>
              <p className="tz-card-sub">One pattern per line. Wrap hex bytes in {'{ }'}, regex in / /; anything else is a literal string.</p>
            </div>
          </header>
          <div className="tz-card-body">
            <div style={{ marginBottom: 14 }}>
              <Chips
                label="Presets"
                value=""
                onChange={(id) => {
                  const p = PRESETS.find((x) => x.id === id);
                  if (!p) return;
                  setName(p.name);
                  setPatterns(p.patterns);
                  setCondition(p.condition);
                  setSeverity(p.severity);
                }}
                options={PRESETS.map((p) => ({ id: p.id, label: p.label }))}
              />
            </div>
            <form
              className="an-form"
              onSubmit={(e) => {
                e.preventDefault();
                if (lines > 0) scan.mutate();
              }}
            >
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 12 }}>
                <label className="tz-field" style={{ marginBottom: 0 }}><span>Rule name</span><input type="text" value={name} onChange={(e) => setName(e.target.value)} /></label>
                <label className="tz-field" style={{ marginBottom: 0 }}>
                  <span>Condition</span>
                  <select value={condition} onChange={(e) => setCondition(e.target.value)}>
                    <option value="any">Any pattern</option>
                    <option value="all">All patterns</option>
                    <option value="none">No pattern</option>
                  </select>
                </label>
                <label className="tz-field" style={{ marginBottom: 0 }}>
                  <span>Severity</span>
                  <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                    {['info', 'low', 'medium', 'high', 'critical'].map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                </label>
                <label className="tz-field" style={{ marginBottom: 0 }}><span>Tag (optional)</span><input type="text" value={tag} onChange={(e) => setTag(e.target.value)} /></label>
              </div>
              <label className="tz-field" style={{ marginBottom: 0 }}>
                <span>Patterns</span>
                <textarea className="tz-mono" rows={6} value={patterns} onChange={(e) => setPatterns(e.target.value)} placeholder={'UPX!\n{4D 5A 90 00}\n/https?:\\/\\/[a-z.]+/'} spellCheck={false} />
              </label>
              <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 13 }}>
                <input type="checkbox" checked={nocase} onChange={(e) => setNocase(e.target.checked)} /> Case-insensitive
              </label>
              <div>
                <button type="submit" className="tz-btn" data-tone="primary" disabled={lines === 0 || scan.isPending}><Play /> {scan.isPending ? 'Scanning...' : 'Run rule'}</button>
              </div>
            </form>
          </div>
        </section>

        <div className="tz-stack">
          {scan.error ? (
            <section className="tz-card"><ErrorBlock title="Scan failed" message={errMsg(scan.error, 'Rule scan failed')} /></section>
          ) : !res ? (
            <section className="tz-card"><EmptyBlock icon={ShieldCheck} title="No scan yet" text="Pick a preset or write a rule, then run it against this binary." /></section>
          ) : !res.matched ? (
            <section className="tz-card"><EmptyBlock icon={ShieldCheck} title="No match" text="None of the patterns satisfied the rule condition." /></section>
          ) : (
            (res.matches as Array<Record<string, unknown>>).map((m, i) => {
              const hits = (Array.isArray(m.hits) ? m.hits : []) as Hit[];
              return (
                <section key={i} className="tz-card">
                  <header className="tz-card-head">
                    <div>
                      <h2 className="tz-card-title">{String(m.rule)}</h2>
                      <p className="tz-card-sub">condition: {String(m.condition)}{m.tag ? ` · ${String(m.tag)}` : ''}</p>
                    </div>
                    <SeverityChip severity={m.severity} />
                  </header>
                  <div className="an-table-wrap">
                    <table className="tz-table">
                      <thead><tr><th>Pattern</th><th>Type</th><th>Offsets</th></tr></thead>
                      <tbody>
                        {hits.map((h, j) => (
                          <tr key={j} className="tz-row-static">
                            <td className="tz-mono" style={{ maxWidth: 220 }}><span className="tz-ellipsis" title={h.pattern}>{h.pattern}</span></td>
                            <td><Tag tone="blue">{h.type || 'string'}</Tag></td>
                            <td className="tz-mono tz-muted" style={{ maxWidth: 260 }}>
                              <span className="tz-ellipsis" title={(h.offsets ?? []).map((o) => '0x' + o.toString(16)).join(', ')}>
                                {(h.offsets ?? []).slice(0, 8).map((o) => '0x' + o.toString(16)).join(', ') || '-'}
                                {(h.offsets?.length ?? 0) > 8 ? ` +${h.offsets!.length - 8}` : ''}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              );
            })
          )}
          <Callout icon={ShieldCheck}>Scans run on the server over the stored original file; nothing is executed.</Callout>
        </div>
      </div>
    </div>
  );
}
