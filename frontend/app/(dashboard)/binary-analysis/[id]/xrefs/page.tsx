'use client';

import { use, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { Info, Link2, ArrowUpRight, StickyNote, Search } from 'lucide-react';
import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { hexAddr, operandText, parseAddress } from '@/components/features/binary-analysis/binary-utils';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { Callout, EmptyBlock, ErrorBlock, SearchBox, StripCell, TableSkeleton, errMsg, Tag } from '@/components/features/analysis-kit';

export default function XrefsPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const router = useRouter();
  const sp = useSearchParams();
  const addrParam = sp.get('address');
  const [input, setInput] = useState(addrParam ?? '');
  const [pick, setPick] = useState('');
  const target = parseAddress(addrParam);

  useEffect(() => setInput(addrParam ?? ''), [addrParam]);

  const { data: analysis } = useQuery({ queryKey: ['binary-analysis', params.id], queryFn: () => binaryAnalysisApi.get(params.id) });
  const highlights = useQuery({
    queryKey: ['binary-analysis', params.id, 'highlights'],
    queryFn: () => binaryAnalysisApi.getHighlights(params.id),
    refetchOnWindowFocus: false,
  });
  const xrefs = useQuery({
    queryKey: ['binary-analysis', params.id, 'xrefs', target],
    queryFn: () => binaryAnalysisApi.getXrefs(params.id, target as number),
    enabled: target != null,
    refetchOnWindowFocus: false,
  });

  const go = (value: string) => {
    const n = parseAddress(value);
    if (n == null) return;
    router.replace(`/binary-analysis/${params.id}/xrefs?address=0x${n.toString(16)}`);
  };

  const picks = useMemo(() => {
    const q = pick.trim().toLowerCase();
    return (highlights.data?.highlights ?? [])
      .filter((h) => h.address != null)
      .filter((h) => !q || `${h.name ?? ''} ${h.description ?? ''} ${hexAddr(h.address)}`.toLowerCase().includes(q))
      .slice(0, 40);
  }, [highlights.data, pick]);

  const refs = xrefs.data?.references ?? [];
  const invalid = addrParam != null && addrParam !== '' && target == null;

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="xrefs"
        analysis={analysis}
        icon={Link2}
        crumb="Cross-references"
        title="Cross-references"
        subtitle="Instructions whose operands reference an address"
        extraCells={
          <>
            <StripCell label="Target" small sub={target != null ? 'queried address' : 'none selected'}>
              <span className="tz-mono">{target != null ? hexAddr(target) : '-'}</span>
            </StripCell>
            <StripCell label="References" sub="from static disassembly">
              {xrefs.isLoading ? '-' : target != null ? refs.length.toLocaleString() : '-'}
            </StripCell>
          </>
        }
      />

      <div className="tz-layout" style={{ alignItems: 'start' }}>
        <div className="tz-stack">
          <section className="tz-card">
            <div className="tz-card-body">
              <form
                className="an-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  go(input);
                }}
              >
                <label className="tz-field">
                  <span>Address (hex such as 0x401000, or decimal)</span>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <input type="text" value={input} onChange={(e) => setInput(e.target.value)} placeholder="0x401000" className="tz-mono" aria-invalid={invalid} />
                    <button type="submit" className="tz-btn" data-tone="primary" disabled={parseAddress(input) == null}>
                      <Search /> Find
                    </button>
                  </div>
                </label>
                {(invalid || (input.trim() !== '' && parseAddress(input) == null)) && <span className="tz-muted" style={{ fontSize: 12, color: 'var(--red)' }}>Not a valid address.</span>}
              </form>
            </div>
          </section>

          <Callout icon={Info}>
            <b>What counts as a reference</b>
            <div style={{ marginTop: 4 }}>
              The server matches instructions that carry the address as an operand value (branch targets, immediates and data references). Indirect and computed
              references are not resolved.
            </div>
          </Callout>

          {target == null ? (
            <section className="tz-card">
              <EmptyBlock icon={Link2} title="Pick an address" text="Enter an address, or choose a function or flagged location from the list to see what references it." />
            </section>
          ) : xrefs.isLoading ? (
            <section className="tz-card"><TableSkeleton rows={6} cols={4} /></section>
          ) : xrefs.error ? (
            <section className="tz-card"><ErrorBlock title="Could not load cross-references" message={errMsg(xrefs.error, 'Failed to load cross-references')} onRetry={() => xrefs.refetch()} /></section>
          ) : refs.length === 0 ? (
            <section className="tz-card">
              <EmptyBlock icon={Link2} title={`No references to ${hexAddr(target)}`} text="No instruction in the recovered disassembly uses this address as an operand.">
                <Link className="tz-btn" href={`/binary-analysis/${params.id}/disassembly?address=${target.toString(16)}`}>Open in disassembly</Link>
              </EmptyBlock>
            </section>
          ) : (
            <section className="tz-card">
              <header className="tz-card-head">
                <div>
                  <h2 className="tz-card-title">References to <span className="tz-mono">{hexAddr(target)}</span></h2>
                  <p className="tz-card-sub">{refs.length} instruction{refs.length === 1 ? '' : 's'}</p>
                </div>
                <div className="tz-card-aside">
                  <Link className="tz-btn" href={`/binary-analysis/${params.id}/notes?address=${target.toString(16)}`}><StickyNote /> Annotate target</Link>
                </div>
              </header>
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead><tr><th>From</th><th>Instruction</th><th>Operands</th><th className="tz-col-act" aria-label="Open" /></tr></thead>
                  <tbody>
                    {refs.map((r, i) => {
                      const from = parseAddress(typeof r.address === 'number' ? '0x' + r.address.toString(16) : String(r.address ?? ''));
                      return (
                        <tr
                          key={i}
                          className="tz-row"
                          tabIndex={0}
                          onClick={() => from != null && router.push(`/binary-analysis/${params.id}/disassembly?address=${from.toString(16)}`)}
                          onKeyDown={(e) => e.key === 'Enter' && from != null && router.push(`/binary-analysis/${params.id}/disassembly?address=${from.toString(16)}`)}
                        >
                          <td className="tz-mono" style={{ color: 'var(--accent)' }}>{hexAddr(r.address)}</td>
                          <td><Tag tone="blue">{r.instruction || '-'}</Tag></td>
                          <td className="tz-mono tz-muted" style={{ maxWidth: 360 }}><span className="tz-ellipsis" title={operandText(r.operands)}>{operandText(r.operands) || '-'}</span></td>
                          <td className="tz-col-act"><ArrowUpRight className="tz-muted" style={{ width: 14, height: 14 }} aria-hidden /></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>

        <aside className="tz-card" aria-label="Known locations">
          <header className="tz-card-head">
            <div>
              <h2 className="tz-card-title">Known locations</h2>
              <p className="tz-card-sub">Flagged findings and functions</p>
            </div>
          </header>
          <div className="tz-toolbar"><SearchBox value={pick} onChange={setPick} placeholder="Filter by name or address" /></div>
          {highlights.isLoading ? (
            <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }} aria-hidden>
              {Array.from({ length: 8 }).map((_, i) => <span key={i} className="tz-skel" style={{ width: `${50 + ((i * 23) % 45)}%`, height: 10 }} />)}
            </div>
          ) : highlights.error ? (
            <ErrorBlock title="Could not load locations" message={errMsg(highlights.error, 'Failed to load')} onRetry={() => highlights.refetch()} />
          ) : picks.length === 0 ? (
            <p className="tz-muted" style={{ padding: 16, fontSize: 13 }}>{pick ? 'Nothing matches.' : 'No functions or findings were recorded for this analysis.'}</p>
          ) : (
            <ul style={{ listStyle: 'none', margin: 0, padding: 0, maxHeight: 420, overflow: 'auto' }}>
              {picks.map((h, i) => (
                <li key={i}>
                  <button type="button" className="tz-list-row" style={{ width: '100%', textAlign: 'left' }} onClick={() => go(hexAddr(h.address))}>
                    <span style={{ minWidth: 0, flex: 1 }}>
                      <span className="tz-cell-title tz-ellipsis" style={{ display: 'block' }}>{h.name || h.description || h.type}</span>
                      <span className="tz-mono tz-muted" style={{ fontSize: 11.5 }}>{hexAddr(h.address)}</span>
                    </span>
                    <Tag tone={h.type === 'vulnerability' ? 'red' : 'accent'}>{h.type}</Tag>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </aside>
      </div>
    </div>
  );
}
