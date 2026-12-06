'use client';

import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ListTree } from 'lucide-react';
import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { hexAddr } from '@/components/features/binary-analysis/binary-utils';
import { binaryAnalysisApi, type BinaryImport, type BinaryString } from '@/lib/api/binary-analysis';
import { formatFileSize } from '@/lib/utils/formatters';
import { Chips, DetailTabs, EmptyBlock, ErrorBlock, Pager, SearchBox, StripCell, TableSkeleton, errMsg } from '@/components/features/analysis-kit';

type Kind = 'strings' | 'imports' | 'exports' | 'sections';
const PAGE = 100;

function str(v: unknown): string {
  return typeof v === 'string' ? v : v == null ? '' : String(v);
}

function stringValue(s: BinaryString): string {
  return typeof s === 'string' ? s : str(s.value);
}

export default function InventoryPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [kind, setKind] = useState<Kind>('strings');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [minLen, setMinLen] = useState('6');

  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const strings = useQuery({
    queryKey: ['binary-analysis', params.id, 'strings', minLen],
    queryFn: () => binaryAnalysisApi.getStrings(params.id, Number(minLen)),
    refetchOnWindowFocus: false,
  });
  const imports = useQuery({ queryKey: ['binary-analysis', params.id, 'imports'], queryFn: () => binaryAnalysisApi.getImports(params.id), refetchOnWindowFocus: false });
  const exports_ = useQuery({ queryKey: ['binary-analysis', params.id, 'exports'], queryFn: () => binaryAnalysisApi.getExports(params.id), refetchOnWindowFocus: false });
  const sections = useQuery({ queryKey: ['binary-analysis', params.id, 'sections'], queryFn: () => binaryAnalysisApi.getSections(params.id), refetchOnWindowFocus: false });

  const active = { strings, imports, exports: exports_, sections }[kind];
  const q = search.trim().toLowerCase();

  const rows = useMemo(() => {
    const match = (...vals: unknown[]) => !q || vals.some((v) => str(v).toLowerCase().includes(q));
    if (kind === 'strings') return (strings.data?.strings ?? []).filter((s) => match(stringValue(s)));
    if (kind === 'imports') return (imports.data?.imports ?? []).filter((i) => match(i.name ?? i.function, i.library ?? i.module));
    if (kind === 'exports') return (exports_.data?.exports ?? []).filter((e) => match(e.name, hexAddr(e.address)));
    return (sections.data?.sections ?? []).filter((s) => match(s.name));
  }, [kind, q, strings.data, imports.data, exports_.data, sections.data]);

  const pageRows = rows.slice(offset, offset + PAGE);
  const switchKind = (k: string) => {
    setKind(k as Kind);
    setSearch('');
    setOffset(0);
  };

  const libs = useMemo(() => new Set((imports.data?.imports ?? []).map((i) => i.library ?? i.module).filter(Boolean)).size, [imports.data]);
  const totalSection = (sections.data?.sections ?? []).reduce((n, s) => n + (Number(s.size) || 0), 0);

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="inventory"
        analysis={analysis}
        icon={ListTree}
        crumb="Inventory"
        title="Inventory"
        subtitle="Strings, imports, exports and sections parsed from the binary"
        extraCells={
          <>
            <StripCell label="Strings" sub={`min length ${minLen}`}>{strings.isLoading ? '-' : (strings.data?.count ?? 0).toLocaleString()}</StripCell>
            <StripCell label="Imports" sub={libs ? `${libs} librar${libs === 1 ? 'y' : 'ies'}` : undefined}>{imports.isLoading ? '-' : (imports.data?.count ?? 0).toLocaleString()}</StripCell>
            <StripCell label="Exports">{exports_.isLoading ? '-' : (exports_.data?.count ?? 0).toLocaleString()}</StripCell>
            <StripCell label="Sections" sub={totalSection ? `${formatFileSize(totalSection)} mapped` : undefined}>{sections.isLoading ? '-' : (sections.data?.count ?? 0).toLocaleString()}</StripCell>
          </>
        }
      />

      <section className="tz-card">
        <DetailTabs
          ariaLabel="Inventory sections"
          value={kind}
          onChange={switchKind}
          tabs={[
            { id: 'strings', label: 'Strings', count: strings.data?.count },
            { id: 'imports', label: 'Imports', count: imports.data?.count },
            { id: 'exports', label: 'Exports', count: exports_.data?.count },
            { id: 'sections', label: 'Sections', count: sections.data?.count },
          ]}
        />
        <div className="tz-toolbar">
          <SearchBox
            value={search}
            onChange={(v) => {
              setSearch(v);
              setOffset(0);
            }}
            placeholder={kind === 'strings' ? 'Search strings' : kind === 'imports' ? 'Search function or library' : kind === 'exports' ? 'Search name or address' : 'Search section name'}
          />
          {kind === 'strings' && (
            <Chips
              label="Min length"
              value={minLen}
              onChange={(v) => {
                setMinLen(v);
                setOffset(0);
              }}
              options={['4', '6', '8', '12'].map((v) => ({ id: v, label: v }))}
            />
          )}
        </div>

        {active.isLoading ? (
          <TableSkeleton rows={9} cols={kind === 'sections' ? 4 : 3} />
        ) : active.error ? (
          <ErrorBlock title={`Could not load ${kind}`} message={errMsg(active.error, `Failed to load ${kind}`)} onRetry={() => active.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyBlock
            icon={ListTree}
            title={q ? `No ${kind} match "${search}"` : `No ${kind} recorded`}
            text={q ? 'Try a different search term.' : 'The parser did not record any entries of this kind for this artifact. Stripped, packed or non-native formats often have none.'}
          />
        ) : (
          <>
            <div className="an-table-wrap">
              {kind === 'strings' && (
                <table className="tz-table is-min-640">
                  <thead>
                    <tr><th>Value</th><th>Offset</th><th>Encoding</th><th className="tz-num">Length</th></tr>
                  </thead>
                  <tbody>
                    {(pageRows as BinaryString[]).map((s, i) => {
                      const v = stringValue(s);
                      const o = typeof s === 'string' ? null : s;
                      return (
                        <tr key={offset + i} className="tz-row-static">
                          <td style={{ maxWidth: 560 }}><span className="tz-ellipsis tz-mono" title={v}>{v}</span></td>
                          <td className="tz-mono tz-muted">{o?.address != null ? hexAddr(o.address) : o?.offset != null ? hexAddr(o.offset) : '-'}</td>
                          <td className="tz-muted">{o?.encoding ? str(o.encoding) : '-'}</td>
                          <td className="tz-num">{v.length}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
              {kind === 'imports' && (
                <table className="tz-table is-min-640">
                  <thead><tr><th>Function</th><th>Library</th></tr></thead>
                  <tbody>
                    {(pageRows as BinaryImport[]).map((i, idx) => (
                      <tr key={offset + idx} className="tz-row-static">
                        <td style={{ maxWidth: 480 }}><span className="tz-ellipsis tz-mono" title={str(i.name ?? i.function)}>{str(i.name ?? i.function) || '(ordinal only)'}</span></td>
                        <td className="tz-muted">{str(i.library ?? i.module) || '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              {kind === 'exports' && (
                <table className="tz-table is-min-640">
                  <thead><tr><th>Name</th><th>Address</th><th className="tz-num">Ordinal</th></tr></thead>
                  <tbody>
                    {(pageRows as NonNullable<typeof exports_.data>['exports']).map((e, idx) => (
                      <tr key={offset + idx} className="tz-row-static">
                        <td style={{ maxWidth: 480 }}><span className="tz-ellipsis tz-mono" title={str(e.name)}>{str(e.name) || '(unnamed)'}</span></td>
                        <td className="tz-mono">{e.address != null ? hexAddr(e.address) : '-'}</td>
                        <td className="tz-num">{e.ordinal ?? '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              {kind === 'sections' && (
                <table className="tz-table is-min-640">
                  <thead><tr><th>Name</th><th>Address</th><th className="tz-num">Size</th><th>Flags</th><th className="tz-num">Entropy</th></tr></thead>
                  <tbody>
                    {(pageRows as NonNullable<typeof sections.data>['sections']).map((s, idx) => {
                      const addr = s.address ?? s.virtual_address;
                      const flags = Array.isArray(s.flags) ? s.flags.join(' ') : str(s.flags);
                      const ent = typeof s.entropy === 'number' ? s.entropy : null;
                      return (
                        <tr key={offset + idx} className="tz-row-static">
                          <td className="tz-mono">{str(s.name) || '(unnamed)'}</td>
                          <td className="tz-mono">{addr != null ? hexAddr(addr) : '-'}</td>
                          <td className="tz-num" title={`${s.size ?? 0} bytes`}>{formatFileSize(Number(s.size) || 0)}</td>
                          <td className="tz-mono tz-muted">{flags || '-'}</td>
                          <td className="tz-num" title={ent != null && ent > 7 ? 'High entropy: often packed or encrypted' : undefined}>{ent != null ? ent.toFixed(2) : '-'}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
            <Pager offset={offset} pageSize={PAGE} total={rows.length} onOffset={setOffset} />
          </>
        )}
      </section>
    </div>
  );
}
