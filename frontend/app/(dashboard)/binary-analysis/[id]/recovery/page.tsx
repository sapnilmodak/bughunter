'use client';

import { use, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Braces, Code, Info, Package, Tag as TagIcon } from 'lucide-react';
import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { RecordTable } from '@/components/features/binary-analysis/RecordTable';
import { parseAddress } from '@/components/features/binary-analysis/binary-utils';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { Callout, CodeBlock, DetailTabs, ErrorBlock, PanelSkeleton, StripCell, TableSkeleton, errMsg } from '@/components/features/analysis-kit';

type View = 'symbols' | 'types' | 'decompile' | 'dex' | 'android';

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <h3 className="tz-label" style={{ padding: '14px 16px 0' }}>{title}</h3>
      {children}
    </div>
  );
}

export default function RecoveryPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [view, setView] = useState<View>('symbols');
  const [addr, setAddr] = useState('');
  const [limit, setLimit] = useState('240');
  const [submitted, setSubmitted] = useState<{ address?: number; limit: number } | null>(null);

  const { data: analysis } = useQuery({ queryKey: ['binary-analysis', params.id], queryFn: () => binaryAnalysisApi.get(params.id) });
  const base = { refetchOnWindowFocus: false, retry: 1 } as const;
  const symbols = useQuery({ queryKey: ['binary-analysis', params.id, 're', 'symbols'], queryFn: () => binaryAnalysisApi.getSymbols(params.id), enabled: view === 'symbols', ...base });
  const types = useQuery({ queryKey: ['binary-analysis', params.id, 're', 'types'], queryFn: () => binaryAnalysisApi.getTypeHints(params.id), enabled: view === 'types', ...base });
  const dex = useQuery({ queryKey: ['binary-analysis', params.id, 're', 'dex'], queryFn: () => binaryAnalysisApi.getDexSummary(params.id), enabled: view === 'dex', ...base });
  const android = useQuery({ queryKey: ['binary-analysis', params.id, 're', 'android'], queryFn: () => binaryAnalysisApi.getAndroidResources(params.id), enabled: view === 'android', ...base });
  const decomp = useQuery({
    queryKey: ['binary-analysis', params.id, 're', 'decompile', submitted],
    queryFn: () => binaryAnalysisApi.pseudoDecompile(params.id, { address: submitted?.address, limit: submitted?.limit }),
    enabled: view === 'decompile' && submitted != null,
    ...base,
  });

  const addrN = parseAddress(addr);
  const addrBad = addr.trim() !== '' && addrN == null;

  const loadingBlock = <TableSkeleton rows={8} cols={4} />;

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="recovery"
        analysis={analysis}
        icon={Braces}
        crumb="Recovery"
        title="Symbol and type recovery"
        subtitle="Heuristic symbols, type hints and pseudo-C reconstructed from the binary"
        extraCells={
          <>
            <StripCell label="Symbols" sub="recovered">{symbols.data ? symbols.data.symbol_count.toLocaleString() : '-'}</StripCell>
            <StripCell label="API prototypes">{types.data ? types.data.api_prototypes.length.toLocaleString() : '-'}</StripCell>
            <StripCell label="DEX files">{dex.data ? dex.data.dex_count.toLocaleString() : '-'}</StripCell>
          </>
        }
      />

      <section className="tz-card">
        <DetailTabs
          ariaLabel="Recovery views"
          value={view}
          onChange={(v) => setView(v as View)}
          tabs={[
            { id: 'symbols', label: 'Symbols', count: symbols.data?.symbol_count },
            { id: 'types', label: 'Types' },
            { id: 'decompile', label: 'Pseudo-C' },
            { id: 'dex', label: 'DEX', count: dex.data?.dex_count },
            { id: 'android', label: 'Android resources' },
          ]}
        />

        {view === 'symbols' &&
          (symbols.isLoading ? loadingBlock : symbols.error ? (
            <ErrorBlock title="Could not recover symbols" message={errMsg(symbols.error, 'Failed to load symbols')} onRetry={() => symbols.refetch()} />
          ) : (
            <RecordTable rows={symbols.data?.symbols ?? []} columns={['name', 'address_hex', 'kind', 'source']} icon={TagIcon} emptyTitle="No symbols recovered" emptyText="The binary is stripped or no parser metadata was available." />
          ))}

        {view === 'types' &&
          (types.isLoading ? loadingBlock : types.error ? (
            <ErrorBlock title="Could not load type hints" message={errMsg(types.error, 'Failed to load type hints')} onRetry={() => types.refetch()} />
          ) : types.data ? (
            <>
              {types.data.note && <div style={{ padding: '12px 16px 0' }}><Callout icon={Info}>{types.data.note}</Callout></div>}
              <Section title="API prototypes"><RecordTable rows={types.data.api_prototypes} icon={Braces} emptyTitle="No API prototypes matched" emptyText="No known library calls were identified." /></Section>
              <Section title="Register types"><RecordTable rows={types.data.register_types} icon={Braces} emptyTitle="No register types inferred" /></Section>
              {(types.data.local_types?.length ?? 0) > 0 && <Section title="Local types"><RecordTable rows={types.data.local_types!} icon={Braces} emptyTitle="None" /></Section>}
              {(types.data.parameter_types?.length ?? 0) > 0 && <Section title="Parameter types"><RecordTable rows={types.data.parameter_types!} icon={Braces} emptyTitle="None" /></Section>}
            </>
          ) : null)}

        {view === 'decompile' && (
          <div>
            <div className="tz-card-body">
              <form
                className="an-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (addrBad) return;
                  setSubmitted({ address: addrN ?? undefined, limit: Math.min(1000, Math.max(1, Number(limit) || 240)) });
                }}
              >
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 12, alignItems: 'end' }}>
                  <label className="tz-field" style={{ marginBottom: 0 }}>
                    <span>Function address (optional)</span>
                    <input type="text" className="tz-mono" value={addr} onChange={(e) => setAddr(e.target.value)} placeholder="0x401000" aria-invalid={addrBad} />
                  </label>
                  <label className="tz-field" style={{ marginBottom: 0 }}>
                    <span>Instruction limit (1-1000)</span>
                    <input type="number" min={1} max={1000} value={limit} onChange={(e) => setLimit(e.target.value)} />
                  </label>
                  <div>
                    <button type="submit" className="tz-btn" data-tone="primary" disabled={addrBad || decomp.isFetching}><Code /> {decomp.isFetching ? 'Working...' : 'Reconstruct'}</button>
                  </div>
                </div>
              </form>
            </div>
            {submitted == null ? (
              <p className="tz-muted" style={{ padding: '0 16px 20px', fontSize: 13 }}>Leave the address empty to start at the entry point.</p>
            ) : decomp.isLoading ? (
              <PanelSkeleton rows={10} title={false} />
            ) : decomp.error ? (
              <ErrorBlock title="Could not reconstruct" message={errMsg(decomp.error, 'Failed to decompile')} onRetry={() => decomp.refetch()} />
            ) : decomp.data ? (
              <div className="tz-card-body" style={{ paddingTop: 0, display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', fontSize: 12.5 }} className="tz-muted">
                  <span>Function <b className="tz-mono">{decomp.data.function}</b></span>
                  <span>Start <b className="tz-mono">{decomp.data.start_address}</b></span>
                  <span>{decomp.data.line_count} lines</span>
                  <span>Confidence {decomp.data.confidence}</span>
                  {decomp.data.branch_count != null && <span>{decomp.data.branch_count} branches</span>}
                </div>
                {decomp.data.warnings?.length > 0 && <Callout tone="amber">{decomp.data.warnings.join(' ')}</Callout>}
                <CodeBlock title="Pseudo-C" code={decomp.data.pseudocode || '// no output'} maxHeight={460} />
                {decomp.data.calls && decomp.data.calls.length > 0 && (
                  <div className="tz-muted" style={{ fontSize: 12.5 }}>Calls: <span className="tz-mono">{decomp.data.calls.join(', ')}</span></div>
                )}
                {decomp.data.note && <p className="tz-muted" style={{ fontSize: 12.5, margin: 0 }}>{decomp.data.note}</p>}
              </div>
            ) : null}
          </div>
        )}

        {view === 'dex' &&
          (dex.isLoading ? loadingBlock : dex.error ? (
            <ErrorBlock title="Could not load DEX summary" message={errMsg(dex.error, 'Failed to load DEX summary')} onRetry={() => dex.refetch()} />
          ) : dex.data ? (
            <>
              {dex.data.note && <div style={{ padding: '12px 16px 0' }}><Callout icon={Info}>{dex.data.note}</Callout></div>}
              <RecordTable rows={dex.data.dex_files} icon={Package} emptyTitle="No DEX files" emptyText="This artifact does not look like an APK or DEX container." />
            </>
          ) : null)}

        {view === 'android' &&
          (android.isLoading ? loadingBlock : android.error ? (
            <ErrorBlock title="Could not load Android resources" message={errMsg(android.error, 'Failed to load Android resources')} onRetry={() => android.refetch()} />
          ) : android.data ? (
            !android.data.is_apk_like ? (
              <div style={{ padding: 16 }}><Callout icon={Info}>{android.data.note || 'This artifact is not an APK, so there are no Android resources to inventory.'}</Callout></div>
            ) : (
              <>
                <div className="tz-strip" style={{ margin: 16 }}>
                  <StripCell label="Files" small>{(android.data.file_count ?? android.data.files.length).toLocaleString()}</StripCell>
                  <StripCell label="Manifest" small>{android.data.manifest_present ? 'Present' : 'Missing'}</StripCell>
                  <StripCell label="resources.arsc" small>{android.data.resources_arsc_present ? 'Present' : 'Missing'}</StripCell>
                  {Object.entries(android.data.resource_counts || {}).slice(0, 4).map(([k, v]) => <StripCell key={k} label={k} small>{v.toLocaleString()}</StripCell>)}
                </div>
                <Section title="Native libraries"><RecordTable rows={android.data.native_libraries} icon={Package} emptyTitle="No native libraries" /></Section>
                <Section title="Certificates"><RecordTable rows={android.data.certificates} icon={Package} emptyTitle="No signing certificates found" /></Section>
                <Section title="Assets"><RecordTable rows={android.data.assets} icon={Package} emptyTitle="No assets" /></Section>
              </>
            )
          ) : null)}
      </section>
    </div>
  );
}
