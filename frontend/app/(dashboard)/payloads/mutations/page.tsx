'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FlaskConical, Trash2 } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { mutationCorpusApi, CorpusInput } from '@/lib/api/mutation-corpus';
import { saveBlob } from '@/lib/api/campaigns';
import { useAuthStore } from '@/lib/store/authStore';
import { useUIStore } from '@/lib/store/uiStore';
import {
  Callout, Card, Chips, EmptyBlock, ErrorBlock, Pager, PanelSkeleton, RelTime, StripCell, Tag, errMsg,
} from '@/components/features/analysis-kit';

const PAGE = 50;

function toInputs(text: string, encoding: CorpusInput['encoding']): CorpusInput[] {
  return text
    .split('\n')
    .map((line) => (encoding === 'base64' ? line.trim() : line.replace(/\r$/, '')))
    .filter(Boolean)
    .map((data) => ({ data, encoding }));
}

export default function MutationWorkbenchPage() {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const role = useAuthStore((s) => s.user?.role);
  const canWrite = role === 'admin' || role === 'operator';

  const [selected, setSelected] = useState('');
  const [name, setName] = useState('');
  const [seedText, setSeedText] = useState('');
  const [encoding, setEncoding] = useState<CorpusInput['encoding']>('text');
  const [count, setCount] = useState('200');
  const [rngSeed, setRngSeed] = useState('');
  const [dictionary, setDictionary] = useState('');
  const [operators, setOperators] = useState<string[] | null>(null);
  const [kind, setKind] = useState('all');
  const [offset, setOffset] = useState(0);
  const [confirm, setConfirm] = useState<'corpus' | 'mutations' | null>(null);

  const limits = useQuery({ queryKey: ['mc-limits'], queryFn: mutationCorpusApi.limits });
  const corpora = useQuery({ queryKey: ['mc-list'], queryFn: mutationCorpusApi.list });
  const list = corpora.data?.items ?? [];
  const active = list.some((c) => c.corpus_id === selected) ? selected : list[0]?.corpus_id ?? '';

  const detail = useQuery({
    queryKey: ['mc-detail', active],
    queryFn: () => mutationCorpusApi.get(active),
    enabled: Boolean(active),
  });
  const items = useQuery({
    queryKey: ['mc-items', active, kind, offset],
    queryFn: () =>
      mutationCorpusApi.items(active, {
        kind: kind === 'all' ? undefined : (kind as 'seed' | 'mutation'),
        limit: PAGE,
        offset,
      }),
    enabled: Boolean(active),
  });

  const refresh = () => {
    ['mc-list', 'mc-detail', 'mc-items'].forEach((key) => void queryClient.invalidateQueries({ queryKey: [key] }));
  };
  const fail = (fallback: string) => (error: unknown) => addToast(errMsg(error, fallback), 'error');

  const create = useMutation({
    mutationFn: () => mutationCorpusApi.create(name.trim()),
    onSuccess: (corpus) => {
      setName('');
      setSelected(corpus.corpus_id);
      setOffset(0);
      refresh();
    },
    onError: fail('Could not create the corpus'),
  });
  const addSeeds = useMutation({
    mutationFn: () => mutationCorpusApi.addSeeds(active, toInputs(seedText, encoding)),
    onSuccess: (r) => {
      setSeedText('');
      addToast(`${r.added} seed(s) added, ${r.promoted} promoted, ${r.duplicates} already present`, 'success');
      refresh();
    },
    onError: fail('Could not add seeds'),
  });
  const generate = useMutation({
    mutationFn: () =>
      mutationCorpusApi.generate(active, {
        count: Number(count),
        operators: operators ?? undefined,
        dictionary: toInputs(dictionary, 'text'),
        rng_seed: rngSeed.trim() === '' ? undefined : Number(rngSeed),
      }),
    onSuccess: refresh,
    onError: fail('Generation failed'),
  });
  const promote = useMutation({
    mutationFn: (data: string) => mutationCorpusApi.addSeeds(active, [{ data, encoding: 'base64' }]),
    onSuccess: () => {
      addToast('Item is now a seed', 'success');
      refresh();
    },
    onError: fail('Could not promote the item'),
  });
  const removeItem = useMutation({
    mutationFn: (itemId: string) => mutationCorpusApi.removeItem(active, itemId),
    onSuccess: refresh,
    onError: fail('Could not delete the item'),
  });
  const destroy = useMutation({
    mutationFn: async (what: 'corpus' | 'mutations') => {
      if (what === 'corpus') await mutationCorpusApi.remove(active);
      else await mutationCorpusApi.clearMutations(active);
    },
    onSuccess: () => {
      setConfirm(null);
      setOffset(0);
      generate.reset();
      refresh();
    },
    onError: fail('Delete failed'),
  });
  const download = useMutation({
    mutationFn: async (format: 'jsonl' | 'zip') =>
      saveBlob(await mutationCorpusApi.export(active, format), `corpus-${active.slice(0, 8)}.${format}`),
    onError: fail('Export failed (an empty corpus cannot be exported)'),
  });

  const allOperators = limits.data?.operators ?? [];
  const chosen = operators ?? allOperators;
  const maxCount = limits.data?.max_mutations_per_run ?? 2000;
  const countValid = Number.isInteger(Number(count)) && Number(count) >= 1 && Number(count) <= maxCount;
  const corpus = detail.data;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Payloads Library', 'Mutation Workbench']}
        title="Mutation Workbench"
        icon={FlaskConical}
        subtitle="Generate byte mutations from your seeds, keep them as a private corpus and export them. Nothing is sent to any target."
        actions={<Link href="/payloads" className="tz-btn">Payloads Library</Link>}
      />

      {!canWrite && <Callout tone="amber">Creating and changing corpora needs the scans:create permission.</Callout>}

      <Card title="Corpora" icon={FlaskConical} sub={limits.data ? `Private to you. Up to ${limits.data.max_corpora}.` : 'Private to you.'}>
        {corpora.isLoading ? (
          <PanelSkeleton rows={2} title={false} />
        ) : corpora.isError ? (
          <ErrorBlock title="Could not load corpora" message={errMsg(corpora.error, 'Request failed')} onRetry={() => corpora.refetch()} />
        ) : (
          <div className="an-form">
            <form
              className="an-row"
              onSubmit={(e) => {
                e.preventDefault();
                if (name.trim()) create.mutate();
              }}
            >
              {list.length > 0 && (
                <select
                  aria-label="Corpus"
                  value={active}
                  onChange={(e) => {
                    setSelected(e.target.value);
                    setOffset(0);
                    setConfirm(null);
                    generate.reset();
                  }}
                  style={{ height: 34, minWidth: 220 }}
                >
                  {list.map((c) => (
                    <option key={c.corpus_id} value={c.corpus_id}>{c.name}</option>
                  ))}
                </select>
              )}
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder="new corpus name" aria-label="New corpus name" maxLength={100} style={{ height: 34, padding: '0 12px' }} />
              <button type="submit" className="tz-btn" disabled={!canWrite || !name.trim() || create.isPending}>
                {create.isPending ? 'Creating...' : 'Create corpus'}
              </button>
            </form>
            {list.length === 0 && <EmptyBlock icon={FlaskConical} title="No corpus yet" text="Create one, add seeds, then generate mutations." />}
          </div>
        )}
      </Card>

      {active && detail.isError && (
        <ErrorBlock title="Could not load the corpus" message={errMsg(detail.error, 'Request failed')} onRetry={() => detail.refetch()} />
      )}

      {active && corpus && (
        <>
          <div className="tz-strip" aria-label="Corpus summary">
            <StripCell label="Seeds">{corpus.seeds}</StripCell>
            <StripCell label="Mutations">{corpus.mutations}</StripCell>
            <StripCell label="Stored bytes">{corpus.bytes.toLocaleString()}</StripCell>
            <StripCell label="Runs kept">{corpus.runs.length}</StripCell>
          </div>

          <Card title="1. Add seeds" sub={`One seed per line, up to ${limits.data?.max_item_bytes ?? 4096} bytes each. Use base64 for binary or multi-line input.`}>
            <div className="an-form">
              <Chips label="Encoding" value={encoding} onChange={(v) => setEncoding(v as CorpusInput['encoding'])} options={[{ id: 'text', label: 'text' }, { id: 'base64', label: 'base64' }]} />
              <textarea value={seedText} onChange={(e) => setSeedText(e.target.value)} rows={4} aria-label="Seeds" className="tz-mono" placeholder="id=100&name=alice" style={{ width: '100%', padding: 10 }} />
              <div className="an-row">
                <button type="button" className="tz-btn" data-tone="primary" disabled={!canWrite || toInputs(seedText, encoding).length === 0 || addSeeds.isPending} onClick={() => addSeeds.mutate()}>
                  {addSeeds.isPending ? 'Adding...' : 'Add seeds'}
                </button>
              </div>
            </div>
          </Card>

          <Card title="2. Generate mutations" sub={`At most ${maxCount} per run and ${limits.data?.max_seconds_per_run ?? 5} seconds. Duplicates of stored items are skipped.`}>
            <div className="an-form">
              <div className="an-row" role="group" aria-label="Operators" style={{ flexWrap: 'wrap' }}>
                {allOperators.map((op) => (
                  <label key={op} style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>
                    <input type="checkbox" checked={chosen.includes(op)} onChange={() => setOperators(chosen.includes(op) ? chosen.filter((o) => o !== op) : [...chosen, op])} />
                    <span className="tz-mono">{op}</span>
                  </label>
                ))}
              </div>
              <div className="an-row">
                <label className="tz-muted">Count <input type="number" min={1} max={maxCount} value={count} onChange={(e) => setCount(e.target.value)} style={{ height: 34, width: 110, padding: '0 8px' }} /></label>
                <label className="tz-muted">RNG seed <input type="number" min={0} value={rngSeed} onChange={(e) => setRngSeed(e.target.value)} placeholder="random" style={{ height: 34, width: 150, padding: '0 8px' }} /></label>
              </div>
              <textarea value={dictionary} onChange={(e) => setDictionary(e.target.value)} rows={2} aria-label="Extra dictionary tokens" className="tz-mono" placeholder="Optional extra dictionary tokens, one per line" style={{ width: '100%', padding: 10 }} />
              <div className="an-row">
                <button type="button" className="tz-btn" data-tone="primary" disabled={!canWrite || !countValid || chosen.length === 0 || corpus.seeds === 0 || generate.isPending} onClick={() => generate.mutate()}>
                  {generate.isPending ? 'Generating...' : 'Generate'}
                </button>
                {corpus.seeds === 0 && <span className="tz-muted">Add a seed first.</span>}
                {chosen.length === 0 && <span className="tz-muted">Pick at least one operator.</span>}
              </div>
              {generate.isError && <Callout tone="red">{errMsg(generate.error, 'Generation failed')}</Callout>}
              {generate.data && (
                <Callout tone={generate.data.stored < generate.data.requested ? 'amber' : 'green'}>
                  Stored {generate.data.stored} of {generate.data.requested} requested (stopped: {generate.data.stats.stop_reason}). {generate.data.stats.attempts} candidates, {generate.data.stats.duplicates} duplicates, {generate.data.stats.oversize_or_empty} empty or oversize,{' '}
                  {generate.data.stats.mutations_per_second === null ? 'rate not measurable' : `${generate.data.stats.mutations_per_second} per second`}. RNG seed {generate.data.rng_seed}.
                </Callout>
              )}
              {corpus.runs.length > 0 && (
                <div className="an-table-wrap">
                  <table className="tz-table is-min-640">
                    <thead><tr><th>When</th><th>Stored</th><th>Stopped by</th><th>Rate /s</th><th>RNG seed</th><th>Operators</th></tr></thead>
                    <tbody>
                      {corpus.runs.slice(0, 8).map((run) => (
                        <tr key={run.run_id} className="tz-row-static">
                          <td><RelTime value={run.created_at} seconds /></td>
                          <td>{run.stored} / {run.params.requested}</td>
                          <td>{run.stats.stop_reason}</td>
                          <td>{run.stats.mutations_per_second ?? '-'}</td>
                          <td className="tz-mono">{run.rng_seed}</td>
                          <td><span className="tz-ellipsis" style={{ maxWidth: 260 }} title={run.params.operators.join(', ')}>{run.params.operators.join(', ')}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </Card>

          <Card title="3. Review and export" sub="Export the corpus and feed it to your own tooling.">
            <div className="an-form">
              <div className="an-row" style={{ flexWrap: 'wrap' }}>
                <Chips label="Show" value={kind} onChange={(v) => { setKind(v); setOffset(0); }} options={['all', 'seed', 'mutation'].map((k) => ({ id: k, label: k }))} />
                <button type="button" className="tz-btn" disabled={download.isPending || corpus.seeds + corpus.mutations === 0} onClick={() => download.mutate('jsonl')}><Download /> JSON lines</button>
                <button type="button" className="tz-btn" disabled={download.isPending || corpus.seeds + corpus.mutations === 0} onClick={() => download.mutate('zip')}><Download /> Zip (one file per item)</button>
                <button type="button" className="tz-btn" disabled={!canWrite || corpus.mutations === 0} onClick={() => setConfirm('mutations')}>Clear mutations</button>
                <button type="button" className="tz-btn" disabled={!canWrite} onClick={() => setConfirm('corpus')}><Trash2 /> Delete corpus</button>
              </div>
              {confirm && (
                <Callout tone="amber">
                  <div role="alertdialog" aria-label="Confirm delete">
                    <b>{confirm === 'corpus' ? `Delete "${corpus.name}" with all its items?` : `Delete all ${corpus.mutations} mutations? Seeds are kept.`}</b> This cannot be undone.
                    <div className="an-row" style={{ marginTop: 10 }}>
                      <button type="button" className="tz-btn" data-tone="primary" disabled={destroy.isPending} onClick={() => destroy.mutate(confirm)}>{destroy.isPending ? 'Deleting...' : 'Confirm delete'}</button>
                      <button type="button" className="tz-btn" disabled={destroy.isPending} onClick={() => setConfirm(null)}>Cancel</button>
                    </div>
                  </div>
                </Callout>
              )}
              {items.isLoading ? (
                <PanelSkeleton rows={4} title={false} />
              ) : items.isError ? (
                <ErrorBlock title="Could not load items" message={errMsg(items.error, 'Request failed')} onRetry={() => items.refetch()} />
              ) : (items.data?.items.length ?? 0) === 0 ? (
                <EmptyBlock icon={FlaskConical} title="No items to show" />
              ) : (
                <>
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead><tr><th>Kind</th><th>Content preview</th><th>Bytes</th><th>Operator</th><th><span className="sr-only">Actions</span></th></tr></thead>
                      <tbody>
                        {items.data!.items.map((item) => (
                          <tr key={item.item_id} className="tz-row-static">
                            <td><Tag>{item.kind}</Tag></td>
                            <td style={{ maxWidth: 460 }}>
                              <code className="tz-mono tz-ellipsis" title={item.sha256}>{item.preview}{item.preview_truncated ? ' ...' : ''}</code>
                              {!item.is_text && <span className="tz-cell-sub">binary (escaped preview)</span>}
                            </td>
                            <td>{item.size}</td>
                            <td>{item.operator ?? '-'}</td>
                            <td style={{ whiteSpace: 'nowrap' }}>
                              {item.kind === 'mutation' && (
                                <button type="button" className="tz-btn" disabled={!canWrite || promote.isPending} onClick={() => promote.mutate(item.data_base64)}>Use as seed</button>
                              )}{' '}
                              <button type="button" className="tz-icon-btn" aria-label="Delete item" title="Delete item" disabled={!canWrite || removeItem.isPending} onClick={() => removeItem.mutate(item.item_id)}><Trash2 /></button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <Pager offset={offset} pageSize={PAGE} total={items.data!.total} onOffset={setOffset} busy={items.isFetching} />
                </>
              )}
            </div>
          </Card>
        </>
      )}
    </div>
  );
}
