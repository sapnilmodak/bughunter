'use client';

import Link from 'next/link';
import { useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowLeft, History, Layers, Play, RefreshCw, Upload } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { Card, CodeBlock, EmptyBlock, RelTime, SkeletonRows, StatusDot, StripCell, Tag, pretty } from '@/components/features/scans/TriageKit';
import { batchApi, type BatchResponse, type BatchStatus } from '@/lib/api/batch';
import { Drawer, Field, Switch } from '../../_ops/ops';

const MAX_TARGETS = 50;

const PROFILES = [
  { id: 'quick', label: 'Quick - fast bounded baseline' },
  { id: 'balanced', label: 'Balanced - discovery and active checks' },
  { id: 'passive', label: 'Passive - observation only' },
  { id: 'active-safe', label: 'Active-safe - bounded active checks' },
  { id: 'comprehensive', label: 'Comprehensive - broad assessment' },
  { id: 'authenticated', label: 'Authenticated - approved auth profile' },
  { id: 'deep', label: 'Deep - full assessment with verification' },
  { id: 'owasp-full', label: 'OWASP full' },
];

function errorText(err: unknown): string {
  const e = err as any;
  const detail = e?.response?.data?.detail ?? e?.detail ?? e?.message;
  if (typeof detail === 'string') return detail;
  if (detail) {
    try {
      return JSON.stringify(detail);
    } catch {
      /* fall through */
    }
  }
  return 'Request failed.';
}

function parseTargets(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const line of raw.split(/[\r\n,;]+/)) {
    const t = line.trim();
    if (!t || t.startsWith('#') || seen.has(t)) continue;
    seen.add(t);
    out.push(t);
  }
  return out;
}

function stateKey(status: string): string {
  if (status === 'completed') return 'completed';
  if (status === 'running') return 'running';
  if (status === 'failed' || status === 'completed_with_errors') return 'failed';
  return status;
}

function stateLabel(status: string): string {
  return status.replace(/_/g, ' ');
}

export default function BatchScanPage() {
  const queryClient = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [raw, setRaw] = useState('');
  const [profile, setProfile] = useState('balanced');
  const [stopOnError, setStopOnError] = useState(false);
  const [last, setLast] = useState<{ response: BatchResponse; targets: string[] } | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);

  const targets = useMemo(() => parseTargets(raw), [raw]);
  const overLimit = targets.length > MAX_TARGETS;

  const history = useQuery({
    queryKey: ['batch-history'],
    queryFn: () => batchApi.history({ limit: 50 }),
    refetchInterval: (q) => ((q.state.data?.batches ?? []).some((b) => b.status === 'running') ? 3000 : false),
    retry: false,
  });
  const batches = Array.isArray(history.data?.batches) ? history.data!.batches : [];

  const detail = useQuery({
    queryKey: ['batch-status', openId],
    queryFn: () => batchApi.getStatus(openId as string),
    enabled: Boolean(openId),
    refetchInterval: (q) => (q.state.data?.status === 'running' ? 2500 : false),
    retry: false,
  });

  const submit = useMutation({
    mutationFn: () =>
      batchApi.execute({
        stop_on_error: stopOnError,
        operations: targets.map((target) => ({
          method: 'POST' as const,
          path: '/api/v1/scans',
          body: { target, config: { profile } },
        })),
      }),
    onSuccess: (response) => {
      setLast({ response, targets });
      queryClient.invalidateQueries({ queryKey: ['batch-history'] });
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const onFile = async (file?: File | null) => {
    if (!file) return;
    const text = await file.text();
    setRaw((prev) => (prev.trim() ? `${prev.trim()}\n${text}` : text));
    if (fileRef.current) fileRef.current.value = '';
  };

  const totalRuns = history.data?.count ?? batches.length;
  const withErrors = batches.filter((b) => b.error_count > 0).length;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Scans', 'Batch']}
        title="Batch scan"
        icon={Layers}
        subtitle="Start scans for many targets in one request and review the outcome of each."
        actions={
          <Link href="/scans" className="tz-btn">
            <ArrowLeft /> All scans
          </Link>
        }
      />

      <div className="tz-strip" aria-label="Batch summary">
        <StripCell label="Targets in editor" sub={`Up to ${MAX_TARGETS} per batch`}>
          <span style={overLimit ? { color: 'var(--red)' } : undefined}>{targets.length}</span>
        </StripCell>
        <StripCell label="Batches run" sub="Your history">{history.isLoading ? '-' : history.isError ? '-' : totalRuns}</StripCell>
        <StripCell label="With errors" sub="In the loaded history">
          {history.isLoading || history.isError ? '-' : <span style={withErrors ? { color: 'var(--amber)' } : undefined}>{withErrors}</span>}
        </StripCell>
      </div>

      <div className="tz-layout">
        <div className="tz-stack">
          <Card title="New batch" icon={Layers} sub="One target per line. Commas and semicolons also separate; lines starting with # are ignored.">
            <form
              style={{ display: 'grid', gap: 16 }}
              onSubmit={(e) => {
                e.preventDefault();
                if (targets.length > 0 && !overLimit) submit.mutate();
              }}
            >
              <Field label="Targets" hint="URLs, hostnames or IPs you are authorised to test.">
                <textarea
                  value={raw}
                  onChange={(e) => setRaw(e.target.value)}
                  rows={9}
                  placeholder={'https://app.example.com\nhttps://api.example.com\nstaging.example.com'}
                  spellCheck={false}
                  style={{ fontFamily: 'var(--font-mono, ui-monospace, monospace)', fontSize: 13 }}
                />
              </Field>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                <input ref={fileRef} type="file" accept=".txt,.csv,text/plain" hidden onChange={(e) => void onFile(e.target.files?.[0])} />
                <button type="button" className="tz-btn" onClick={() => fileRef.current?.click()}>
                  <Upload /> Import from file
                </button>
                {raw && (
                  <button type="button" className="tz-btn" onClick={() => setRaw('')}>
                    Clear
                  </button>
                )}
                {overLimit && <span style={{ color: 'var(--red)', fontSize: 12.5 }}>Too many targets: remove {targets.length - MAX_TARGETS}.</span>}
              </div>

              <Field label="Scan profile">
                <select value={profile} onChange={(e) => setProfile(e.target.value)}>
                  {PROFILES.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </Field>

              <div className="ops-setting">
                <div>
                  <b>Stop on first error</b>
                  <small>Skip the remaining targets if one scan cannot be created.</small>
                </div>
                <Switch label="Stop on first error" checked={stopOnError} onChange={setStopOnError} />
              </div>

              {submit.isError && (
                <div role="alert" style={{ fontSize: 13, color: 'var(--red)' }}>
                  {errorText(submit.error)}
                </div>
              )}

              <div>
                <button type="submit" className="tz-btn" data-tone="primary" disabled={targets.length === 0 || overLimit || submit.isPending}>
                  <Play /> {submit.isPending ? `Starting ${targets.length} scans...` : `Start ${targets.length || ''} scan${targets.length === 1 ? '' : 's'}`}
                </button>
              </div>
            </form>
          </Card>
        </div>

        <div className="tz-stack">
          <Card
            title="Latest result"
            icon={Play}
            sub={last ? `${last.response.success_count} started, ${last.response.error_count} failed` : 'Appears here after you start a batch.'}
            bodyClass=""
          >
            {!last ? (
              <EmptyBlock icon={Layers} title="Nothing submitted yet" text="Add targets and start the batch to see each scan's outcome." />
            ) : (
              <ul style={{ listStyle: 'none', margin: 0, padding: 0, maxHeight: 360, overflow: 'auto' }}>
                {last.response.results.map((r) => {
                  const body = r.result?.body;
                  const ok = r.success && r.result?.success;
                  const jobId = ok ? body?.job_id : undefined;
                  const err = !r.success ? r.error : !ok ? (typeof body?.detail === 'string' ? body.detail : `HTTP ${r.result?.status_code}`) : undefined;
                  const target = last.targets[r.index] ?? `#${r.index + 1}`;
                  return (
                    <li key={r.index} style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 16px', borderTop: r.index ? '1px solid var(--hair)' : undefined }}>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div className="tz-cell-title tz-ellipsis" style={{ maxWidth: '100%' }} title={target}>{target}</div>
                        {ok ? (
                          <StatusDot status="running" label={body?.state || 'started'} />
                        ) : (
                          <div className="tz-ellipsis" style={{ color: 'var(--red)', fontSize: 12.5, maxWidth: '100%' }} title={err}>{err}</div>
                        )}
                      </div>
                      {jobId && (
                        <Link href={`/scans/${jobId}`} className="tz-btn">
                          Open
                        </Link>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </Card>
        </div>
      </div>

      <section className="tz-card" aria-label="Batch history">
        <header className="tz-card-head">
          <div style={{ minWidth: 0 }}>
            <h2 className="tz-card-title">
              <History />
              Batch history
            </h2>
            <p className="tz-card-sub">Select a batch to see the status of every operation.</p>
          </div>
          <div className="tz-group">
            <button type="button" className="tz-btn" onClick={() => void history.refetch()} disabled={history.isFetching}>
              <RefreshCw /> Refresh
            </button>
          </div>
        </header>
        {history.isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Batch history is unavailable" text={errorText(history.error)}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void history.refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !history.isLoading && batches.length === 0 ? (
          <EmptyBlock icon={History} title="No batches yet" text="Batches you run will be listed here." />
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Batch</th>
                  <th>Status</th>
                  <th className="num">Succeeded</th>
                  <th className="num">Failed</th>
                  <th>Started</th>
                </tr>
              </thead>
              {history.isLoading ? (
                <SkeletonRows rows={4} cols={5} />
              ) : (
                <tbody>
                  {batches.map((b) => (
                    <tr key={b.batch_id} className="tz-row" onClick={() => setOpenId(b.batch_id)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && setOpenId(b.batch_id)}>
                      <td>
                        <span className="tz-mono" title={b.batch_id}>{b.batch_id.slice(0, 8)}</span>
                      </td>
                      <td>
                        <StatusDot status={stateKey(b.status)} label={stateLabel(b.status)} />
                      </td>
                      <td className="num">{b.success_count}</td>
                      <td className="num" style={b.error_count ? { color: 'var(--red)' } : undefined}>{b.error_count}</td>
                      <td>
                        <RelTime value={b.created_at} seconds />
                      </td>
                    </tr>
                  ))}
                </tbody>
              )}
            </table>
          </div>
        )}
      </section>

      <Drawer
        open={Boolean(openId)}
        onClose={() => setOpenId(null)}
        title="Batch details"
        sub={openId ? <span className="tz-mono">{openId}</span> : undefined}
        width={560}
      >
        {detail.isLoading ? (
          <div style={{ display: 'grid', gap: 12 }} aria-busy>
            {[0, 1, 2, 3].map((i) => (
              <span key={i} className="tz-skel" style={{ height: 30, width: '100%' }} />
            ))}
          </div>
        ) : detail.isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Could not load this batch" text={errorText(detail.error)} />
        ) : detail.data ? (
          <BatchDetail data={detail.data} />
        ) : null}
      </Drawer>
    </div>
  );
}

function BatchDetail({ data }: { data: BatchStatus }) {
  const ops = Array.isArray(data.operations) ? data.operations : [];
  const results = Array.isArray(data.results) ? data.results : [];
  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <StatusDot status={stateKey(data.status)} label={stateLabel(data.status)} />
        <Tag tone="green">{data.success_count} succeeded</Tag>
        {data.error_count > 0 && <Tag tone="red">{data.error_count} failed</Tag>}
        <span className="tz-muted" style={{ fontSize: 12 }}>
          started <RelTime value={data.created_at} seconds />
        </span>
      </div>
      {ops.length === 0 ? (
        <p className="tz-muted" style={{ margin: 0 }}>No operations recorded.</p>
      ) : (
        <div className="tz-scroll">
          <table className="tz-table ops-table" style={{ minWidth: 0 }}>
            <thead>
              <tr>
                <th>#</th>
                <th>Operation</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {ops.map((op, i) => {
                const r = results.find((x) => x.index === i);
                const target = (op.body as any)?.target;
                const body = r?.result?.body;
                return (
                  <tr key={i}>
                    <td className="tz-muted">{i + 1}</td>
                    <td>
                      <span className="tz-cell-title tz-ellipsis" style={{ maxWidth: 230 }} title={target || op.path}>
                        {target || `${op.method} ${op.path}`}
                      </span>
                    </td>
                    <td>
                      {!r ? (
                        <span className="tz-muted">{data.status === 'running' ? 'pending' : 'not run'}</span>
                      ) : r.success && r.result?.success ? (
                        body?.job_id ? (
                          <Link href={`/scans/${body.job_id}`} style={{ color: 'var(--accent)', fontSize: 12.5 }}>
                            Scan {String(body.job_id).slice(0, 8)}
                          </Link>
                        ) : (
                          <Tag tone="green">ok</Tag>
                        )
                      ) : (
                        <span style={{ color: 'var(--red)', fontSize: 12.5 }}>{r.error || (typeof body?.detail === 'string' ? body.detail : `HTTP ${r.result?.status_code}`)}</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <CodeBlock title="Raw results" code={pretty(data.results ?? [])} maxHeight={240} />
    </div>
  );
}
