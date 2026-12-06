'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Brain, FileUp, Radio, RefreshCw, Search, Signal } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { Banner, Btn, Dot, ErrorBlock, Field, LoadingBlock, Panel, Rel, Tag, type Tone } from '@/components/admin/AdminKit';
import { CodeBlock, EmptyBlock } from '@/components/features/scans/TriageKit';
import { attackIntelligenceApi, type OobImportResult, type OobObservation } from '@/lib/api/attack-intelligence';
import type { OOBListenerChannelStatus } from '@/lib/api/status';
import { useUIStore } from '@/lib/store/uiStore';

const errMsg = (e: unknown) => (e as any)?.response?.data?.detail || (e as Error)?.message || 'Request failed';
const CHANNELS = [['http_listener', 'HTTP'], ['dns_listener', 'DNS'], ['smtp_listener', 'SMTP'], ['ldap_listener', 'LDAP']] as const;

function channelState(c?: OOBListenerChannelStatus): { tone: Tone; label: string; sub: string } {
  if (!c) return { tone: 'neutral', label: 'Not reported', sub: 'The API did not return this listener.' };
  if (c.running) return { tone: 'green', label: 'Listening', sub: `${c.host}:${c.port}${c.suffix ? ` (${c.suffix})` : ''}` };
  if (c.enabled) return { tone: 'red', label: 'Enabled, not bound', sub: `Could not bind ${c.host}:${c.port}. Check for a port conflict or missing privilege.` };
  return { tone: 'neutral', label: 'Disabled', sub: 'Not enabled in configuration.' };
}

function ObservationTable({ rows }: { rows: OobObservation[] }) {
  return (
    <div className="adm-tablewrap">
      <table className="tz-table" style={{ ['--min-w' as string]: '640px' }}>
        <thead><tr><th>Observed</th><th>Token</th><th>Source</th><th>Event</th><th>Raw event</th></tr></thead>
        <tbody>
          {rows.map((o) => (
            <tr key={`${o.event_id}-${o.observed_at}`}>
              <td><Rel value={o.observed_at} /></td>
              <td><span className="tz-mono">{o.token}</span></td>
              <td><Tag>{o.source}</Tag></td>
              <td><span className="tz-mono tz-cell-sub" style={{ marginTop: 0 }}>{o.event_id}</span></td>
              <td><span className="tz-mono tz-cell-sub" style={{ marginTop: 0 }}>{JSON.stringify(o.raw_event)}</span></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function OutOfBandPage() {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const status = useQuery({ queryKey: ['oob', 'status'], queryFn: () => attackIntelligenceApi.oobStatus(), refetchInterval: 30000, retry: false });

  const [scanId, setScanId] = useState('');
  const [source, setSource] = useState('manual-log-import');
  const [logText, setLogText] = useState('');
  const [imported, setImported] = useState<OobImportResult | null>(null);
  const imp = useMutation({
    mutationFn: () => attackIntelligenceApi.importOobLog({ scan_id: scanId.trim(), log_text: logText, source: source.trim() || 'manual-log-import' }),
    onSuccess: (r) => { setImported(r); toast(r.tokens_seen ? `Recorded ${r.tokens_seen} callback observation(s)` : 'No tokens from this scan were found in the log', r.tokens_seen ? 'success' : 'info'); qc.invalidateQueries({ queryKey: ['oob', 'obs'] }); },
    onError: (e) => toast(errMsg(e), 'error'),
  });

  const [token, setToken] = useState('');
  const [lookup, setLookup] = useState('');
  const obs = useQuery({ queryKey: ['oob', 'obs', lookup], queryFn: () => attackIntelligenceApi.oobObservations(lookup), enabled: !!lookup, retry: false });

  const [limit, setLimit] = useState(100);
  const feats = useQuery({ queryKey: ['oob', 'features', limit], queryFn: () => attackIntelligenceApi.mlFeatures(limit), retry: false });

  const anyRunning = CHANNELS.some(([k]) => (status.data as any)?.[k]?.running);
  const readFile = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > 5 * 1024 * 1024) { toast('Log files over 5 MB are not supported here. Trim it to the relevant window.', 'error'); return; }
    setLogText(await f.text());
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Scanners', 'Out-of-band']}
        title="Out-of-band Interactions"
        icon={Radio}
        subtitle="Callbacks observed against targets you are authorized to test. Check that the listeners are really bound, record callbacks from your own infrastructure logs against a scan, and review what was seen for a canary token."
        actions={<Btn icon={RefreshCw} onClick={() => { status.refetch(); feats.refetch(); if (lookup) obs.refetch(); }}>Refresh</Btn>}
      />

      <Panel title="Capture listeners" sub="Live capture only works while a listener is bound. A listener can be enabled in configuration yet fail to start.">
        {status.isLoading ? <LoadingBlock cells={4} rows={0} cols={0} /> : status.error ? <ErrorBlock title="Could not read listener status" error={status.error} onRetry={() => status.refetch()} /> : (
          <>
            <div className="adm-health">
              {CHANNELS.map(([k, label]) => {
                const s = channelState((status.data as any)?.[k]);
                return (
                  <div className="adm-tile" key={k}>
                    <div className="adm-tile-top"><span className="adm-tile-label">{label}</span><Signal size={15} className="tz-muted" aria-hidden /></div>
                    <div className="adm-tile-val" style={{ fontSize: 16 }}><Dot tone={s.tone}>{s.label}</Dot></div>
                    <div className="adm-tile-sub">{s.sub}</div>
                  </div>
                );
              })}
            </div>
            {!anyRunning && <div style={{ marginTop: 12 }}><Banner tone="amber">No live listener is running. Callbacks can only be recorded by importing a log below.</Banner></div>}
          </>
        )}
      </Panel>

      <Panel title="Record callbacks from a log" sub="Paste or load a log from the DNS, HTTP or mail server that received the callbacks. Only canary tokens issued for the chosen scan are matched; each match is stored as an observation.">
        <div style={{ display: 'grid', gap: 12 }}>
          <div style={{ display: 'grid', gap: 12, gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))' }}>
            <Field label="Scan id" required><input value={scanId} onChange={(e) => setScanId(e.target.value)} placeholder="Scan the canaries were issued for" autoComplete="off" /></Field>
            <Field label="Source label" hint="Stored with each observation so you can tell where it came from."><input value={source} onChange={(e) => setSource(e.target.value)} autoComplete="off" /></Field>
          </div>
          <Field label="Log text" required hint="A token is matched if it appears anywhere in the text. Logs are not stored, only the matched observations.">
            <textarea value={logText} onChange={(e) => setLogText(e.target.value)} rows={7} spellCheck={false} placeholder="Paste log lines here" style={{ fontFamily: 'var(--font-mono, monospace)', fontSize: 12 }} />
          </Field>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <Btn tone="primary" icon={FileUp} disabled={!scanId.trim() || !logText.trim()} loading={imp.isPending} onClick={() => imp.mutate()}>Import log</Btn>
            <label className="tz-btn" style={{ cursor: 'pointer' }}>Load from file<input type="file" accept=".log,.txt,.json,text/plain" hidden onChange={(e) => { void readFile(e.target.files?.[0]); e.target.value = ''; }} /></label>
            <span className="tz-cell-sub" style={{ marginTop: 0 }}>Requires permission to update scans.</span>
          </div>
          {imp.error && <Banner tone="red">{errMsg(imp.error)}</Banner>}
          {imported && (
            imported.observations.length === 0
              ? <Banner tone="neutral">No canary token issued for scan <span className="tz-mono">{imported.scan_id}</span> appears in this log. That means none was seen in this text, not that none was triggered elsewhere.</Banner>
              : <><Banner tone="green">{imported.tokens_seen} token(s) seen for scan <span className="tz-mono">{imported.scan_id}</span>.</Banner><ObservationTable rows={imported.observations} /></>
          )}
        </div>
      </Panel>

      <Panel title="Observations by token" sub="Everything recorded for one canary token, from live listeners and imported logs.">
        <form style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }} onSubmit={(e) => { e.preventDefault(); if (token.trim()) setLookup(token.trim()); }}>
          <div style={{ flex: '1 1 320px', maxWidth: 520 }}><Field label="Canary token"><input value={token} onChange={(e) => setToken(e.target.value)} placeholder="siorf-xss-0123456789abcdef" autoComplete="off" spellCheck={false} /></Field></div>
          <Btn type="submit" icon={Search} disabled={!token.trim()} loading={obs.isFetching}>Look up</Btn>
        </form>
        <div style={{ marginTop: 12 }}>
          {!lookup ? <EmptyBlock icon={Search} title="Enter a token" text="Tokens look like siorf-<family>-<16 hex>. They appear in finding evidence and in the DNS label or HTTP path of the callback." />
            : obs.isLoading ? <LoadingBlock cells={0} rows={3} cols={5} />
            : obs.error ? <ErrorBlock error={obs.error} onRetry={() => obs.refetch()} />
            : !obs.data?.count ? <EmptyBlock icon={Radio} title="No callbacks recorded" text="Nothing has been observed for this token. If you expected a hit, check that a listener is running or import the log of the server that would have received it." />
            : <><p className="tz-cell-sub" style={{ margin: '0 0 8px' }}>{obs.data.count} observation{obs.data.count === 1 ? '' : 's'} for <span className="tz-mono">{obs.data.token}</span></p><ObservationTable rows={obs.data.observations} /></>}
        </div>
      </Panel>

      <Panel title="Scan outcome feature store" sub="Local, structured features extracted from scanner findings (labels, response traits, WAF and baseline signals). Nothing leaves this deployment."
        aside={<select aria-label="Rows to load" value={limit} onChange={(e) => setLimit(Number(e.target.value))} className="tz-btn"><option value={50}>Latest 50</option><option value={100}>Latest 100</option><option value={500}>Latest 500</option><option value={1000}>Latest 1000</option></select>} flush>
        {feats.isLoading ? <LoadingBlock cells={0} rows={5} cols={7} />
          : feats.error ? <div className="tz-card-body"><ErrorBlock error={feats.error} onRetry={() => feats.refetch()} /></div>
          : !feats.data?.items.length ? <EmptyBlock icon={Brain} title="No features recorded yet" text="Rows appear as scans produce findings with attack evidence." />
          : (
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '820px' }}>
                <thead><tr><th>Family</th><th>Severity</th><th>Confidence</th><th>Status</th><th>Signals</th><th>Scan</th><th>Recorded</th></tr></thead>
                <tbody>
                  {[...feats.data.items].reverse().map((r) => (
                    <tr key={`${r.feature_id}-${r.created_at}`}>
                      <td><span className="tz-cell-title">{r.family}</span><div className="tz-cell-sub">{r.auth_context}</div></td>
                      <td>{r.severity ? <Tag tone={r.severity === 'critical' || r.severity === 'high' ? 'red' : r.severity === 'medium' ? 'amber' : 'blue'}>{r.severity}</Tag> : <span className="tz-muted">-</span>}</td>
                      <td>{Number(r.confidence ?? 0).toFixed(2)}</td>
                      <td>{r.status_code ?? '-'}</td>
                      <td style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>{r.waf_blocked && <Tag tone="amber">WAF</Tag>}{r.has_sql_error && <Tag tone="red">SQL error</Tag>}{r.has_script && <Tag tone="red">script</Tag>}{r.known_exploited && <Tag tone="red">KEV</Tag>}{r.baseline_status_changed && <Tag tone="blue">baseline diff</Tag>}{r.exploitdb_matches > 0 && <Tag>{r.exploitdb_matches} exploit-db</Tag>}</td>
                      <td><span className="tz-mono tz-cell-sub" style={{ marginTop: 0 }}>{r.scan_id.slice(0, 8)}</span></td>
                      <td><Rel value={r.created_at} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="tz-cell-sub" style={{ margin: 0, padding: '8px 16px' }}>Showing {feats.data.items.length} of the latest rows (newest first).</p>
            </div>
          )}
      </Panel>
      {feats.data?.items?.[0] && <CodeBlock title="Newest row (raw)" code={JSON.stringify(feats.data.items[feats.data.items.length - 1], null, 2)} maxHeight={220} />}
    </div>
  );
}
