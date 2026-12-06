'use client';

import { ConsoleHeader, ListInsights, Panel } from '@/components/console';
import { Fragment, ReactNode, useEffect, useMemo, useState } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import { toolsApi } from '@/lib/api/tools';
import { NeonButton } from '@/components/ui/NeonButton';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import {
  Wrench, Zap, Repeat, Play, History, Radio, Square, Trash2, ArrowDown, ArrowUp, ChevronRight,
  AlertTriangle, Inbox, Copy, Check, Activity, ListChecks, Clock,
} from 'lucide-react';
import { useForm } from 'react-hook-form';
import { Drawer, Btn, Field } from '@/components/admin/AdminKit';
import { Plus, Save, GitCompare, Layers } from 'lucide-react';

/* ---------- small presentational helpers (display only) ---------- */

type Tone = 'green' | 'red' | 'amber' | 'blue' | 'neutral' | 'accent';
const TONE: Record<Tone, string> = {
  green: 'var(--green)', red: 'var(--red)', amber: 'var(--amber)', blue: 'var(--blue)', neutral: 'var(--muted)', accent: 'var(--accent)',
};

function Chip({ tone = 'neutral', children, mono, title }: { tone?: Tone; children: ReactNode; mono?: boolean; title?: string }) {
  const c = TONE[tone];
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-[11px] font-semibold leading-4 ${mono ? 'font-code' : ''}`}
      style={{ color: c, background: `color-mix(in srgb, ${c} 13%, transparent)`, border: `1px solid color-mix(in srgb, ${c} 28%, transparent)` }}
    >
      {children}
    </span>
  );
}

const statusTone = (code: any): Tone => {
  const n = Number(code);
  if (!Number.isFinite(n) || n <= 0) return 'neutral';
  if (n >= 500) return 'red';
  if (n >= 400) return 'amber';
  if (n >= 300) return 'blue';
  return 'green';
};

const methodTone = (m: string): Tone => {
  switch ((m || '').toUpperCase()) {
    case 'GET': return 'blue';
    case 'POST': return 'green';
    case 'PUT': case 'PATCH': return 'amber';
    case 'DELETE': return 'red';
    default: return 'neutral';
  }
};

function relTime(v: any): string {
  if (v === undefined || v === null || v === '') return '-';
  let ms: number;
  if (typeof v === 'number') ms = v < 1e12 ? v * 1000 : v;
  else { ms = Date.parse(String(v)); if (Number.isNaN(ms)) return '-'; }
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 5) return 'just now';
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

const fmtBytes = (n: number | null) => (n === null ? '-' : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const fmtMs = (n: number | null) => (n === null ? '-' : n >= 1000 ? `${(n / 1000).toFixed(2)} s` : `${Math.round(n)} ms`);
const num = (...vals: any[]): number | null => {
  for (const v of vals) { const n = typeof v === 'string' ? parseFloat(v) : v; if (typeof n === 'number' && Number.isFinite(n)) return n; }
  return null;
};

const pretty = (v: any): string => {
  if (v === undefined || v === null) return '';
  if (typeof v === 'string') {
    try { return JSON.stringify(JSON.parse(v), null, 2); } catch { return v; }
  }
  try { return JSON.stringify(v, null, 2); } catch { return String(v); }
};

/** Normalise a repeater response (history entry or mutation result) into display fields. */
function normaliseResponse(entry: any) {
  if (!entry || typeof entry !== 'object') return null;
  const r = entry.response && typeof entry.response === 'object' ? entry.response : entry;
  const body = r.body ?? r.text ?? r.response_body ?? r.content ?? r.data;
  const hdrs = r.headers ?? r.response_headers ?? entry.headers;
  const hasBody = body !== undefined && body !== null;
  const rawBody = hasBody ? (typeof body === 'string' ? body : JSON.stringify(body)) : '';
  return {
    method: entry.method ?? r.method ?? '',
    url: entry.url ?? r.url ?? '',
    status: num(entry.status_code, r.status_code, r.status),
    time: num(r.elapsed_ms, r.duration_ms, r.response_time_ms, r.response_time, r.elapsed, entry.elapsed_ms, entry.duration_ms),
    size: num(r.size, r.content_length, r.length) ?? (hasBody ? rawBody.length : null),
    headers: hdrs && typeof hdrs === 'object' ? (hdrs as Record<string, any>) : {},
    prettyBody: hasBody ? pretty(body) : pretty(r),
    rawBody: hasBody ? rawBody : (() => { try { return JSON.stringify(r); } catch { return ''; } })(),
    when: entry.timestamp ?? entry.created_at ?? entry.sent_at ?? r.timestamp,
  };
}

function EmptyState({ icon: Icon, title, hint, tone }: { icon: any; title: string; hint?: string; tone?: Tone }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
      <span className="flex h-10 w-10 items-center justify-center rounded-full border border-veil/10 bg-veil/5" style={tone ? { color: TONE[tone] } : undefined}>
        <Icon className="h-5 w-5 text-text-secondary" style={tone ? { color: TONE[tone] } : undefined} />
      </span>
      <p className="text-sm font-medium text-text-primary">{title}</p>
      {hint && <p className="max-w-sm text-xs text-text-secondary">{hint}</p>}
    </div>
  );
}

function SubTabs<T extends string>({ tabs, value, onChange, label }: { tabs: { id: T; label: string; count?: number }[]; value: T; onChange: (v: T) => void; label: string }) {
  return (
    <div role="tablist" aria-label={label} className="flex items-center gap-0.5 border-b border-veil/10">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={value === t.id}
          onClick={() => onChange(t.id)}
          className={`-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            value === t.id ? 'border-accent text-text-primary' : 'border-transparent text-text-secondary hover:text-text-primary'
          }`}
        >
          {t.label}
          {t.count !== undefined && <span className="rounded bg-veil/10 px-1 text-[10px] text-text-secondary">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      aria-label="Copy to clipboard"
      className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-text-secondary hover:bg-veil/10 hover:text-text-primary"
      onClick={() => {
        try { navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1200); } catch { /* ignore */ }
      }}
    >
      {done ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      {done ? 'Copied' : 'Copy'}
    </button>
  );
}

const codeArea = 'w-full resize-y font-code text-[12.5px] leading-5';

/* ---------- Response viewer ---------- */

function ResponseViewer({ entry, pending, error }: { entry: any; pending?: boolean; error?: string | null }) {
  const [tab, setTab] = useState<'pretty' | 'raw' | 'headers'>('pretty');
  const r = useMemo(() => normaliseResponse(entry), [entry]);
  const headerEntries = r ? Object.entries(r.headers) : [];

  return (
    <Panel
      title="Response"
      icon={Activity}
      bodyClassName="!p-0"
      aside={
        r && (
          <div className="flex flex-wrap items-center justify-end gap-2">
            <Chip tone={statusTone(r.status)} mono>{r.status ?? 'N/A'}</Chip>
            <span className="font-code text-[11px] text-text-secondary">{fmtMs(r.time)}</span>
            <span className="font-code text-[11px] text-text-secondary">{fmtBytes(r.size)}</span>
          </div>
        )
      }
    >
      {pending ? (
        <div className="flex flex-col items-center gap-3 py-14"><LoadingSpinner /><p className="text-xs text-text-secondary">Sending request...</p></div>
      ) : error ? (
        <EmptyState icon={AlertTriangle} tone="red" title="Request failed" hint={error} />
      ) : !r ? (
        <EmptyState icon={Inbox} title="No response yet" hint="Send a request to inspect the status, headers and body here." />
      ) : (
        <>
          {(r.url || r.method) && (
            <div className="flex items-center gap-2 border-b border-veil/10 px-4 py-2">
              {r.method && <Chip tone={methodTone(r.method)} mono>{r.method}</Chip>}
              <span className="min-w-0 truncate font-code text-xs text-text-secondary" title={r.url}>{r.url}</span>
            </div>
          )}
          <div className="px-2">
            <SubTabs
              label="Response view"
              value={tab}
              onChange={setTab}
              tabs={[{ id: 'pretty', label: 'Pretty' }, { id: 'raw', label: 'Raw' }, { id: 'headers', label: 'Headers', count: headerEntries.length }]}
            />
          </div>
          <div className="p-4">
            {tab === 'headers' ? (
              headerEntries.length ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <tbody>
                      {headerEntries.map(([k, v]) => (
                        <tr key={k}>
                          <td className="w-1/3 whitespace-nowrap font-code font-semibold text-text-secondary">{k}</td>
                          <td className="break-all font-code text-text-primary">{String(v)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : <p className="py-6 text-center text-xs text-text-secondary">No response headers recorded.</p>
            ) : (
              <div className="relative">
                <div className="mb-2 flex justify-end"><CopyButton text={tab === 'pretty' ? r.prettyBody : r.rawBody} /></div>
                <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap break-all font-code text-[12px] leading-5">{(tab === 'pretty' ? r.prettyBody : r.rawBody) || '(empty body)'}</pre>
              </div>
            )}
          </div>
        </>
      )}
    </Panel>
  );
}

/* ---------- Intruder results ---------- */

type SortKey = 'payload' | 'status' | 'length' | 'time';

function normaliseIntruder(row: any, i: number) {
  const r = row && typeof row === 'object' ? row : { payload: row };
  const combo = r.payload_combination && typeof r.payload_combination === 'object' ? Object.values(r.payload_combination).join(' | ') : undefined;
  const payload = r.payload ?? r.value ?? r.input ?? r.payload_value ?? combo ?? '';
  return {
    i,
    raw: row,
    payload: typeof payload === 'string' ? payload : JSON.stringify(payload),
    status: num(r.status_code, r.status, r.http_status),
    length: num(r.length, r.content_length, r.response_length, r.size, typeof r.body === 'string' ? r.body.length : undefined),
    time: num(r.time_ms, r.elapsed_ms, r.duration_ms, r.response_time_ms, typeof r.response_time === 'number' ? r.response_time * 1000 : undefined, r.elapsed, r.time),
  };
}

function IntruderResults({ rows, running }: { rows: any[] | undefined; running: boolean }) {
  const [sortKey, setSortKey] = useState<SortKey>('status');
  const [asc, setAsc] = useState(false);
  const [open, setOpen] = useState<number | null>(null);

  const data = useMemo(() => (Array.isArray(rows) ? rows.map(normaliseIntruder) : []), [rows]);
  const stats = useMemo(() => {
    const counts = new Map<number | null, number>();
    data.forEach((d) => counts.set(d.status, (counts.get(d.status) ?? 0) + 1));
    const modal = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
    const lens = data.map((d) => d.length).filter((x): x is number => x !== null).sort((a, b) => a - b);
    const med = lens.length ? lens[Math.floor(lens.length / 2)] : null;
    const times = data.map((d) => d.time).filter((x): x is number => x !== null);
    const avg = times.length ? times.reduce((a, b) => a + b, 0) / times.length : null;
    const isAnomaly = (d: (typeof data)[number]) => {
      const reasons: string[] = [];
      if (counts.size > 1 && d.status !== modal) reasons.push('status differs from baseline');
      if (med && d.length !== null && Math.abs(d.length - med) / Math.max(med, 1) > 0.15) reasons.push('length deviates from median');
      return reasons;
    };
    return { counts, modal, med, avg, isAnomaly };
  }, [data]);

  const sorted = useMemo(() => {
    const out = [...data];
    out.sort((a, b) => {
      const av: any = a[sortKey]; const bv: any = b[sortKey];
      if (av === null && bv === null) return 0;
      if (av === null) return 1;
      if (bv === null) return -1;
      const c = typeof av === 'string' ? av.localeCompare(bv) : av - bv;
      return asc ? c : -c;
    });
    return out;
  }, [data, sortKey, asc]);

  const anomalies = data.filter((d) => stats.isAnomaly(d).length > 0).length;

  const th = (key: SortKey, label: string, align = 'left') => (
    <th
      aria-sort={sortKey === key ? (asc ? 'ascending' : 'descending') : 'none'}
      className={align === 'right' ? 'text-right' : ''}
    >
      <button
        type="button"
        onClick={() => { if (sortKey === key) setAsc(!asc); else { setSortKey(key); setAsc(false); } }}
        className={`inline-flex items-center gap-1 uppercase tracking-wide hover:text-text-primary ${sortKey === key ? 'text-text-primary' : ''}`}
      >
        {label}
        {sortKey === key && (asc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
      </button>
    </th>
  );

  return (
    <Panel
      title="Results"
      icon={ListChecks}
      bodyClassName="!p-0"
      aside={data.length > 0 && <span className="text-xs text-text-secondary">{data.length} requests</span>}
    >
      {data.length === 0 ? (
        running ? (
          <div className="flex flex-col items-center gap-3 py-14"><LoadingSpinner /><p className="text-xs text-text-secondary">Attack in progress...</p></div>
        ) : (
          <EmptyState icon={Inbox} title="No results yet" hint="Start an attack to see payloads, status codes, response lengths and timings ranked here." />
        )
      ) : (
        <>
          <div className="grid grid-cols-2 gap-2 border-b border-veil/10 p-3 sm:grid-cols-4">
            <div><div className="text-[11px] uppercase tracking-wide text-text-secondary">Requests</div><div className="font-code text-lg text-text-primary">{data.length}</div></div>
            <div><div className="text-[11px] uppercase tracking-wide text-text-secondary">Anomalies</div><div className="font-code text-lg" style={{ color: anomalies ? 'var(--amber)' : undefined }}>{anomalies}</div></div>
            <div><div className="text-[11px] uppercase tracking-wide text-text-secondary">Median length</div><div className="font-code text-lg text-text-primary">{stats.med === null ? '-' : stats.med}</div></div>
            <div><div className="text-[11px] uppercase tracking-wide text-text-secondary">Avg time</div><div className="font-code text-lg text-text-primary">{fmtMs(stats.avg)}</div></div>
          </div>
          <div className="max-h-[460px] overflow-auto">
            <table className="w-full text-sm [&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4">
              <thead>
                <tr>
                  <th className="w-8">#</th>
                  {th('payload', 'Payload')}
                  {th('status', 'Status')}
                  {th('length', 'Length', 'right')}
                  {th('time', 'Time', 'right')}
                </tr>
              </thead>
              <tbody>
                {sorted.map((d) => {
                  const reasons = stats.isAnomaly(d);
                  const flagged = reasons.length > 0;
                  const isOpen = open === d.i;
                  return (
                    <Fragment key={d.i}>
                      <tr
                        onClick={() => setOpen(isOpen ? null : d.i)}
                        className="cursor-pointer"
                        style={flagged ? { background: 'color-mix(in srgb, var(--amber) 9%, transparent)', boxShadow: 'inset 2px 0 0 var(--amber)' } : undefined}
                        title={flagged ? reasons.join('; ') : undefined}
                      >
                        <td className="text-text-secondary"><ChevronRight className={`h-3.5 w-3.5 transition-transform ${isOpen ? 'rotate-90' : ''}`} /></td>
                        <td className="max-w-[280px] truncate font-code text-xs text-text-primary">{d.payload || '-'}</td>
                        <td>{d.status === null ? <span className="text-text-secondary">-</span> : <Chip tone={statusTone(d.status)} mono>{d.status}</Chip>}</td>
                        <td className="text-right font-code text-xs">{d.length ?? '-'}</td>
                        <td className="text-right font-code text-xs">{fmtMs(d.time)}</td>
                      </tr>
                      {isOpen && (
                        <tr>
                          <td />
                          <td colSpan={4}>
                            {flagged && <p className="mb-2 text-xs" style={{ color: 'var(--amber)' }}>Anomaly: {reasons.join('; ')}</p>}
                            <pre className="max-h-56 overflow-auto font-code text-[12px]">{pretty(d.raw)}</pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </Panel>
  );
}

/* ---------- Intruder payload sets ---------- */

/** Section sign: delimits a payload position in the request template. */
const MARK = '§';

interface PayloadSetRef { id: number; name: string; count: number; encoding: string | null }
const PS_KEY = 'tools.intruder.payloadSets';

function loadPayloadSets(): PayloadSetRef[] {
  try {
    const raw = typeof window !== 'undefined' ? window.localStorage.getItem(PS_KEY) : null;
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((p) => p && typeof p.id === 'number') : [];
  } catch {
    return [];
  }
}

function savePayloadSets(sets: PayloadSetRef[]) {
  try {
    window.localStorage.setItem(PS_KEY, JSON.stringify(sets));
  } catch {
    /* storage unavailable: list stays in memory for this page view */
  }
}

/* ---------- Page ---------- */

export default function ToolsPage() {
  const [activeTab, setActiveTab] = useState<'intruder' | 'repeater' | 'proxy'>('intruder');
  const [intruderResults, setIntruderResults] = useState<any[]>([]);
  const [activeAttackId, setActiveAttackId] = useState<string | null>(null);
  const [reqTab, setReqTab] = useState<'headers' | 'body'>('headers');
  const [selectedHistory, setSelectedHistory] = useState<number | null>(null);
  const [repeaterError, setRepeaterError] = useState<string | null>(null);
  const [openProxy, setOpenProxy] = useState<string | null>(null);

  // Intruder request template + payload sets
  const [template, setTemplate] = useState(`GET https://target.example/search?q=${MARK}q${MARK} HTTP/1.1\nAccept: */*`);
  const [attackType, setAttackType] = useState<'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'>('sniper');
  const [threads, setThreads] = useState('3');
  const [grep, setGrep] = useState('');
  const [setByPos, setSetByPos] = useState<Record<string, string>>({});
  const [payloadSets, setPayloadSets] = useState<PayloadSetRef[]>([]);
  useEffect(() => setPayloadSets(loadPayloadSets()), []);
  const [psOpen, setPsOpen] = useState(false);
  const [psName, setPsName] = useState('');
  const [psText, setPsText] = useState('');
  const [psEnc, setPsEnc] = useState('');
  const [baseline, setBaseline] = useState('');

  const positions = useMemo(() => {
    const out: string[] = [];
    const re = new RegExp(`${MARK}([^${MARK}\\s]+)${MARK}`, 'g');
    let m: RegExpExecArray | null;
    while ((m = re.exec(template))) if (!out.includes(m[1])) out.push(m[1]);
    return out;
  }, [template]);

  const repeaterForm = useForm({
    defaultValues: {
      method: 'GET',
      url: '',
      headers: '{}',
      body: '',
    },
  });

  // Poll for intruder attack status
  const { data: attackStatus } = useQuery({
    queryKey: ['intruder-attack-status', activeAttackId],
    queryFn: () => activeAttackId ? toolsApi.getIntruderAttackStatus(activeAttackId) : null,
    enabled: !!activeAttackId,
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'running' ? 2000 : false;
    },
  });

  // Get intruder results when completed
  const { data: intruderData } = useQuery({
    queryKey: ['intruder-results', activeAttackId],
    queryFn: () => activeAttackId ? toolsApi.getIntruderResults(activeAttackId) : null,
    enabled: !!activeAttackId && attackStatus?.status === 'completed',
  });

  // Get repeater history
  const { data: repeaterHistory } = useQuery({
    queryKey: ['repeater-history'],
    queryFn: () => toolsApi.getRepeaterHistory(),
    refetchInterval: 5000,
  });

  // Proxy status + captured traffic
  const { data: proxyStatus } = useQuery({
    queryKey: ['proxy-status'],
    queryFn: () => toolsApi.getProxyStatus(),
    refetchInterval: activeTab === 'proxy' ? 3000 : false,
  });

  const { data: proxyCaptured } = useQuery({
    queryKey: ['proxy-captured'],
    queryFn: () => toolsApi.getProxyCaptured({ limit: 100 }),
    enabled: activeTab === 'proxy' && !!proxyStatus?.running,
    refetchInterval: activeTab === 'proxy' && proxyStatus?.running ? 3000 : false,
  });

  const intruderMutation = useMutation({
    mutationFn: (data: any) => toolsApi.startIntruderAttack(data),
    onSuccess: (result) => {
      setActiveAttackId(result.attack_id);
    },
  });

  const repeaterMutation = useMutation({
    mutationFn: (data: any) => toolsApi.sendRepeaterRequest(data),
    onSuccess: () => {
      repeaterForm.reset();
      setSelectedHistory(null);
    },
  });

  const startProxyMutation = useMutation({
    mutationFn: () => toolsApi.startProxy(),
  });

  const stopProxyMutation = useMutation({
    mutationFn: () => toolsApi.stopProxy(),
  });

  const clearProxyMutation = useMutation({
    mutationFn: () => toolsApi.clearProxyCaptured(),
  });

  const createSetMutation = useMutation({
    mutationFn: () => {
      const payloads = psText.split('\n').map((l) => l.replace(/\r$/, '')).filter((l) => l.length > 0);
      return toolsApi
        .createPayloadSet({ name: psName.trim(), payloads, encoding: psEnc || null })
        .then((r) => ({ r, payloads }));
    },
    onSuccess: ({ r, payloads }) => {
      const next = [...payloadSets, { id: r.payload_set_id, name: r.name, count: payloads.length, encoding: psEnc || null }];
      setPayloadSets(next);
      savePayloadSets(next);
      setPsOpen(false);
      setPsName('');
      setPsText('');
      setPsEnc('');
    },
  });

  const forgetSet = (id: number) => {
    const next = payloadSets.filter((p) => p.id !== id);
    setPayloadSets(next);
    savePayloadSets(next);
  };

  const compareQuery = useQuery({
    queryKey: ['intruder-compare', activeAttackId, baseline],
    queryFn: () => toolsApi.compareIntruderAttack(activeAttackId as string, Number(baseline)),
    enabled: !!activeAttackId && baseline !== '' && Number.isInteger(Number(baseline)) && attackStatus?.status === 'completed',
  });

  const missingSets = positions.filter((p) => setByPos[p] === undefined || setByPos[p] === '');
  const canStart = positions.length > 0 && missingSets.length === 0 && /^[A-Za-z]+\s+\S+\s+\S+/.test(template.trim());

  const handleIntruderAttack = async () => {
    try {
      await intruderMutation.mutateAsync({
        request_template: template,
        payload_positions: positions.map((p) => ({ position: p, payload_set_index: Number(setByPos[p]) })),
        position_type: attackType,
        threads: Math.min(50, Math.max(1, Number(threads) || 1)),
        grep_rules: grep.split(',').map((g) => g.trim()).filter(Boolean),
      });
    } catch (error) {
      console.error('Intruder attack failed:', error);
    }
  };

  const [saveMsg, setSaveMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const saveRepeaterMutation = useMutation({
    mutationFn: (data: { method: string; url: string; headers: Record<string, string>; body?: string }) =>
      toolsApi.saveRepeaterRequest(data, `${data.method} ${data.url}`.slice(0, 120)),
  });
  const handleRepeaterSave = async () => {
    setSaveMsg(null);
    const v = repeaterForm.getValues();
    if (!v.url.trim()) {
      setSaveMsg({ ok: false, text: 'Enter a URL first.' });
      return;
    }
    try {
      const headers = JSON.parse(v.headers || '{}');
      const r = await saveRepeaterMutation.mutateAsync({ method: v.method, url: v.url.trim(), headers, body: v.body || undefined });
      setSaveMsg({ ok: true, text: r?.message || 'Request saved.' });
    } catch (error) {
      setSaveMsg({ ok: false, text: error instanceof SyntaxError ? 'Headers must be valid JSON.' : (error as any)?.message || 'Could not save.' });
    }
  };

  const handleRepeaterSend = async (data: any) => {
    setRepeaterError(null);
    try {
      await repeaterMutation.mutateAsync({
        method: data.method,
        url: data.url,
        headers: JSON.parse(data.headers || '{}'),
        body: data.body || undefined,
      });
    } catch (error) {
      console.error('Repeater request failed:', error);
      setRepeaterError(error instanceof SyntaxError ? 'Headers must be valid JSON.' : ((error as any)?.message || 'Request failed'));
    }
  };

  const attackRunning = !!activeAttackId && attackStatus?.status === 'running';
  const history: any[] = Array.isArray(repeaterHistory) ? repeaterHistory : [];
  const shownResponse = selectedHistory !== null ? history[selectedHistory] : repeaterMutation.data ?? history[0];
  const captured = proxyCaptured?.captured ?? [];

  const tabs = [
    { id: 'intruder' as const, label: 'Intruder', icon: Zap },
    { id: 'repeater' as const, label: 'Repeater', icon: Repeat },
    { id: 'proxy' as const, label: 'Proxy', icon: Radio },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Security Tools']}
        title="Security Tools"
        icon={Wrench}
        subtitle="Advanced testing and analysis tools"
      />
      <ListInsights rows={intruderData} label="security tools" />

      {/* Tool tabs */}
      <div role="tablist" aria-label="Security tools" className="flex items-center gap-1 overflow-x-auto border-b border-veil/10">
        {tabs.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={activeTab === id}
            onClick={() => setActiveTab(id)}
            className={`-mb-px flex shrink-0 items-center gap-2 whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium transition-colors ${
              activeTab === id ? 'border-accent text-text-primary' : 'border-transparent text-text-secondary hover:text-text-primary'
            }`}
          >
            <Icon className="h-4 w-4" />
            {label}
            {id === 'proxy' && proxyStatus?.running && <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--green)' }} aria-label="running" />}
          </button>
        ))}
      </div>

      {/* Intruder */}
      {activeTab === 'intruder' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
          <div className="flex flex-col gap-4">
            <Panel
              title="Payload sets"
              icon={Layers}
              subtitle="Lists of values the attack substitutes into the request"
              aside={
                <button type="button" onClick={() => setPsOpen(true)} className="tz-btn">
                  <Plus /> New set
                </button>
              }
              bodyClassName="!p-0"
            >
              {payloadSets.length === 0 ? (
                <EmptyState icon={Layers} title="No payload sets yet" hint="Create a set, then pick it for each position in the request below." />
              ) : (
                <ul className="divide-y divide-veil/10">
                  {payloadSets.map((p) => (
                    <li key={p.id} className="flex items-center gap-3 px-4 py-2.5">
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-sm text-text-primary">{p.name}</div>
                        <div className="text-xs text-text-secondary">
                          <span className="font-code">#{p.id}</span> · {p.count} payload{p.count === 1 ? '' : 's'}
                          {p.encoding ? ` · ${p.encoding}` : ''}
                        </div>
                      </div>
                      <button type="button" className="tz-icon-btn" onClick={() => forgetSet(p.id)} aria-label={`Remove ${p.name} from this list`} title="Remove from this list (the server keeps the set until it restarts)">
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
              <p className="border-t border-veil/10 px-4 py-2.5 text-[11.5px] text-text-secondary">
                The server holds payload sets in memory and has no list or delete endpoint, so this list shows the sets created from this browser.
              </p>
            </Panel>

            <Panel title="Intruder Attack" icon={Zap} subtitle="Fuzz a request, substituting payloads at marked positions">
              <form onSubmit={(e) => { e.preventDefault(); if (canStart) handleIntruderAttack(); }} className="space-y-4">
                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <label htmlFor="intruder-template" className="block text-xs font-medium text-text-secondary">Request template</label>
                    <button type="button" className="tz-btn" style={{ height: 24, fontSize: 11.5 }} onClick={() => setTemplate((t) => `${t}${MARK}param${positions.length + 1}${MARK}`)}>
                      Add position
                    </button>
                  </div>
                  <textarea
                    id="intruder-template"
                    value={template}
                    onChange={(e) => setTemplate(e.target.value)}
                    rows={6}
                    spellCheck={false}
                    placeholder={`GET https://your-target.example/api?id=${MARK}id${MARK} HTTP/1.1`}
                    className="w-full font-code text-xs"
                  />
                  <p className="mt-1 text-[11.5px] text-text-secondary">
                    Wrap each position in section signs, e.g. <span className="font-code">{MARK}name{MARK}</span>. Use a full URL on the request line. Authorized targets only.
                  </p>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="intruder-type" className="mb-1.5 block text-xs font-medium text-text-secondary">Attack type</label>
                    <select id="intruder-type" value={attackType} onChange={(e) => setAttackType(e.target.value as typeof attackType)} className="w-full text-sm">
                      <option value="sniper">Sniper</option>
                      <option value="battering_ram">Battering ram</option>
                      <option value="pitchfork">Pitchfork</option>
                      <option value="cluster_bomb">Cluster bomb</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="intruder-threads" className="mb-1.5 block text-xs font-medium text-text-secondary">Threads (1-50)</label>
                    <input id="intruder-threads" type="number" min={1} max={50} value={threads} onChange={(e) => setThreads(e.target.value)} className="w-full text-sm" />
                  </div>
                </div>
                <div>
                  <div className="mb-1.5 text-xs font-medium text-text-secondary">Payload set per position</div>
                  {positions.length === 0 ? (
                    <p className="text-xs text-text-secondary">No positions found. Add one with section signs in the template.</p>
                  ) : (
                    <div className="space-y-2">
                      {positions.map((pos) => (
                        <div key={pos} className="flex items-center gap-3">
                          <span className="w-28 shrink-0 truncate font-code text-xs text-text-primary" title={pos}>{pos}</span>
                          <select
                            aria-label={`Payload set for ${pos}`}
                            value={setByPos[pos] ?? ''}
                            onChange={(e) => setSetByPos((s) => ({ ...s, [pos]: e.target.value }))}
                            className="min-w-0 flex-1 text-sm"
                          >
                            <option value="">{payloadSets.length ? 'Choose a set' : 'Create a payload set first'}</option>
                            {payloadSets.map((p) => (
                              <option key={p.id} value={String(p.id)}>{p.name} ({p.count})</option>
                            ))}
                          </select>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                <div>
                  <label htmlFor="intruder-grep" className="mb-1.5 block text-xs font-medium text-text-secondary">Flag responses containing (comma separated, optional)</label>
                  <input id="intruder-grep" type="text" value={grep} onChange={(e) => setGrep(e.target.value)} placeholder="error, admin, token" className="w-full text-sm" />
                </div>
                <NeonButton type="submit" isLoading={intruderMutation.isPending} disabled={attackRunning || !canStart}>
                  <Play className="mr-2 h-4 w-4" />
                  {attackRunning ? 'Attack Running...' : 'Start Attack'}
                </NeonButton>
                {intruderMutation.isError && (
                  <p className="text-xs" style={{ color: 'var(--red)' }}>{(intruderMutation.error as any)?.message || 'Attack failed to start'}</p>
                )}
              </form>
            </Panel>

            {activeAttackId && attackStatus && (
              <Panel
                title="Attack Status"
                icon={Activity}
                aside={
                  <Chip tone={attackStatus.status === 'completed' ? 'green' : attackStatus.status === 'running' ? 'accent' : 'red'}>
                    {attackStatus.status === 'running' && <span className="h-1.5 w-1.5 animate-pulse rounded-full" style={{ background: 'currentColor' }} />}
                    {attackStatus.status}
                  </Chip>
                }
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-text-secondary">Attack ID</span>
                    <span className="font-code text-text-primary">{activeAttackId}</span>
                  </div>
                  {attackStatus.progress && (
                    <div>
                      <div className="mb-1 flex items-center justify-between text-xs">
                        <span className="text-text-secondary">Progress</span>
                        <span className="font-code text-text-primary">{attackStatus.progress}%</span>
                      </div>
                      <div className="h-1.5 overflow-hidden rounded-full bg-veil/10">
                        <div className="h-full bg-accent transition-all" style={{ width: `${attackStatus.progress}%` }} />
                      </div>
                    </div>
                  )}
                </div>
              </Panel>
            )}
            {activeAttackId && attackStatus?.status === 'completed' && (
              <Panel title="Compare to baseline" icon={GitCompare} subtitle="Diff every response against one request number" bodyClassName="!p-0">
                <div className="flex items-center gap-2 p-4">
                  <label htmlFor="intruder-baseline" className="sr-only">Baseline request number</label>
                  <input id="intruder-baseline" type="number" min={0} value={baseline} onChange={(e) => setBaseline(e.target.value)} placeholder="Baseline request #" className="min-w-0 flex-1 font-code text-sm" />
                </div>
                {baseline === '' ? (
                  <p className="px-4 pb-4 text-xs text-text-secondary">Request numbers are in each result row (open a row to see it).</p>
                ) : compareQuery.isLoading ? (
                  <div className="flex justify-center pb-6"><LoadingSpinner /></div>
                ) : compareQuery.isError ? (
                  <p className="px-4 pb-4 text-xs" style={{ color: 'var(--red)' }}>{(compareQuery.error as any)?.message || 'Comparison failed'}</p>
                ) : !compareQuery.data?.comparisons ? (
                  <p className="px-4 pb-4 text-xs text-text-secondary">No request with that number in this attack.</p>
                ) : (
                  <div className="max-h-64 overflow-auto">
                    <table className="w-full text-sm [&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4">
                      <thead><tr><th>#</th><th>Status</th><th className="text-right">Length Δ</th><th className="text-right">Time Δ</th><th>Grep</th></tr></thead>
                      <tbody>
                        {compareQuery.data.comparisons.map((c) => (
                          <tr key={c.request_number} style={c.status_code_diff || c.grep_diff ? { background: 'color-mix(in srgb, var(--amber) 9%, transparent)' } : undefined}>
                            <td className="font-code text-xs">{c.request_number}</td>
                            <td>{c.status_code_diff ? <Chip tone="amber">differs</Chip> : <span className="text-xs text-text-secondary">same</span>}</td>
                            <td className="text-right font-code text-xs">{c.length_diff}</td>
                            <td className="text-right font-code text-xs">{fmtMs(c.time_diff * 1000)}</td>
                            <td>{c.grep_diff ? <Chip tone="amber">differs</Chip> : <span className="text-xs text-text-secondary">same</span>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Panel>
            )}
          </div>

          <IntruderResults rows={intruderData ?? undefined} running={attackRunning} />
        </div>
      )}

      {/* Repeater */}
      {activeTab === 'repeater' && (
        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
            <Panel title="Request Builder" icon={Repeat} bodyClassName="!p-0">
              <form onSubmit={repeaterForm.handleSubmit(handleRepeaterSend)}>
                <div className="flex flex-wrap items-center gap-2 p-4 pb-3 sm:flex-nowrap">
                  <select
                    aria-label="Method"
                    {...repeaterForm.register('method')}
                    className="w-[96px] shrink-0 font-code text-sm font-semibold"
                  >
                    <option>GET</option>
                    <option>POST</option>
                    <option>PUT</option>
                    <option>DELETE</option>
                    <option>PATCH</option>
                  </select>
                  <input
                    aria-label="URL"
                    {...repeaterForm.register('url')}
                    type="url"
                    placeholder="https://your-target.example/api/endpoint (authorized)"
                    className="min-w-0 flex-1 font-code text-sm"
                  />
                </div>
                <div className="px-2">
                  <SubTabs
                    label="Request editor"
                    value={reqTab}
                    onChange={setReqTab}
                    tabs={[{ id: 'headers', label: 'Headers (JSON)' }, { id: 'body', label: 'Body' }]}
                  />
                </div>
                <div className="p-4 pt-3">
                  <textarea
                    {...repeaterForm.register('headers')}
                    rows={9}
                    spellCheck={false}
                    hidden={reqTab !== 'headers'}
                    className={codeArea}
                    placeholder='{"Content-Type": "application/json"}'
                  />
                  <textarea
                    {...repeaterForm.register('body')}
                    rows={9}
                    spellCheck={false}
                    hidden={reqTab !== 'body'}
                    className={codeArea}
                    placeholder="Request body..."
                  />
                  {repeaterError && (
                    <p className="mt-2 flex items-center gap-1.5 text-xs" style={{ color: 'var(--red)' }}><AlertTriangle className="h-3.5 w-3.5" />{repeaterError}</p>
                  )}
                  <div className="mt-3 flex items-center justify-end gap-3">
                    {saveMsg && <span role="status" className="mr-auto text-xs" style={{ color: saveMsg.ok ? 'var(--green)' : 'var(--red)' }}>{saveMsg.text}</span>}
                    <button type="button" className="tz-btn" onClick={handleRepeaterSave} disabled={saveRepeaterMutation.isPending}>
                      <Save /> {saveRepeaterMutation.isPending ? 'Saving...' : 'Save'}
                    </button>
                    <NeonButton type="submit" isLoading={repeaterMutation.isPending}>
                      <Play className="mr-2 h-4 w-4" />
                      Send Request
                    </NeonButton>
                  </div>
                </div>
              </form>
            </Panel>

            <ResponseViewer entry={shownResponse} pending={repeaterMutation.isPending} error={repeaterError && !(repeaterError.startsWith('Headers')) ? repeaterError : null} />
          </div>

          <Panel
            title="Response History"
            icon={History}
            bodyClassName="!p-0"
            aside={<span className="text-xs text-text-secondary">{history.length} requests</span>}
          >
            {history.length === 0 ? (
              <EmptyState icon={Inbox} title="No requests sent yet" hint="Requests you send from the builder are logged here." />
            ) : (
              <div className="max-h-80 overflow-auto">
                <table className="w-full text-sm [&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4">
                  <thead>
                    <tr><th>Method</th><th>Status</th><th>URL</th><th className="text-right">Time</th><th className="text-right">When</th></tr>
                  </thead>
                  <tbody>
                    {history.map((h: any, index: number) => {
                      const n = normaliseResponse(h);
                      const active = selectedHistory === index;
                      return (
                        <tr
                          key={index}
                          onClick={() => setSelectedHistory(index)}
                          className="cursor-pointer"
                          style={active ? { background: 'color-mix(in srgb, var(--accent) 9%, transparent)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}
                        >
                          <td><Chip tone={methodTone(h.method || 'GET')} mono>{h.method || 'GET'}</Chip></td>
                          <td><Chip tone={statusTone(n?.status)} mono>{n?.status ?? 'N/A'}</Chip></td>
                          <td className="max-w-[320px] truncate font-code text-xs" title={h.url}>{h.url}</td>
                          <td className="text-right font-code text-xs">{fmtMs(n?.time ?? null)}</td>
                          <td className="whitespace-nowrap text-right text-xs text-text-secondary">{relTime(n?.when)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* Proxy */}
      {activeTab === 'proxy' && (
        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
            <Panel
              title="Passive MITM Proxy"
              icon={Radio}
              aside={
                <Chip tone={proxyStatus?.running ? 'green' : 'neutral'}>
                  <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'currentColor' }} />
                  {proxyStatus?.running ? 'running' : 'stopped'}
                </Chip>
              }
            >
              <p className="mb-4 text-sm text-text-secondary">
                Point a browser (or any HTTP client) at the listen address below to passively capture
                its traffic - the proxy never generates requests of its own. TLS interception requires
                trusting the generated CA certificate.
              </p>
              <div className="flex gap-2">
                <NeonButton
                  onClick={() => startProxyMutation.mutate()}
                  isLoading={startProxyMutation.isPending}
                  disabled={!!proxyStatus?.running}
                >
                  <Play className="mr-2 h-4 w-4" />
                  Start
                </NeonButton>
                <NeonButton
                  variant="secondary"
                  onClick={() => stopProxyMutation.mutate()}
                  isLoading={stopProxyMutation.isPending}
                  disabled={!proxyStatus?.running}
                >
                  <Square className="mr-2 h-4 w-4" />
                  Stop
                </NeonButton>
              </div>
              {(startProxyMutation.isError || stopProxyMutation.isError) && (
                <p className="mt-3 text-xs" style={{ color: 'var(--red)' }}>{((startProxyMutation.error || stopProxyMutation.error) as any)?.message || 'Proxy action failed'}</p>
              )}

              {proxyStatus?.running && (
                <dl className="mt-4 divide-y divide-veil/10 rounded border border-veil/10 text-sm">
                  <div className="flex items-center justify-between px-3 py-2">
                    <dt className="text-text-secondary">Listen address</dt>
                    <dd className="font-code text-text-primary">{proxyStatus.listen_host}:{proxyStatus.listen_port}</dd>
                  </div>
                  <div className="flex items-center justify-between px-3 py-2">
                    <dt className="text-text-secondary">Captured requests</dt>
                    <dd className="font-code text-text-primary">{proxyStatus.captured_count}</dd>
                  </div>
                  {proxyStatus.ca_cert_path && (
                    <div className="px-3 py-2">
                      <dt className="mb-1 text-text-secondary">CA certificate (trust this on the client)</dt>
                      <dd className="break-all font-code text-xs text-text-primary">{proxyStatus.ca_cert_path}</dd>
                    </div>
                  )}
                </dl>
              )}

              <p className="mt-4 text-xs text-text-secondary">
                To include this captured traffic in a scan's discovery phase, enable "Include passively
                captured proxy traffic" under Advanced when creating a new scan.
              </p>
            </Panel>

            <Panel
              title="Captured Traffic"
              icon={History}
              bodyClassName="!p-0"
              aside={
                <div className="flex items-center gap-3">
                  <span className="text-xs text-text-secondary">{proxyCaptured?.count || 0} shown</span>
                  <button
                    type="button"
                    onClick={() => clearProxyMutation.mutate()}
                    disabled={clearProxyMutation.isPending}
                    className="rounded p-1 text-text-secondary transition-colors hover:bg-veil/10 hover:text-red-400"
                    title="Clear captured traffic"
                    aria-label="Clear captured traffic"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              }
            >
              {captured.length > 0 ? (
                <div className="max-h-[460px] overflow-auto">
                  <table className="w-full text-sm [&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4">
                    <thead>
                      <tr><th className="w-8" /><th>Method</th><th>Status</th><th>URL</th><th className="text-right">When</th></tr>
                    </thead>
                    <tbody>
                      {captured.map((entry) => {
                        const isOpen = openProxy === entry.id;
                        return (
                          <Fragment key={entry.id}>
                            <tr onClick={() => setOpenProxy(isOpen ? null : entry.id)} className="cursor-pointer">
                              <td className="text-text-secondary"><ChevronRight className={`h-3.5 w-3.5 transition-transform ${isOpen ? 'rotate-90' : ''}`} /></td>
                              <td><Chip tone={methodTone(entry.method)} mono>{entry.method}</Chip></td>
                              <td><Chip tone={statusTone(entry.status_code)} mono>{String(entry.status_code)}</Chip></td>
                              <td className="max-w-[300px] truncate font-code text-xs" title={entry.url}>{entry.url}</td>
                              <td className="whitespace-nowrap text-right text-xs text-text-secondary">{relTime(entry.timestamp)}</td>
                            </tr>
                            {isOpen && (
                              <tr>
                                <td />
                                <td colSpan={4}>
                                  <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
                                    {([['Request', entry.request_headers, entry.request_body], ['Response', entry.response_headers, entry.response_body]] as const).map(([label, hd, body]) => (
                                      <div key={label} className="min-w-0">
                                        <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-text-secondary">{label}</div>
                                        <pre className="max-h-48 overflow-auto font-code text-[11.5px]">
                                          {Object.entries(hd || {}).map(([k, v]) => `${k}: ${v}`).join('\n') || '(no headers)'}
                                          {body ? `\n\n${pretty(body)}` : ''}
                                        </pre>
                                      </div>
                                    ))}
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
              ) : proxyStatus?.running ? (
                <EmptyState icon={Clock} title="Waiting for traffic" hint="No traffic captured yet - point a client at the proxy." />
              ) : (
                <EmptyState icon={Radio} title="Proxy is stopped" hint="Start the proxy to capture traffic" />
              )}
            </Panel>
          </div>
        </div>
      )}

      <Drawer
        open={psOpen}
        onClose={() => setPsOpen(false)}
        title="New payload set"
        subtitle="One payload per line"
        footer={
          <>
            <Btn onClick={() => setPsOpen(false)}>Cancel</Btn>
            <Btn
              tone="primary"
              icon={Plus}
              loading={createSetMutation.isPending}
              disabled={!psName.trim() || !psText.trim()}
              onClick={() => createSetMutation.mutate()}
            >
              Create set
            </Btn>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <Field label="Name" required>
            <input type="text" value={psName} onChange={(e) => setPsName(e.target.value)} placeholder="Common usernames" maxLength={80} />
          </Field>
          <Field label="Payloads" required hint={`${psText.split('\n').filter((l) => l.length > 0).length} payload(s)`}>
            <textarea value={psText} onChange={(e) => setPsText(e.target.value)} rows={10} spellCheck={false} placeholder={'admin\nroot\ntest'} className="font-code text-xs" />
          </Field>
          <Field label="Encoding" hint="Stored with the set. The server does not apply it to payloads yet.">
            <select value={psEnc} onChange={(e) => setPsEnc(e.target.value)}>
              <option value="">None</option>
              <option value="URL">URL</option>
              <option value="HTML">HTML</option>
              <option value="Base64">Base64</option>
            </select>
          </Field>
          {createSetMutation.isError && <p className="text-xs" style={{ color: 'var(--red)' }}>{(createSetMutation.error as any)?.message || 'Could not create the set'}</p>}
        </div>
      </Drawer>
    </div>
  );
}
