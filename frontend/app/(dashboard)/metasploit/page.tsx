'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { metasploitApi, MsfStatus, MsfRunResult } from '@/lib/api/metasploit';
import { Crosshair, PlugZap, Play } from 'lucide-react';

export default function MetasploitPage() {
  const [conn, setConn] = useState({ host: '', port: 55553, username: 'msf', password: '', ssl: true });
  const [run, setRun] = useState({ module_type: 'auxiliary', module_name: '', options: '{}', target: '', campaign_id: '' });
  const [status, setStatus] = useState<MsfStatus | null>(null);
  const [result, setResult] = useState<MsfRunResult | null>(null);
  const [busy, setBusy] = useState<'' | 'status' | 'run'>('');
  const [error, setError] = useState<string | null>(null);

  const set = (k: string, v: unknown) => setConn((c) => ({ ...c, [k]: v }));
  const setR = (k: string, v: unknown) => setRun((r) => ({ ...r, [k]: v }));

  const testConn = async () => {
    setBusy('status'); setError(null); setStatus(null);
    try {
      setStatus(await metasploitApi.status(conn));
    } catch (e: any) {
      setError(String(e?.response?.data?.detail || e?.message || e));
    } finally { setBusy(''); }
  };

  const doRun = async () => {
    setBusy('run'); setError(null); setResult(null);
    let options: Record<string, unknown> = {};
    try { options = run.options.trim() ? JSON.parse(run.options) : {}; }
    catch { setError('Options must be valid JSON.'); setBusy(''); return; }
    try {
      setResult(await metasploitApi.run({ ...conn, ...run, options }));
    } catch (e: any) {
      setError(String(e?.response?.data?.detail || e?.message || e));
    } finally { setBusy(''); }
  };

  const field = { display: 'flex', flexDirection: 'column' as const, gap: 4, fontSize: 12.5 };
  const input = { padding: '7px 10px', borderRadius: 6, border: '1px solid var(--hair, #334155)', background: 'transparent', color: 'inherit', fontSize: 13 };

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Operations', 'Metasploit']} title="Metasploit orchestration" icon={Crosshair}
        subtitle="Drive your own msfrpcd against an authorized target" />

      <section className="tz-card">
        <header className="tz-card-head"><div>
          <h2 className="tz-card-title">Your Metasploit RPC (msfrpcd)</h2>
          <p className="tz-card-sub">The platform connects to the Metasploit instance you run — it bundles no exploits. Start it with <code className="tz-mono">msfrpcd -U msf -P &lt;pass&gt;</code>.</p>
        </div></header>
        <div className="tz-card-body" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(160px,1fr))', gap: 12 }}>
          <label style={field}>Host<input style={input} value={conn.host} onChange={(e) => set('host', e.target.value)} placeholder="127.0.0.1" /></label>
          <label style={field}>Port<input style={input} type="number" value={conn.port} onChange={(e) => set('port', Number(e.target.value))} /></label>
          <label style={field}>Username<input style={input} value={conn.username} onChange={(e) => set('username', e.target.value)} /></label>
          <label style={field}>Password<input style={input} type="password" value={conn.password} onChange={(e) => set('password', e.target.value)} /></label>
          <label style={{ ...field, flexDirection: 'row', alignItems: 'center', gap: 8, marginTop: 20 }}>
            <input type="checkbox" checked={conn.ssl} onChange={(e) => set('ssl', e.target.checked)} /> SSL
          </label>
        </div>
        <div className="tz-card-body" style={{ paddingTop: 0 }}>
          <button type="button" className="tz-btn" disabled={!conn.host || !conn.password || busy === 'status'} onClick={testConn}>
            <PlugZap style={{ width: 15, height: 15 }} /> {busy === 'status' ? 'Testing…' : 'Test connection'}
          </button>
          {status && (
            <span style={{ marginLeft: 12, fontSize: 13 }}>
              {status.available ? `✅ Connected — Metasploit ${status.version ?? ''}` : `❌ ${status.reason ?? 'unavailable'}`}
            </span>
          )}
        </div>
      </section>

      <section className="tz-card">
        <header className="tz-card-head"><div>
          <h2 className="tz-card-title">Run a module</h2>
          <p className="tz-card-sub">The target must be an active Authorized Target AND covered by an active campaign (scope, rules of engagement, testing window). Every run is authorization-gated and audited. Operator-driven: one module at a time.</p>
        </div></header>
        <div className="tz-card-body" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(200px,1fr))', gap: 12 }}>
          <label style={field}>Module type
            <select style={input} value={run.module_type} onChange={(e) => setR('module_type', e.target.value)}>
              <option value="auxiliary">auxiliary</option>
              <option value="exploit">exploit</option>
              <option value="post">post</option>
            </select>
          </label>
          <label style={field}>Module name<input style={input} value={run.module_name} onChange={(e) => setR('module_name', e.target.value)} placeholder="scanner/smb/smb_version" /></label>
          <label style={field}>Target (authorized)<input style={input} value={run.target} onChange={(e) => setR('target', e.target.value)} placeholder="an active Authorized Target host/IP" /></label>
          <label style={field}>Campaign ID (active)<input style={input} value={run.campaign_id} onChange={(e) => setR('campaign_id', e.target.value)} placeholder="campaign authorising this exploitation" /></label>
          <label style={{ ...field, gridColumn: '1 / -1' }}>Options (JSON)
            <textarea style={{ ...input, fontFamily: 'monospace', minHeight: 70 }} value={run.options} onChange={(e) => setR('options', e.target.value)} />
          </label>
        </div>
        <div className="tz-card-body" style={{ paddingTop: 0 }}>
          <button type="button" className="tz-btn" data-tone="primary" disabled={!conn.host || !run.module_name || !run.target || !run.campaign_id || busy === 'run'} onClick={doRun}>
            <Play style={{ width: 15, height: 15 }} /> {busy === 'run' ? 'Running…' : 'Run against authorized target'}
          </button>
        </div>
        {error && <div className="tz-card-body" style={{ color: 'var(--red, #f87171)', fontSize: 13 }}>{error}</div>}
        {result && (
          <div className="tz-card-body">
            <div style={{ fontSize: 13, marginBottom: 8 }}>
              {result.ran ? `Ran ${result.module} · sessions: ${result.session_count ?? 0}` : `Did not run: ${result.error || result.reason || 'unknown'}`}
              {result.campaign_id ? ` · campaign: ${result.campaign_id}` : ''}
              {result.engagement ? ` · engagement: ${result.engagement}` : ''}
            </div>
            {result.output && (
              <pre style={{ background: 'rgb(0 0 0 / 0.3)', padding: 12, borderRadius: 8, maxHeight: 360, overflow: 'auto', fontSize: 12, whiteSpace: 'pre-wrap' }}>{result.output}</pre>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
