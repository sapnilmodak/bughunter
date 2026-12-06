'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  binaryAnalysisApi,
  ShellcodeKind,
  type AuthBypassDemoPayload,
} from '@/lib/api/binary-analysis';
import { use, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bug,
  Crosshair,
  KeyRound,
  Pause,
  Play,
  Puzzle,
  ShieldAlert,
  Terminal,
  Wrench,
} from 'lucide-react';
import { useUIStore } from '@/lib/store/uiStore';
import { useAuth } from '@/lib/hooks/useAuth';
import {
  Callout,
  Card,
  CopyButton,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  StripCell,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

/** Click-to-arm confirmation for an offensive/high-impact action. */
function ConfirmAction({
  label,
  armedLabel,
  busyLabel,
  onConfirm,
  busy,
  disabled,
  tone = 'danger',
}: {
  label: string;
  armedLabel: string;
  busyLabel: string;
  onConfirm: () => void;
  busy?: boolean;
  disabled?: boolean;
  tone?: 'danger' | 'primary';
}) {
  const [armed, setArmed] = useState(false);
  if (armed) {
    return (
      <span className="an-row" style={{ gap: 6 }}>
        <span style={{ fontSize: 12.5 }}>{armedLabel}</span>
        <button type="button" className="tz-btn" data-tone={tone} disabled={busy} onClick={onConfirm}>
          {busy ? busyLabel : 'Confirm'}
        </button>
        <button type="button" className="tz-btn" disabled={busy} onClick={() => setArmed(false)}>
          Cancel
        </button>
      </span>
    );
  }
  return (
    <button type="button" className="tz-btn" data-tone={tone} disabled={disabled} onClick={() => setArmed(true)}>
      {label}
    </button>
  );
}

function RopGadgetsPanel({ id }: { id: string }) {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', id, 'rop-gadgets'],
    queryFn: () => binaryAnalysisApi.getROPGadgets(id),
    retry: 1,
  });
  const gadgets = Array.isArray(data) ? data : [];
  return (
    <Card title="ROP gadgets" icon={Puzzle} sub={`${gadgets.length} gadget(s) recovered from executable sections`}>
      {isLoading ? (
        <PanelSkeleton rows={4} title={false} />
      ) : error ? (
        <ErrorBlock title="Could not load ROP gadgets" message={errMsg(error, 'Failed to load gadgets')} onRetry={() => refetch()} />
      ) : gadgets.length === 0 ? (
        <EmptyBlock icon={Puzzle} title="No ROP gadgets found" text="Either the analysis has not completed static disassembly, or no usable gadgets were recovered." />
      ) : (
        <div className="an-table-wrap">
          <table className="tz-table">
            <thead>
              <tr>
                <th>Address</th>
                <th>Instructions</th>
              </tr>
            </thead>
            <tbody>
              {gadgets.slice(0, 200).map((g: any, i: number) => (
                <tr key={i} className="tz-row">
                  <td className="tz-mono">{typeof g.address === 'number' ? `0x${g.address.toString(16)}` : String(g.address ?? '-')}</td>
                  <td className="tz-mono tz-ellipsis" title={Array.isArray(g.instructions) ? g.instructions.join('; ') : String(g.instructions ?? '')}>
                    {Array.isArray(g.instructions) ? g.instructions.join(' ; ') : String(g.instructions ?? '-')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {gadgets.length > 200 && <p className="an-hint">Showing the first 200 of {gadgets.length} gadgets.</p>}
        </div>
      )}
    </Card>
  );
}

function PocPanel({ id }: { id: string }) {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', id, 'poc'],
    queryFn: () => binaryAnalysisApi.getPoc(id),
    retry: 1,
  });
  const poc = data?.poc;
  const pocText = typeof poc === 'string' ? poc : poc ? JSON.stringify(poc, null, 2) : '';
  return (
    <Card title="Latest PoC" icon={Bug} sub="Proof-of-concept for the most recent saved exploit on this analysis">
      {isLoading ? (
        <PanelSkeleton rows={3} title={false} />
      ) : error ? (
        <ErrorBlock title="Could not load PoC" message={errMsg(error, 'No PoC is available yet')} onRetry={() => refetch()} />
      ) : !pocText ? (
        <EmptyBlock icon={Bug} title="No PoC saved yet" text="Generate an exploit from the Exploits tab first." />
      ) : (
        <div className="tz-code">
          <div className="tz-code-head">
            <span className="tz-code-title">
              {data?.exploit_id ? `Exploit ${data.exploit_id.slice(0, 8)}` : 'PoC'}
            </span>
            <CopyButton text={pocText} />
          </div>
          <pre>{pocText}</pre>
        </div>
      )}
    </Card>
  );
}

const FUZZ_STRATEGIES = ['random', 'mutation', 'coverage_guided', 'grammar'];

function FuzzingPanel({ id, canOperate, reason }: { id: string; canOperate: boolean; reason: string | null }) {
  const addToast = useUIStore((s) => s.addToast);
  const qc = useQueryClient();
  const [strategy, setStrategy] = useState(FUZZ_STRATEGIES[0]);
  const [maxIterations, setMaxIterations] = useState('1000');

  const status = useQuery({
    queryKey: ['binary-analysis', id, 'fuzz-status'],
    queryFn: () => binaryAnalysisApi.getFuzzStatus(id),
    retry: 1,
    refetchInterval: (q) => {
      const s = String(q.state.data?.status || '').toLowerCase();
      return s === 'running' ? 2000 : false;
    },
  });

  const invalidate = () => qc.invalidateQueries({ queryKey: ['binary-analysis', id, 'fuzz-status'] });

  const start = useMutation({
    mutationFn: () => {
      const iterations = parseInt(maxIterations, 10);
      return binaryAnalysisApi.startFuzzing(id, {
        strategy,
        max_iterations: Number.isFinite(iterations) && iterations > 0 ? iterations : undefined,
      });
    },
    onSuccess: () => {
      addToast('Fuzzing started', 'success');
      invalidate();
    },
    onError: (e: unknown) => addToast(errMsg(e, 'Could not start fuzzing'), 'error'),
  });
  const pause = useMutation({
    mutationFn: () => binaryAnalysisApi.pauseFuzzing(id),
    onSuccess: () => { addToast('Fuzzing paused', 'success'); invalidate(); },
    onError: (e: unknown) => addToast(errMsg(e, 'Could not pause fuzzing'), 'error'),
  });
  const resume = useMutation({
    mutationFn: () => binaryAnalysisApi.resumeFuzzing(id),
    onSuccess: () => { addToast('Fuzzing resumed', 'success'); invalidate(); },
    onError: (e: unknown) => addToast(errMsg(e, 'Could not resume fuzzing'), 'error'),
  });

  const s = String(status.data?.status || '').toLowerCase();

  return (
    <Card
      title="Fuzzing"
      icon={Crosshair}
      sub="Manual fuzz run against the uploaded artifact (separate from any automatic pipeline fuzz)"
      aside={status.data ? <Tag tone={s === 'running' ? 'green' : s === 'paused' ? 'amber' : undefined}>{status.data.status}</Tag> : undefined}
    >
      {!canOperate && (
        <Callout tone="amber" icon={AlertTriangle}>{reason}</Callout>
      )}
      <div className="an-row" style={{ alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <label className="tz-field" style={{ margin: 0, minWidth: 200 }}>
          <span>Strategy</span>
          <select value={strategy} onChange={(e) => setStrategy(e.target.value)} disabled={!canOperate}>
            {FUZZ_STRATEGIES.map((st) => <option key={st} value={st}>{st}</option>)}
          </select>
        </label>
        <label className="tz-field" style={{ margin: 0, minWidth: 160 }}>
          <span>Max iterations</span>
          <input value={maxIterations} onChange={(e) => setMaxIterations(e.target.value)} className="tz-mono" disabled={!canOperate} />
        </label>
        <ConfirmAction
          label="Start fuzzing"
          armedLabel="Run fuzzer against this binary?"
          busyLabel="Starting…"
          tone="primary"
          busy={start.isPending}
          disabled={!canOperate}
          onConfirm={() => start.mutate()}
        />
        {s === 'running' && (
          <button type="button" className="tz-btn" onClick={() => pause.mutate()} disabled={pause.isPending}>
            <Pause /> {pause.isPending ? 'Pausing…' : 'Pause'}
          </button>
        )}
        {s === 'paused' && (
          <button type="button" className="tz-btn" onClick={() => resume.mutate()} disabled={resume.isPending}>
            <Play /> {resume.isPending ? 'Resuming…' : 'Resume'}
          </button>
        )}
      </div>

      {status.isLoading ? (
        <PanelSkeleton rows={2} title={false} />
      ) : status.error ? (
        <ErrorBlock title="Could not load fuzz status" message={errMsg(status.error, 'No fuzz run yet')} onRetry={() => status.refetch()} />
      ) : status.data ? (
        <div className="tz-strip" style={{ marginTop: 8 }}>
          <StripCell label="Status" small>{status.data.status}</StripCell>
          {typeof status.data.progress === 'number' && <StripCell label="Progress" small>{Math.round(status.data.progress)}%</StripCell>}
          {status.data.fuzz_id && <StripCell label="Fuzz ID" small wide><span className="tz-mono tz-ellipsis">{status.data.fuzz_id}</span></StripCell>}
        </div>
      ) : null}
    </Card>
  );
}

const SHELLCODE_KINDS: { id: ShellcodeKind; label: string }[] = [
  { id: 'reverse_shell', label: 'Reverse shell' },
  { id: 'bind_shell', label: 'Bind shell' },
  { id: 'execve', label: 'execve' },
];

function ShellcodePanel() {
  const addToast = useUIStore((s) => s.addToast);
  const [kind, setKind] = useState<ShellcodeKind>('execve');
  const [host, setHost] = useState('');
  const [port, setPort] = useState('4444');
  const [command, setCommand] = useState('/bin/sh');
  const [arch, setArch] = useState('x64');
  const [platform, setPlatform] = useState('linux');

  const templates = useQuery({
    queryKey: ['binary-analysis', 'shellcode-templates'],
    queryFn: () => binaryAnalysisApi.listShellcodeTemplates(),
    retry: 1,
  });

  const generate = useMutation({
    mutationFn: () =>
      binaryAnalysisApi.generateShellcode({
        shellcode_type: kind,
        host: kind !== 'execve' ? host.trim() || undefined : undefined,
        port: kind !== 'execve' ? Number(port) || undefined : undefined,
        command: kind === 'execve' ? command.trim() || undefined : undefined,
        architecture: arch,
        platform,
      }),
    onSuccess: () => addToast('Shellcode generated', 'success'),
    onError: (e: unknown) => addToast(errMsg(e, 'Shellcode generation failed'), 'error'),
  });

  return (
    <Card
      title="Shellcode generation"
      icon={Terminal}
      sub="Generates raw shellcode bytes from a bundled template. This produces bytes only - it never executes or sends anything itself."
    >
      <Callout tone="amber" icon={AlertTriangle}>
        Authorized use only. Treat generated bytes like any other offensive payload.
      </Callout>

      {templates.data && templates.data.templates.length > 0 && (
        <div className="an-table-wrap" style={{ marginBottom: 12 }}>
          <table className="tz-table">
            <thead><tr><th>Name</th><th>Platform</th><th>Arch</th><th>Description</th></tr></thead>
            <tbody>
              {templates.data.templates.map((t, i) => (
                <tr key={i} className="tz-row">
                  <td className="tz-mono">{t.name}</td>
                  <td>{t.platform}</td>
                  <td>{t.architecture}</td>
                  <td className="tz-cell-sub">{t.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="an-form" style={{ maxWidth: 680 }}>
        <div className="an-row">
          <label className="tz-field" style={{ flex: '1 1 160px', margin: 0 }}>
            <span>Type</span>
            <select value={kind} onChange={(e) => setKind(e.target.value as ShellcodeKind)}>
              {SHELLCODE_KINDS.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}
            </select>
          </label>
          <label className="tz-field" style={{ flex: '1 1 120px', margin: 0 }}>
            <span>Architecture</span>
            <select value={arch} onChange={(e) => setArch(e.target.value)}>
              {['x64', 'x86', 'arm', 'arm64'].map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </label>
          <label className="tz-field" style={{ flex: '1 1 120px', margin: 0 }}>
            <span>Platform</span>
            <select value={platform} onChange={(e) => setPlatform(e.target.value)}>
              {['linux', 'windows'].map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </label>
        </div>
        {kind === 'execve' ? (
          <label className="tz-field">
            <span>Command</span>
            <input value={command} onChange={(e) => setCommand(e.target.value)} className="tz-mono" />
          </label>
        ) : (
          <div className="an-row">
            <label className="tz-field" style={{ flex: '1 1 220px', margin: 0 }}>
              <span>Host {kind === 'reverse_shell' ? '(callback)' : '(bind)'}</span>
              <input value={host} onChange={(e) => setHost(e.target.value)} className="tz-mono" placeholder="your authorized listener host/IP" />
            </label>
            <label className="tz-field" style={{ flex: '1 1 120px', margin: 0 }}>
              <span>Port</span>
              <input value={port} onChange={(e) => setPort(e.target.value)} className="tz-mono" />
            </label>
          </div>
        )}
        <ConfirmAction
          label="Generate shellcode"
          armedLabel="Generate real shellcode bytes?"
          busyLabel="Generating…"
          tone="primary"
          busy={generate.isPending}
          onConfirm={() => generate.mutate()}
        />
      </div>

      {generate.data && (
        <div className="tz-code" style={{ marginTop: 12 }}>
          <div className="tz-code-head">
            <span className="tz-code-title">
              {generate.data.shellcode_type} ({generate.data.shellcode.length} bytes)
            </span>
            <CopyButton text={generate.data.shellcode.bytes} />
          </div>
          <pre>{generate.data.shellcode.bytes}</pre>
          {generate.data.shellcode.description && <p className="an-hint">{generate.data.shellcode.description}</p>}
        </div>
      )}
    </Card>
  );
}

function PatchPanel({ id }: { id: string }) {
  const addToast = useUIStore((s) => s.addToast);
  const [patchesText, setPatchesText] = useState('[\n  { "offset": 0, "hex": "90" }\n]');

  const parsePatches = () => {
    const parsed = JSON.parse(patchesText);
    if (!Array.isArray(parsed)) throw new Error('Patches must be a JSON array');
    return parsed;
  };

  const preview = useMutation({
    mutationFn: () => binaryAnalysisApi.previewPatch(id, { patches: parsePatches() }),
    onSuccess: () => addToast('Patch preview computed', 'success'),
    onError: (e: unknown) => addToast(e instanceof Error ? e.message : errMsg(e, 'Patch preview failed'), 'error'),
  });

  const exportPatch = useMutation({
    mutationFn: async () => {
      const blob = await binaryAnalysisApi.exportPatch(id, { patches: parsePatches() });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `patched_${id.slice(0, 8)}.bin`;
      a.click();
      URL.revokeObjectURL(url);
    },
    onSuccess: () => addToast('Patched artifact downloaded', 'success'),
    onError: (e: unknown) => addToast(e instanceof Error ? e.message : errMsg(e, 'Patch export failed'), 'error'),
  });

  return (
    <Card
      title="Byte patching"
      icon={Wrench}
      sub="Preview or export patched bytes without modifying the stored original artifact."
    >
      <label className="tz-field">
        <span>Patches (JSON array of {'{'}offset, hex{'}'})</span>
        <textarea
          value={patchesText}
          onChange={(e) => setPatchesText(e.target.value)}
          rows={6}
          spellCheck={false}
          className="tz-mono"
          style={{ fontSize: 12 }}
        />
      </label>
      <div className="an-row">
        <button
          type="button"
          className="tz-btn"
          data-tone="primary"
          disabled={preview.isPending}
          onClick={() => {
            try { parsePatches(); } catch (e) { addToast(e instanceof Error ? e.message : 'Invalid patches JSON', 'error'); return; }
            preview.mutate();
          }}
        >
          {preview.isPending ? 'Previewing…' : 'Preview patch'}
        </button>
        <ConfirmAction
          label="Export patched binary"
          armedLabel="Download a patched copy of this binary?"
          busyLabel="Exporting…"
          busy={exportPatch.isPending}
          onConfirm={() => {
            try { parsePatches(); } catch (e) { addToast(e instanceof Error ? e.message : 'Invalid patches JSON', 'error'); return; }
            exportPatch.mutate();
          }}
        />
      </div>

      {preview.data && (
        <div className="tz-strip" style={{ marginTop: 8 }}>
          <StripCell label="File size" small>{preview.data.file_size.toLocaleString()} bytes</StripCell>
          <StripCell label="Patches applied" small>{preview.data.patch_count}</StripCell>
          <StripCell label="Changed" small>{preview.data.patched_changed ? 'yes' : 'no'}</StripCell>
          <StripCell label="Original SHA-256" small wide><span className="tz-mono tz-ellipsis">{preview.data.original_sha256}</span></StripCell>
          <StripCell label="Patched SHA-256" small wide><span className="tz-mono tz-ellipsis">{preview.data.patched_sha256}</span></StripCell>
        </div>
      )}
      {preview.isError && <ErrorBlock title="Preview failed" message={errMsg(preview.error, 'Could not preview patch')} />}
    </Card>
  );
}

function DebugAndPlansPanel({ id }: { id: string }) {
  const addToast = useUIStore((s) => s.addToast);
  const bridge = useQuery({
    queryKey: ['binary-analysis', 'debug-bridge-status'],
    queryFn: () => binaryAnalysisApi.getDebuggerBridgeStatus(),
    retry: 1,
  });
  const [debugAddress, setDebugAddress] = useState('');
  const [debugSteps, setDebugSteps] = useState('40');
  const debugPlan = useQuery({
    queryKey: ['binary-analysis', id, 'debug-plan', debugAddress, debugSteps],
    queryFn: () =>
      binaryAnalysisApi.getDebugPlan(id, {
        address: debugAddress.trim() ? parseInt(debugAddress.trim(), debugAddress.trim().startsWith('0x') ? 16 : 10) : undefined,
        steps: parseInt(debugSteps, 10) || 40,
      }),
    retry: 1,
  });

  const [packageName, setPackageName] = useState('');
  const instrumentation = useMutation({
    mutationFn: () => binaryAnalysisApi.getInstrumentationPlan(id, { package_name: packageName.trim() || undefined }),
    onSuccess: () => addToast('Instrumentation plan generated', 'success'),
    onError: (e: unknown) => addToast(errMsg(e, 'Could not generate instrumentation plan'), 'error'),
  });

  const fuzzPlan = useQuery({
    queryKey: ['binary-analysis', id, 'fuzz-plan'],
    queryFn: () => binaryAnalysisApi.getFuzzPlan(id),
    retry: 1,
  });

  return (
    <>
      <Card title="Debugger bridge" icon={ShieldAlert} sub="gdb/lldb availability on the server (never fakes success)">
        {bridge.isLoading ? (
          <PanelSkeleton rows={1} title={false} />
        ) : bridge.error ? (
          <ErrorBlock title="Could not check debugger bridge" message={errMsg(bridge.error, 'Request failed')} onRetry={() => bridge.refetch()} />
        ) : (
          <div className="tz-strip">
            <StripCell label="Available" small>
              <Tag tone={bridge.data?.available ? 'green' : undefined}>{bridge.data?.available ? 'yes' : 'no'}</Tag>
            </StripCell>
            {bridge.data?.backend && <StripCell label="Backend" small>{bridge.data.backend}</StripCell>}
            {bridge.data?.message && <StripCell label="Message" small wide>{bridge.data.message}</StripCell>}
          </div>
        )}
      </Card>

      <Card title="Static debug step plan" icon={Bug} sub="A static step/breakpoint plan derived from disassembly - not a live debug session">
        <div className="an-row" style={{ alignItems: 'flex-end' }}>
          <label className="tz-field" style={{ margin: 0, minWidth: 160 }}>
            <span>Start address (optional)</span>
            <input value={debugAddress} onChange={(e) => setDebugAddress(e.target.value)} placeholder="0x1000" className="tz-mono" />
          </label>
          <label className="tz-field" style={{ margin: 0, minWidth: 100 }}>
            <span>Steps</span>
            <input value={debugSteps} onChange={(e) => setDebugSteps(e.target.value)} className="tz-mono" />
          </label>
        </div>
        {debugPlan.isLoading ? (
          <PanelSkeleton rows={3} title={false} />
        ) : debugPlan.error ? (
          <ErrorBlock title="Could not load debug plan" message={errMsg(debugPlan.error, 'Request failed')} onRetry={() => debugPlan.refetch()} />
        ) : debugPlan.data ? (
          <div className="tz-code" style={{ marginTop: 8 }}>
            <pre>{JSON.stringify({ mode: debugPlan.data.mode, steps: debugPlan.data.steps, suggested_breakpoints: debugPlan.data.suggested_breakpoints }, null, 2)}</pre>
          </div>
        ) : null}
        {debugPlan.data?.note && <p className="an-hint">{debugPlan.data.note}</p>}
      </Card>

      <Card title="Runtime instrumentation plan" icon={Terminal} sub="Generates a Frida-compatible hook script. Does not launch Frida itself.">
        <label className="tz-field" style={{ maxWidth: 320 }}>
          <span>Package name (optional)</span>
          <input value={packageName} onChange={(e) => setPackageName(e.target.value)} placeholder="com.example.app" className="tz-mono" />
        </label>
        <button type="button" className="tz-btn" data-tone="primary" disabled={instrumentation.isPending} onClick={() => instrumentation.mutate()}>
          {instrumentation.isPending ? 'Generating…' : 'Generate plan'}
        </button>
        {instrumentation.data && (
          <div className="tz-code" style={{ marginTop: 12 }}>
            <div className="tz-code-head">
              <span className="tz-code-title">{instrumentation.data.hook_count} hook(s) - {instrumentation.data.script_language}</span>
              <CopyButton text={instrumentation.data.script} />
            </div>
            <pre>{instrumentation.data.script}</pre>
          </div>
        )}
      </Card>

      <Card title="Fuzz plan" icon={Crosshair} sub="Corpus, dictionary and focus-section recommendations for deeper fuzzing">
        {fuzzPlan.isLoading ? (
          <PanelSkeleton rows={3} title={false} />
        ) : fuzzPlan.error ? (
          <ErrorBlock title="Could not load fuzz plan" message={errMsg(fuzzPlan.error, 'Request failed')} onRetry={() => fuzzPlan.refetch()} />
        ) : fuzzPlan.data ? (
          <>
            <div className="tz-strip">
              <StripCell label="Seeds" small>{fuzzPlan.data.seed_count}</StripCell>
              <StripCell label="Strategies" small wide>{fuzzPlan.data.recommended_strategies.join(', ') || '-'}</StripCell>
              <StripCell label="Dictionary terms" small>{fuzzPlan.data.dictionary_terms.length}</StripCell>
            </div>
            {fuzzPlan.data.note && <p className="an-hint">{fuzzPlan.data.note}</p>}
          </>
        ) : null}
      </Card>
    </>
  );
}

/**
 * ADMIN/CISO-only: demonstrate that a confirmed client-side auth / API-panel
 * gate can be bypassed with a byte patch, and render a CISO confirmation brief.
 * The server independently enforces the role, the confirmed tier and the
 * auth-gate class — this panel is just the operator surface for it.
 */
function AuthGateBypassPanel({ id }: { id: string }) {
  const { user } = useAuth();
  const role = String(user?.role || '').toLowerCase();
  const allowed = role === 'admin' || role === 'ciso';
  const addToast = useUIStore((s) => s.addToast);

  const { data: vulns } = useQuery({
    queryKey: ['binary-analysis', id, 'vulnerabilities'],
    queryFn: () => binaryAnalysisApi.getVulnerabilities(id),
    enabled: allowed,
  });
  const confirmed = useMemo(
    () => (Array.isArray(vulns) ? vulns.filter((v) => v.confidence_tier === 'confirmed') : []),
    [vulns],
  );

  const [idx, setIdx] = useState(0);
  const [strategy, setStrategy] = useState<string>('');
  const [gateAddr, setGateAddr] = useState('');
  const selected = confirmed[idx];

  const buildPayload = (): AuthBypassDemoPayload | null => {
    if (!selected) return null;
    let gate_address: number | null = null;
    const raw = gateAddr.trim();
    if (raw) {
      const n = raw.toLowerCase().startsWith('0x') ? parseInt(raw, 16) : Number(raw);
      if (!Number.isFinite(n)) {
        addToast('Gate address must be a number (decimal or 0x hex)', 'error');
        return null;
      }
      gate_address = n;
    }
    return {
      type: selected.type,
      address: selected.address,
      description: selected.description,
      gate_address,
      strategy: (strategy || null) as AuthBypassDemoPayload['strategy'],
    };
  };

  const demo = useMutation({
    mutationFn: () => {
      const p = buildPayload();
      if (!p) throw new Error('Select a confirmed finding first');
      return binaryAnalysisApi.authBypassDemo(id, p);
    },
    onSuccess: () => addToast('Demonstration + confirmation brief generated', 'success'),
    onError: (e: unknown) => addToast(errMsg(e, 'Could not build demonstration'), 'error'),
  });

  const exportBuild = useMutation({
    mutationFn: async () => {
      const p = buildPayload();
      if (!p) throw new Error('Select a confirmed finding first');
      const blob = await binaryAnalysisApi.authBypassExport(id, p);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `authbypass_${id.slice(0, 8)}.bin`;
      a.click();
      URL.revokeObjectURL(url);
    },
    onSuccess: () => addToast('Modified ("modded") build downloaded', 'success'),
    onError: (e: unknown) => addToast(errMsg(e, 'Export failed'), 'error'),
  });

  if (!allowed) return null;

  const proposal = demo.data?.proposal;
  const confirmation = demo.data?.confirmation;

  return (
    <Card
      title="Auth-gate bypass — demonstration & sign-off"
      icon={KeyRound}
      sub="ADMIN / CISO only. Proves a confirmed client-side login / API-panel gate can be patched out, and produces a CISO confirmation brief. Operates on a copy; never touches the original or any network target."
    >
      {confirmed.length === 0 ? (
        <EmptyBlock
          icon={KeyRound}
          title="No confirmed findings"
          text="Only confirmed authentication / access-gate findings on this analysis can be demonstrated."
        />
      ) : (
        <>
          <label className="tz-field">
            <span>Confirmed finding</span>
            <select
              value={idx}
              onChange={(e) => { setIdx(Number(e.target.value)); demo.reset(); }}
              className="tz-mono"
              style={{ fontSize: 12 }}
            >
              {confirmed.map((v, i) => (
                <option key={`${v.type}-${v.address}-${i}`} value={i}>
                  {v.type} @ {typeof v.address === 'number' ? '0x' + v.address.toString(16) : String(v.address)} — {v.severity}
                </option>
              ))}
            </select>
          </label>

          <div className="an-row" style={{ gap: 10, flexWrap: 'wrap' }}>
            <label className="tz-field" style={{ flex: '1 1 160px' }}>
              <span>Strategy</span>
              <select value={strategy} onChange={(e) => setStrategy(e.target.value)} style={{ fontSize: 12 }}>
                <option value="">Auto (first exportable)</option>
                <option value="invert_conditional">Invert conditional</option>
                <option value="force_branch">Force branch</option>
                <option value="nop_conditional">NOP the gate</option>
              </select>
            </label>
            <label className="tz-field" style={{ flex: '1 1 160px' }}>
              <span>Gate address (optional)</span>
              <input
                value={gateAddr}
                onChange={(e) => setGateAddr(e.target.value)}
                placeholder="0x401a20"
                className="tz-mono"
                style={{ fontSize: 12 }}
              />
            </label>
          </div>

          <div className="an-row" style={{ gap: 8 }}>
            <button
              type="button"
              className="tz-btn"
              data-tone="primary"
              disabled={demo.isPending}
              onClick={() => demo.mutate()}
            >
              {demo.isPending ? 'Building…' : 'Build demonstration + brief'}
            </button>
            <ConfirmAction
              label="Download modified build"
              armedLabel="Download a modified ('modded') copy that bypasses the gate?"
              busyLabel="Exporting…"
              busy={exportBuild.isPending}
              disabled={!proposal?.exportable}
              onConfirm={() => exportBuild.mutate()}
            />
          </div>

          {demo.isError && <ErrorBlock title="Not demonstrable" message={errMsg(demo.error, 'Could not build demonstration')} />}

          {proposal && !proposal.applicable && (
            <Callout tone="amber" icon={AlertTriangle}>
              {proposal.reason || 'No gating conditional branch was located for this finding.'}
            </Callout>
          )}

          {proposal?.applicable && (
            <>
              <div className="tz-strip" style={{ marginTop: 8 }}>
                <StripCell label="Gate" small wide><span className="tz-mono tz-ellipsis">{proposal.gate?.disasm}</span></StripCell>
                <StripCell label="File offset" small>{proposal.gate?.file_offset ?? '—'}</StripCell>
                <StripCell label="Offset verified" small>{proposal.gate?.offset_verified ? 'yes' : 'no'}</StripCell>
                <StripCell label="Exportable" small>{proposal.exportable ? 'yes' : 'no'}</StripCell>
              </div>
              {!proposal.exportable && proposal.export_note && (
                <Callout tone="amber" icon={AlertTriangle}>{proposal.export_note}</Callout>
              )}
              <div style={{ marginTop: 8, display: 'grid', gap: 6 }}>
                {proposal.candidates.map((c) => (
                  <div key={c.strategy} className="tz-mono" style={{ fontSize: 12, padding: '6px 8px', border: '1px solid var(--an-border, #2a3344)', borderRadius: 6 }}>
                    <b>{c.strategy}</b> — {c.mnemonic_before} → {c.mnemonic_after}
                    {' · '}<span>{c.old_hex} → {c.new_hex}</span>
                    <div style={{ opacity: 0.75, marginTop: 2 }}>{c.rationale}</div>
                  </div>
                ))}
              </div>
            </>
          )}

          {confirmation?.markdown && (
            <div style={{ marginTop: 10 }}>
              <div className="an-row" style={{ justifyContent: 'space-between' }}>
                <b style={{ fontSize: 13 }}>CISO confirmation brief</b>
                <CopyButton text={confirmation.markdown} />
              </div>
              <pre
                className="tz-mono"
                style={{ fontSize: 11.5, whiteSpace: 'pre-wrap', marginTop: 6, maxHeight: 360, overflow: 'auto', padding: 10, border: '1px solid var(--an-border, #2a3344)', borderRadius: 6 }}
              >
                {confirmation.markdown}
              </pre>
            </div>
          )}
        </>
      )}
    </Card>
  );
}

function RedTeamPageContent({ params }: { params: { id: string } }) {
  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const applicability = analysis?.analysis_applicability;
  const executableApplicable = applicability?.supports_executable_analysis !== false;
  const canOperate = analysis?.status === 'completed' && executableApplicable;
  const reason = useMemo(() => {
    if (!analysis) return 'Loading analysis...';
    if (!executableApplicable) return analysis.analysis_summary_message || applicability?.summary || 'Not applicable for this artifact.';
    if (analysis.status !== 'completed') return 'Available once analysis completes.';
    return null;
  }, [analysis, executableApplicable, applicability]);

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="redteam"
        analysis={analysis}
        icon={Crosshair}
        crumb="Red team"
        title="Red Team Toolkit"
        subtitle="ROP gadgets, PoC, fuzzing, shellcode, byte patching and debug/instrumentation plans"
      />

      <Callout tone="amber" icon={AlertTriangle}>
        <b>Authorized use only</b>
        <div style={{ marginTop: 4 }}>
          Every action below produces or runs real offensive artifacts. Use only on binaries and systems you are
          explicitly permitted to test.
        </div>
      </Callout>

      <RopGadgetsPanel id={params.id} />
      <PocPanel id={params.id} />
      <FuzzingPanel id={params.id} canOperate={!!canOperate} reason={reason} />
      <ShellcodePanel />
      <PatchPanel id={params.id} />
      <AuthGateBypassPanel id={params.id} />
      <DebugAndPlansPanel id={params.id} />
    </div>
  );
}

export default function RedTeamPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  return <RedTeamPageContent params={params} />;
}
