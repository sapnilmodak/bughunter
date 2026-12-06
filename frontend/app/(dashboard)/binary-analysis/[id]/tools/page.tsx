'use client';

import { use, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Terminal, Play, Bug, CheckCircle2, XCircle, MinusCircle } from 'lucide-react';
import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { binaryAnalysisApi, type AdapterTool } from '@/lib/api/binary-analysis';
import { Callout, CodeBlock, ErrorBlock, PanelSkeleton, StripCell, Tag, errMsg } from '@/components/features/analysis-kit';

const TOOLS: { id: AdapterTool; label: string; hint: string; optionsHint: string }[] = [
  { id: 'radare2', label: 'radare2', hint: 'Open-source reversing framework.', optionsHint: 'One per line from: aa aaa afl aflj iI iIj ii iij iE iEj iS iSj iz izj ie (default: analysis + info).' },
  { id: 'rizin', label: 'rizin', hint: 'radare2 fork with the same command language.', optionsHint: 'One per line from the same list as radare2 (default: info JSON).' },
  { id: 'objdump', label: 'objdump', hint: 'GNU binutils disassembler/section dumper.', optionsHint: 'Read-only flags, one per line, e.g. -d -h -x -t -T (default: -d -h).' },
  { id: 'ghidra', label: 'Ghidra (headless)', hint: 'NSA reverse-engineering suite, analyzeHeadless mode.', optionsHint: 'No options. Can take minutes.' },
  { id: 'yara', label: 'YARA', hint: 'Signature scanning with administrator-provided rules.', optionsHint: 'Rules file name inside the server rules directory.' },
  { id: 'jadx', label: 'jadx', hint: 'APK/DEX to Java decompiler.', optionsHint: 'No options.' },
  { id: 'angr', label: 'angr', hint: 'Binary analysis framework (CFG recovery, risky-import scan).', optionsHint: 'No options needed.' },
];

function ToolStatusPill({ available }: { available: boolean }) {
  return available ? (
    <Tag tone="accent"><CheckCircle2 style={{ width: 12, height: 12 }} /> Installed</Tag>
  ) : (
    <Tag><MinusCircle style={{ width: 12, height: 12 }} /> Not on server</Tag>
  );
}

export default function ToolsPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [tool, setTool] = useState<AdapterTool>('radare2');
  const [optionsText, setOptionsText] = useState('');
  const [debugCommands, setDebugCommands] = useState('');

  const { data: analysis } = useQuery({ queryKey: ['binary-analysis', params.id], queryFn: () => binaryAnalysisApi.get(params.id) });
  const status = useQuery({ queryKey: ['binary-analysis-adapters-status'], queryFn: () => binaryAnalysisApi.getAdaptersStatus(), refetchOnWindowFocus: false, staleTime: 60_000 });

  const run = useMutation({
    mutationFn: () => {
      const lines = optionsText.split('\n').map((l) => l.trim()).filter(Boolean);
      const options: Record<string, unknown> =
        tool === 'radare2' || tool === 'rizin' ? { commands: lines }
        : tool === 'objdump' ? { flags: lines }
        : tool === 'yara' ? { rules_path: lines[0] }
        : {};
      return binaryAnalysisApi.runAdapter(params.id, tool, options);
    },
  });

  const inspect = useMutation({
    mutationFn: () => {
      const lines = debugCommands.split('\n').map((l) => l.trim()).filter(Boolean);
      return binaryAnalysisApi.debugInspect(params.id, lines.length ? lines : undefined);
    },
  });

  const toolMeta = TOOLS.find((t) => t.id === tool)!;
  const toolStatus = status.data?.tools?.[tool];
  const debuggerStatus = status.data?.debugger;
  const res = run.data;
  const dres = inspect.data;

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="tools"
        analysis={analysis}
        icon={Terminal}
        crumb="Tools"
        title="External tools"
        subtitle="Optional Ghidra/radare2/rizin/objdump/yara/jadx/angr adapters and the gdb/lldb bridge, run against this analysis's own uploaded artifact"
        extraCells={
          <StripCell label="Installed on server" sub="of 7 adapters + debugger">
            {status.data ? Object.values(status.data.tools).filter((t) => t.available).length + (debuggerStatus?.available ? 1 : 0) : '-'}
          </StripCell>
        }
      />

      {status.isLoading ? (
        <PanelSkeleton rows={2} />
      ) : status.error ? (
        <ErrorBlock title="Could not load adapter status" message={errMsg(status.error, 'Failed to load')} onRetry={() => status.refetch()} />
      ) : (
        <section className="tz-card">
          <div className="tz-card-body">
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
              {TOOLS.map((t) => (
                <span key={t.id} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5 }}>
                  {t.label} <ToolStatusPill available={!!status.data?.tools?.[t.id]?.available} />
                </span>
              ))}
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5 }}>
                gdb/lldb <ToolStatusPill available={!!debuggerStatus?.available} />
              </span>
            </div>
          </div>
        </section>
      )}

      <div className="tz-layout" style={{ alignItems: 'start' }}>
        <section className="tz-card">
          <header className="tz-card-head">
            <div>
              <h2 className="tz-card-title"><Terminal /> Run an adapter</h2>
              <p className="tz-card-sub">{toolMeta.hint} Runs on the server's own copy of this analysis's uploaded file; nothing is uploaded again or sent elsewhere.</p>
            </div>
          </header>
          <div className="tz-card-body">
            <form
              className="an-form"
              onSubmit={(e) => {
                e.preventDefault();
                run.mutate();
              }}
            >
              <label className="tz-field" style={{ marginBottom: 0 }}>
                <span>Tool</span>
                <select value={tool} onChange={(e) => setTool(e.target.value as AdapterTool)}>
                  {TOOLS.map((t) => (
                    <option key={t.id} value={t.id}>{t.label}{status.data?.tools?.[t.id]?.available === false ? ' (not installed)' : ''}</option>
                  ))}
                </select>
              </label>
              {tool !== 'angr' && tool !== 'ghidra' && tool !== 'jadx' && (
                <label className="tz-field" style={{ marginBottom: 0 }}>
                  <span>Options</span>
                  <textarea className="tz-mono" rows={4} value={optionsText} onChange={(e) => setOptionsText(e.target.value)} placeholder={toolMeta.optionsHint} spellCheck={false} />
                </label>
              )}
              <div>
                <button type="submit" className="tz-btn" data-tone="primary" disabled={run.isPending}>
                  <Play /> {run.isPending ? 'Running...' : `Run ${toolMeta.label}`}
                </button>
              </div>
            </form>
          </div>

          {run.error ? (
            <div className="tz-card-body" style={{ paddingTop: 0 }}>
              <ErrorBlock title="Run failed" message={errMsg(run.error, 'The adapter request failed')} />
            </div>
          ) : res ? (
            <div className="tz-card-body" style={{ paddingTop: 0 }}>
              {!res.available ? (
                <Callout icon={MinusCircle}>
                  <b>{toolMeta.label} is not installed on this server.</b>
                  <div style={{ marginTop: 4 }}>{res.message || res.reason || 'The adapter reported no availability detail.'}</div>
                </Callout>
              ) : !res.success ? (
                <Callout icon={XCircle}>
                  <b>{toolMeta.label} ran but reported failure.</b>
                  <div style={{ marginTop: 4 }}>{res.message || res.reason || `Exit code ${res.returncode ?? 'unknown'}`}</div>
                </Callout>
              ) : (
                <Callout icon={CheckCircle2}>Ran successfully (exit code {res.returncode ?? 0}).</Callout>
              )}
              {res.stdout && (
                <div style={{ marginTop: 12 }}>
                  <p className="tz-label" style={{ marginBottom: 6 }}>stdout</p>
                  <CodeBlock code={res.stdout.slice(0, 20000)} />
                </div>
              )}
              {res.stderr && (
                <div style={{ marginTop: 12 }}>
                  <p className="tz-label" style={{ marginBottom: 6 }}>stderr</p>
                  <CodeBlock code={res.stderr.slice(0, 8000)} />
                </div>
              )}
              {res.parsed && Object.keys(res.parsed).length > 0 && (
                <div style={{ marginTop: 12 }}>
                  <p className="tz-label" style={{ marginBottom: 6 }}>Parsed</p>
                  <CodeBlock code={JSON.stringify(res.parsed, null, 2)} />
                </div>
              )}
            </div>
          ) : null}
        </section>

        <aside className="tz-card tz-aside">
          <header className="tz-card-head">
            <div>
              <h2 className="tz-card-title"><Bug /> Debugger bridge</h2>
              <p className="tz-card-sub">Read-only gdb/lldb batch inspection. The target is never executed; only listed commands are accepted.</p>
            </div>
          </header>
          <div className="tz-card-body">
            <form
              className="an-form"
              onSubmit={(e) => {
                e.preventDefault();
                inspect.mutate();
              }}
            >
              <label className="tz-field" style={{ marginBottom: 0 }}>
                <span>Commands (optional, one per line: info files, info target, info functions, info variables, info sharedlibrary, show architecture, disassemble main)</span>
                <textarea className="tz-mono" rows={4} value={debugCommands} onChange={(e) => setDebugCommands(e.target.value)} placeholder={'info files\ninfo functions\ndisassemble main'} spellCheck={false} />
              </label>
              <div>
                <button type="submit" className="tz-btn" disabled={inspect.isPending}>
                  <Play /> {inspect.isPending ? 'Inspecting...' : 'Inspect'}
                </button>
              </div>
            </form>
          </div>
          {inspect.error ? (
            <div className="tz-card-body" style={{ paddingTop: 0 }}><ErrorBlock title="Inspect failed" message={errMsg(inspect.error, 'The debugger request failed')} /></div>
          ) : dres ? (
            <div className="tz-card-body" style={{ paddingTop: 0 }}>
              {!dres.available ? (
                <Callout icon={MinusCircle}><b>No gdb/lldb on this server.</b><div style={{ marginTop: 4 }}>{dres.message || 'Neither debugger is on PATH.'}</div></Callout>
              ) : (
                <>
                  <Callout icon={dres.success === false ? XCircle : CheckCircle2}>
                    {dres.backend ? `via ${dres.backend}` : 'Inspected'}{dres.success === false ? ' — reported failure' : ''}
                  </Callout>
                  {typeof dres.output === 'string' && dres.output && (
                    <div style={{ marginTop: 12 }}>
                      <CodeBlock code={dres.output.slice(0, 20000)} />
                    </div>
                  )}
                </>
              )}
            </div>
          ) : null}
        </aside>
      </div>
    </div>
  );
}
