'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ConsoleHeader } from '@/components/console';
import { Bug, Play, FileCode, Binary, Terminal, AlertTriangle, Download, Zap, ShieldCheck } from 'lucide-react';
import { purpleTeamApi, type DeepAnalysisResult, type DeepFinding } from '@/lib/api/purple-team';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { useAuthStore } from '@/lib/store/authStore';
import { confirmAuthorizedUse, confirmAuthorizedStrict } from '@/lib/authorizedConfirm';
import '@/components/features/pipelines/pipelines.css';

function downloadText(text: string, filename: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

const KIND_TO_VTYPE: Record<string, string> = {
  stack_buffer_overflow: 'buffer_overflow', asan_stack_buffer_overflow: 'buffer_overflow',
  heap_corruption: 'heap_overflow', asan_heap_buffer_overflow: 'heap_overflow',
};

const SAMPLE = `#include <string.h>
#include <stdio.h>
#include <stdlib.h>
void vuln(char *a){ char buf[64]; strcpy(buf, a); puts(buf); }   /* stack overflow */
int main(int argc, char **argv){
  char *h = malloc(32);
  if (argc > 1){ vuln(argv[1]); strcpy(h, argv[1]); }            /* heap overflow */
  free(h); return 0;
}`;

const CLASS_TONE: Record<string, string> = { stack: '#f59e0b', heap: '#ef4444', other: '#6b7280' };

function Badge({ c }: { c: string }) {
  return (
    <span style={{ padding: '1px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, color: '#fff', background: CLASS_TONE[c] ?? '#6b7280' }}>
      {c}
    </span>
  );
}

function FindingRow({ f }: { f: DeepFinding }) {
  return (
    <div style={{ display: 'flex', gap: 10, alignItems: 'baseline', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
      <Badge c={f.overflow_class} />
      <span style={{ fontWeight: 600, minWidth: 90 }}>{f.cwe ?? '—'}</span>
      <span style={{ color: 'var(--muted)', minWidth: 110 }}>{f.tier ?? f.severity ?? ''}</span>
      <span style={{ flex: 1 }}>
        <b>{f.type}</b>{f.symbol ? ` · ${f.symbol}` : ''}
        <div style={{ color: 'var(--text-2)', fontSize: 13 }}>{f.description}</div>
      </span>
      <span style={{ color: 'var(--muted)', fontSize: 12 }}>{f.source}</span>
    </div>
  );
}

export default function DeepAnalysisPage() {
  const [mode, setMode] = useState<'source' | 'existing'>('source');
  const [source, setSource] = useState(SAMPLE);
  const [language, setLanguage] = useState('c');
  const [fuzz, setFuzz] = useState(true);
  const [poc, setPoc] = useState('');
  const [analysisId, setAnalysisId] = useState('');
  const role = useAuthStore((s) => s.user?.role);
  const isAdmin = role === 'admin';
  const analysesQ = useQuery({
    queryKey: ['binary-analyses-deep'],
    queryFn: () => binaryAnalysisApi.list({ limit: 100 }),
    enabled: mode === 'existing',
  });
  const [scArch, setScArch] = useState('x64');
  const [scPlatform, setScPlatform] = useState('linux');

  const run = useMutation({
    mutationFn: (): Promise<DeepAnalysisResult> =>
      mode === 'source'
        ? purpleTeamApi.deepAnalyzeSource({ source, language, fuzz, poc_input: poc.trim() ? poc : undefined })
        : purpleTeamApi.deepAnalyzeExisting(analysisId),
  });
  const r = run.data;
  const canRun = mode === 'source' ? source.trim().length > 0 : analysisId.trim().length > 0;

  // Pick a confirmed overflow finding to seed exploit generation.
  const primary = (r?.findings ?? []).find((f) => f.tier === 'confirmed' && f.overflow_class !== 'other')
    ?? (r?.overflow_findings ?? [])[0];
  const shellcodeMut = useMutation({
    mutationFn: () =>
      purpleTeamApi.generateShellcode(analysisId, {
        type: KIND_TO_VTYPE[(primary?.type as string) ?? ''] ?? 'buffer_overflow',
        address: primary?.address ?? 0,
        severity: primary?.severity ?? 'high',
        description: primary?.description ?? 'deep-analysis confirmed overflow',
        evidence: { architecture: scArch, platform: scPlatform },
      }),
  });

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Binary Analysis', 'Deep Overflow']}
        title="Deep overflow analysis"
        icon={Bug}
        subtitle="EXE or C/C++ source → stack/heap overflow findings, crash dump, and (admin) exploit. Static runs always; confirmed crashes + dumps need the sandbox."
      />

      <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '8px 12px', border: '1px solid var(--border)', borderRadius: 'var(--radius, 8px)', background: 'var(--surface-2, #1a1e26)', fontSize: 13 }}>
        <ShieldCheck style={{ width: 16, color: isAdmin ? 'var(--green, #22c55e)' : 'var(--muted, #9ca3af)' }} />
        <span>
          Signed in as <b>{role ?? 'unknown'}</b>.{' '}
          {isAdmin ? 'Exploit/shellcode generation is enabled (admin).' : 'Exploit/shellcode generation needs the admin role.'}{' '}
          Offensive actions require a two-step authorized-use confirmation.
        </span>
      </div>

      <div className="pw" data-full="false" style={{ height: 'auto', minHeight: 0 }}>
        <div className="pw-bar">
          <button type="button" className="pw-btn" data-tone={mode === 'source' ? 'primary' : undefined} onClick={() => setMode('source')}>
            <FileCode /> C/C++ source
          </button>
          <button type="button" className="pw-btn" data-tone={mode === 'existing' ? 'primary' : undefined} onClick={() => setMode('existing')}>
            <Binary /> Existing analysis
          </button>
          <div className="pw-bar-spacer" />
          {mode === 'source' && (
            <>
              <select className="pw-control" value={language} onChange={(e) => setLanguage(e.target.value)} aria-label="Language">
                <option value="c">C</option>
                <option value="cpp">C++</option>
              </select>
              <label className="pw-btn" style={{ cursor: 'pointer' }}>
                <input type="checkbox" checked={fuzz} onChange={(e) => setFuzz(e.target.checked)} /> Fuzz
              </label>
            </>
          )}
          <button type="button" className="pw-btn" data-tone="primary" disabled={!canRun || run.isPending} onClick={() => { if (confirmAuthorizedUse(mode === 'source' ? 'Compile this source and run it in the sandbox for overflow analysis.' : 'Run deep overflow analysis on this binary analysis.')) run.mutate(); }}>
            <Play /> {run.isPending ? 'Analyzing…' : 'Run deep analysis'}
          </button>
        </div>

        {run.isPending && (
          <div className="pw-status">
            Analyzing… <div className="pw-meter"><span style={{ width: '66%' }} /></div>
          </div>
        )}
        {run.error && (
          <div className="pw-alert"><span><AlertTriangle style={{ verticalAlign: 'middle', width: 15 }} /> {(run.error as Error)?.message ?? 'Analysis failed'}</span></div>
        )}

        <div className="pw-section">
          {mode === 'source' ? (
            <>
              <div className="pw-label">C/C++ source (compiled with ASan + debug, run only in the sandbox)</div>
              <textarea
                value={source}
                onChange={(e) => setSource(e.target.value)}
                spellCheck={false}
                style={{ width: '100%', minHeight: 180, fontFamily: 'var(--mono, monospace)', fontSize: 13, background: 'var(--bg)', color: 'var(--text)', border: '1px solid var(--border-strong)', borderRadius: 6, padding: 10 }}
                aria-label="Source code"
              />
              <div className="pw-label" style={{ marginTop: 10 }}>Known crashing input — optional (sent over stdin; confirms deterministically + dumps)</div>
              <textarea
                value={poc}
                onChange={(e) => setPoc(e.target.value)}
                spellCheck={false}
                placeholder="e.g. a long line of A's that overflows the buffer"
                style={{ width: '100%', minHeight: 60, fontFamily: 'var(--mono, monospace)', fontSize: 13, background: 'var(--bg)', color: 'var(--text)', border: '1px solid var(--border-strong)', borderRadius: 6, padding: 10 }}
                aria-label="Crashing input"
              />
            </>
          ) : (
            <>
              <div className="pw-label">Pick an uploaded binary analysis (EXE/ELF)</div>
              <select className="pw-control" style={{ width: '100%' }} value={analysisId} onChange={(e) => setAnalysisId(e.target.value)} aria-label="Binary analysis">
                <option value="">{analysesQ.isLoading ? 'Loading analyses…' : 'Select an analysis…'}</option>
                {(analysesQ.data?.items ?? []).map((a) => (
                  <option key={a.analysis_id} value={a.analysis_id}>
                    {a.filename} — {a.status} ({a.analysis_id.slice(0, 8)})
                  </option>
                ))}
              </select>
              <p className="an-hint" style={{ marginTop: 6 }}>
                {analysesQ.data && analysesQ.data.items.length === 0
                  ? 'No analyses yet — upload a binary first.'
                  : 'These are your uploaded binary analyses.'}{' '}
                <a href="/binary-analysis/upload">Upload a binary →</a>
              </p>
            </>
          )}
        </div>

        {r && (
          <>
            <div className="pw-status" style={{ gap: 18, flexWrap: 'wrap' }}>
              <span><b style={{ color: 'var(--text)' }}>{r.summary.total_findings}</b> findings</span>
              <span><Badge c="stack" /> <b style={{ color: 'var(--text)' }}>{r.summary.stack}</b></span>
              <span><Badge c="heap" /> <b style={{ color: 'var(--text)' }}>{r.summary.heap}</b></span>
              <span><b style={{ color: 'var(--text)' }}>{r.summary.confirmed}</b> confirmed</span>
              <span style={{ color: r.sandbox_available ? 'var(--green)' : 'var(--muted)' }}>
                sandbox {r.sandbox_available ? 'available' : 'unavailable (static only)'}
              </span>
              <span style={{ color: 'var(--muted)' }}>{r.input_kind}{r.binary ? ` · ${r.binary}` : ''}</span>
              <button type="button" className="pw-btn" style={{ marginLeft: 'auto', height: 26 }} onClick={() => downloadText(JSON.stringify(r, null, 2), 'deep-analysis.json')}>
                <Download /> Export JSON
              </button>
            </div>

            {r.compiler && !r.compiler.ok && (
              <div className="pw-section">
                <div className="pw-label">Compiler errors ({r.compiler.compiler ?? '—'})</div>
                <pre style={{ whiteSpace: 'pre-wrap', color: 'var(--red)', fontSize: 12, margin: 0 }}>{r.compiler.stderr}</pre>
              </div>
            )}

            <div className="pw-section">
              <div className="pw-label">Overflow &amp; related findings ({r.findings.length})</div>
              {r.findings.length === 0 ? (
                <p style={{ color: 'var(--muted)' }}>No findings. For confirmed stack/heap overflows, enable the sandbox and fuzzing.</p>
              ) : (
                r.findings.map((f, i) => <FindingRow key={i} f={f} />)
              )}
            </div>

            {r.dumps.length > 0 && (
              <div className="pw-section">
                <div className="pw-label"><Terminal style={{ verticalAlign: 'middle', width: 14 }} /> Crash dumps ({r.dumps.length})</div>
                {r.dumps.map((d, i) => (
                  <div key={i} style={{ marginBottom: 10 }}>
                    <div style={{ marginBottom: 4, display: 'flex', alignItems: 'center', gap: 8 }}>
                      <Badge c={d.overflow_class} /> <span style={{ color: 'var(--muted)' }}>{d.crash_kind} · {d.signal}</span>
                      <button type="button" className="pw-btn" style={{ marginLeft: 'auto', height: 26 }} onClick={() => downloadText(d.text, `crash-dump-${i}.txt`)}>
                        <Download /> Dump
                      </button>
                    </div>
                    <pre style={{ whiteSpace: 'pre-wrap', fontSize: 12, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, padding: 10, margin: 0 }}>{d.text}</pre>
                  </div>
                ))}
              </div>
            )}

            <div className="pw-section">
              <div className="pw-label">Exploit / shellcode</div>
              {isAdmin && mode === 'existing' && analysisId ? (
                <div className="an-stack" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <p style={{ color: 'var(--text-2)', margin: 0 }}>
                    Generate an exploit from this analysis&apos;s confirmed finding{primary ? ` (${primary.cwe ?? primary.type})` : ''}.
                    Admin-only; the analysis must hold a confirmed finding.
                  </p>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                    <select className="pw-control" value={scArch} onChange={(e) => setScArch(e.target.value)} aria-label="Architecture">
                      {['x64', 'x86', 'arm64', 'arm'].map((a) => <option key={a} value={a}>{a}</option>)}
                    </select>
                    <select className="pw-control" value={scPlatform} onChange={(e) => setScPlatform(e.target.value)} aria-label="Platform">
                      {['linux', 'windows'].map((p) => <option key={p} value={p}>{p}</option>)}
                    </select>
                    <button type="button" className="pw-btn" data-tone="primary" disabled={shellcodeMut.isPending} onClick={() => { if (confirmAuthorizedStrict('Generate an exploit/shellcode from this confirmed finding.')) shellcodeMut.mutate(); }}>
                      <Zap /> {shellcodeMut.isPending ? 'Generating…' : 'Generate shellcode'}
                    </button>
                  </div>
                  {shellcodeMut.error ? <div className="pw-alert"><span>{(shellcodeMut.error as Error)?.message ?? 'Generation refused'}</span></div> : null}
                  {shellcodeMut.data ? (
                    <pre style={{ whiteSpace: 'pre-wrap', fontSize: 12, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, padding: 10, margin: 0 }}>
                      exploit_id: {shellcodeMut.data.exploit_id}{'\n'}saved to analysis: {shellcodeMut.data.analysis_id}
                    </pre>
                  ) : null}
                </div>
              ) : (
                <p style={{ color: 'var(--text-2)', margin: 0 }}>
                  A confirmed finding on an uploaded analysis can be turned into shellcode/PoC here (admin, existing-analysis mode) or
                  from the Threat Actor Studio&apos;s admin shellcode form. Authorized targets only.
                </p>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
