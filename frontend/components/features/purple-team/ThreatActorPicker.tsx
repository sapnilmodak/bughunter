'use client';

import { useMemo, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Crosshair, Play, Download, AlertTriangle, Wrench, ShieldAlert, Map as MapIcon, Terminal, RefreshCw } from 'lucide-react';
import { purpleTeamApi, type ShellcodeGenerationRequest } from '@/lib/api/purple-team';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { useAuthStore } from '@/lib/store/authStore';
import { confirmAuthorizedStrict } from '@/lib/authorizedConfirm';
import { Callout, EmptyBlock, ErrorBlock, errMsg } from '@/components/features/analysis-kit';

function downloadText(text: string, filename: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

const RATING: Record<string, { label: string; color: string }> = {
  severe: { label: 'Severe', color: '#ef4444' },
  high: { label: 'High', color: '#f59e0b' },
  elevated: { label: 'Elevated', color: '#eab308' },
  low: { label: 'Low', color: '#22c55e' },
};

function Tile({ label, value, accent }: { label: string; value: number | string; accent?: boolean }) {
  return (
    <div className="tz-strip-cell" style={{ minWidth: 92 }}>
      <b style={accent ? { color: 'var(--accent)' } : undefined}>{value}</b>
      <span>{label}</span>
    </div>
  );
}

/**
 * Threat Actor Studio: pick a documented ATT&CK actor and see, in one place,
 * emulation coverage, business-impact framing, the tooling it uses, and one-click
 * exports (scenario, ATT&CK Navigator layer, detection stubs). Generating never
 * attacks anything - each scenario phase still runs only against an authorized
 * target through the per-phase gates.
 */
export function ThreatActorPicker() {
  const role = useAuthStore((s) => s.user?.role);
  const isAdmin = role === 'admin';
  const qc = useQueryClient();
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState('');
  const [createdId, setCreatedId] = useState<string | null>(null);
  const [sc, setSc] = useState<ShellcodeGenerationRequest & { analysis_id: string }>({
    analysis_id: '', type: 'buffer_overflow', address: '0x0', severity: 'high', description: '',
    evidence: { architecture: 'x64', platform: 'linux' },
  });

  const groupsQ = useQuery({
    queryKey: ['purple-team-groups'],
    queryFn: () => purpleTeamApi.listGroups(),
    staleTime: 5 * 60_000,
  });
  const coverageQ = useQuery({
    queryKey: ['pt-group-coverage', selected],
    queryFn: () => purpleTeamApi.getGroupCoverage(selected),
    enabled: Boolean(selected),
  });
  const impactQ = useQuery({
    queryKey: ['pt-group-impact', selected],
    queryFn: () => purpleTeamApi.getGroupBusinessImpact(selected),
    enabled: Boolean(selected),
  });
  const capsQ = useQuery({
    queryKey: ['pt-shellcode-caps'],
    queryFn: () => purpleTeamApi.getShellcodeCapabilities(),
    enabled: isAdmin,
    staleTime: 10 * 60_000,
  });
  // Lets the admin pick an uploaded binary by name instead of typing its raw
  // analysis_id, which only ever produced "Analysis not found" (see deep-analysis).
  const analysesQ = useQuery({
    queryKey: ['binary-analyses-purple-team'],
    queryFn: () => binaryAnalysisApi.list({ limit: 100 }),
    enabled: isAdmin,
  });

  const generate = useMutation({
    mutationFn: () => purpleTeamApi.generateScenarioFromGroup(selected),
    onSuccess: (res) => {
      setCreatedId(res.scenario.scenario_id);
      qc.invalidateQueries({ queryKey: ['purple-team-scenarios'] });
    },
  });
  const navDl = useMutation({
    mutationFn: () => purpleTeamApi.getGroupNavigatorLayer(selected),
    onSuccess: (layer) => downloadText(JSON.stringify(layer, null, 2), `${selected}-navigator-layer.json`),
  });
  const detDl = useMutation({
    mutationFn: () => purpleTeamApi.getGroupDetections(selected),
    onSuccess: (pack) => {
      downloadText(pack.items.map((i) => i.sigma).join('\n---\n'), `${pack.group_id}-sigma-stubs.yml`);
      downloadText(pack.items.map((i) => i.yara).join('\n'), `${pack.group_id}-yara-stubs.yar`);
    },
  });
  const syncMut = useMutation({
    mutationFn: () => purpleTeamApi.syncAttackGroups(),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['purple-team-groups'] }),
  });
  const heatmapDl = useMutation({
    mutationFn: () => purpleTeamApi.getCoverageNavigatorLayer(),
    onSuccess: (layer) => downloadText(JSON.stringify(layer, null, 2), 'attack-coverage-heatmap.json'),
  });
  const gapsDl = useMutation({
    mutationFn: () => purpleTeamApi.getGroupDetectionGaps(selected),
    onSuccess: (g) => downloadText(JSON.stringify(g, null, 2), `${selected}-detection-gaps.json`),
  });
  const shellcodeMut = useMutation({
    mutationFn: () => {
      const { analysis_id, ...body } = sc;
      return purpleTeamApi.generateShellcode(analysis_id, body);
    },
  });

  const groups = groupsQ.data?.items ?? [];
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return groups;
    return groups.filter((g) => `${g.name} ${g.group_id} ${g.aliases.join(' ')}`.toLowerCase().includes(q));
  }, [groups, query]);

  const cov = coverageQ.data;
  const impact = impactQ.data;
  const maxTactic = cov ? Math.max(1, ...cov.by_tactic.map((t) => t.total)) : 1;

  return (
    <section className="tz-card" style={{ minWidth: 0 }}>
      <header className="tz-card-head">
        <div>
          <h2 className="tz-card-title"><Crosshair /> Threat actor studio</h2>
          <p className="tz-card-sub">
            {groupsQ.isLoading ? 'Loading ATT&CK groups…' : `${groups.length} documented actors — emulation coverage, impact, tooling, exports`}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="tz-btn" disabled={heatmapDl.isPending} onClick={() => heatmapDl.mutate()} title="Download an ATT&CK Navigator heatmap across all groups">
            <MapIcon /> {heatmapDl.isPending ? 'Preparing…' : 'Coverage heatmap'}
          </button>
          {isAdmin && (
            <button type="button" className="tz-btn" disabled={syncMut.isPending} onClick={() => syncMut.mutate()} title="Pull the latest ATT&CK group catalog (admin)">
              <RefreshCw /> {syncMut.isPending ? 'Syncing…' : 'Sync groups'}
            </button>
          )}
        </div>
      </header>

      {groupsQ.error ? (
        <ErrorBlock title="Couldn't load ATT&CK groups" message={errMsg(groupsQ.error, 'request failed')} />
      ) : groups.length === 0 && !groupsQ.isLoading ? (
        <div className="an-stack" style={{ gap: 10 }}>
          <EmptyBlock icon={AlertTriangle} title="No ATT&CK groups synced yet" text={isAdmin ? 'Sync the ATT&CK group catalog to populate the actor list.' : 'Ask an administrator to sync the ATT&CK group catalog.'} />
          {isAdmin && (
            <div>
              <button type="button" className="tz-btn tz-btn-primary" disabled={syncMut.isPending} onClick={() => syncMut.mutate()}>
                <RefreshCw /> {syncMut.isPending ? 'Syncing…' : 'Sync ATT&CK groups now'}
              </button>
              {syncMut.error ? <ErrorBlock title="Sync failed" message={errMsg(syncMut.error, 'request failed')} /> : null}
            </div>
          )}
        </div>
      ) : (
        <div className="an-stack" style={{ gap: 14 }}>
          <div className="an-stack" style={{ gap: 8 }}>
            <input
              className="tz-input"
              placeholder="Filter by name, G-ID or alias (e.g. APT29, NOBELIUM, Lazarus)…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Filter threat actors"
            />
            <select
              className="tz-input"
              value={selected}
              onChange={(e) => { setSelected(e.target.value); setCreatedId(null); }}
              aria-label="Select a threat actor"
            >
              <option value="">Select a threat actor…</option>
              {filtered.map((g) => (
                <option key={g.group_id} value={g.group_id}>
                  {g.name} ({g.group_id}) — {g.technique_count} tech · {g.auto_executable} auto · {g.software_count} tools
                </option>
              ))}
            </select>
          </div>

          {selected && (coverageQ.isLoading || impactQ.isLoading) && <p className="an-hint">Loading profile…</p>}
          {coverageQ.error && <ErrorBlock title="Coverage unavailable" message={errMsg(coverageQ.error, 'request failed')} />}

          {cov && (
            <div className="tz-strip" aria-label="Coverage summary">
              <Tile label="Techniques" value={cov.technique_count} />
              <Tile label="Auto-executable" value={cov.auto_executable} accent />
              <Tile label="Operator-driven" value={cov.manual_only} />
              <Tile label="With mitigations" value={cov.techniques_with_mitigations} />
              <Tile label="With detection" value={cov.techniques_with_detection} />
              <Tile label="Tooling" value={cov.software_count} />
            </div>
          )}

          {impact && (
            <div className="tz-card" style={{ padding: 14 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
                <ShieldAlert style={{ color: (RATING[impact.overall_rating] ?? RATING.low).color }} />
                <h3 className="tz-card-title" style={{ margin: 0 }}>Business impact</h3>
                <span
                  style={{
                    marginLeft: 'auto', padding: '2px 10px', borderRadius: 999, fontWeight: 700,
                    color: '#fff', background: (RATING[impact.overall_rating] ?? RATING.low).color,
                  }}
                >
                  {(RATING[impact.overall_rating] ?? RATING.low).label}
                </span>
              </div>
              <p className="an-hint" style={{ marginTop: 0 }}>{impact.basis}</p>
              <div className="an-stack" style={{ gap: 8 }}>
                {impact.categories.map((c) => (
                  <div key={c.key} className="tz-card" style={{ padding: 10 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'baseline' }}>
                      <b>{c.label}</b>
                      <span className="an-hint" style={{ marginLeft: 'auto' }}>{c.technique_count} technique(s)</span>
                    </div>
                    <p className="an-hint" style={{ margin: '4px 0' }}>{c.why}</p>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      {c.example_techniques.map((t) => (
                        <span key={t.technique_id} className="tz-tag" title={t.name}>{t.technique_id}</span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {cov && cov.by_tactic.length > 0 && (
            <div className="tz-card" style={{ padding: 14 }}>
              <h3 className="tz-card-title" style={{ marginTop: 0 }}>Coverage by tactic</h3>
              <div className="an-stack" style={{ gap: 6 }}>
                {cov.by_tactic.map((t) => (
                  <div key={t.tactic} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <span style={{ width: 170, textTransform: 'capitalize' }}>{t.tactic.replace(/-/g, ' ')}</span>
                    <div style={{ flex: 1, display: 'flex', height: 14, borderRadius: 4, overflow: 'hidden', background: 'var(--surface-2, #22262e)' }}>
                      <div style={{ width: `${(t.auto / maxTactic) * 100}%`, background: 'var(--accent, #2dd4bf)' }} />
                      <div style={{ width: `${(t.manual / maxTactic) * 100}%`, background: '#6b7280' }} />
                    </div>
                    <span className="an-hint" style={{ width: 70, textAlign: 'right' }}>{t.auto}/{t.total}</span>
                  </div>
                ))}
              </div>
              <p className="an-hint" style={{ marginBottom: 0 }}>
                <span style={{ color: 'var(--accent)' }}>■</span> auto-executable · <span style={{ color: '#6b7280' }}>■</span> operator-driven
              </p>
            </div>
          )}

          {cov && cov.software.length > 0 && (
            <div className="tz-card" style={{ padding: 14 }}>
              <h3 className="tz-card-title" style={{ marginTop: 0 }}><Wrench style={{ verticalAlign: 'middle' }} /> Tooling ({cov.software.length})</h3>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {cov.software.map((s) => (
                  <span key={s.software_id} className="tz-tag" title={`${s.software_id} · ${s.type}`}>
                    {s.name}
                  </span>
                ))}
              </div>
            </div>
          )}

          <Callout tone="amber" icon={AlertTriangle}>
            Generating a scenario does not attack anything. Each phase runs only against an authorized
            target through the per-phase allow-list and scope gates; most actor techniques are operator-driven.
          </Callout>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button type="button" className="tz-btn tz-btn-primary" disabled={!selected || generate.isPending} onClick={() => generate.mutate()}>
              <Play /> {generate.isPending ? 'Generating…' : 'Generate scenario'}
            </button>
            <button type="button" className="tz-btn" disabled={!selected || navDl.isPending} onClick={() => navDl.mutate()} title="Download an ATT&CK Navigator v4 layer">
              <MapIcon /> {navDl.isPending ? 'Preparing…' : 'Navigator layer'}
            </button>
            <button type="button" className="tz-btn" disabled={!selected || detDl.isPending} onClick={() => detDl.mutate()} title="Download non-functional Sigma/YARA detection stubs">
              <Download /> {detDl.isPending ? 'Preparing…' : 'Detection stubs'}
            </button>
            <button type="button" className="tz-btn" disabled={!selected || gapsDl.isPending} onClick={() => gapsDl.mutate()} title="Download this actor's detection gaps (techniques with no ATT&CK detection strategy)">
              <Download /> {gapsDl.isPending ? 'Preparing…' : 'Detection gaps'}
            </button>
          </div>

          {generate.error ? <ErrorBlock title="Scenario generation failed" message={errMsg(generate.error, 'request failed')} /> : null}
          {navDl.error ? <ErrorBlock title="Navigator export failed" message={errMsg(navDl.error, 'request failed')} /> : null}
          {detDl.error ? <ErrorBlock title="Detection export failed" message={errMsg(detDl.error, 'request failed')} /> : null}
          {createdId && (
            <Callout tone="green">
              Scenario created.{' '}
              <Link href={`/purple-team/scenarios/${encodeURIComponent(createdId)}`}>Open scenario →</Link>
            </Callout>
          )}

          {isAdmin && capsQ.data && (
            <div className="tz-card" style={{ padding: 14 }}>
              <h3 className="tz-card-title" style={{ marginTop: 0 }}><Terminal style={{ verticalAlign: 'middle' }} /> Shellcode / exploit generation (admin)</h3>
              <p className="an-hint" style={{ marginTop: 0 }}>
                Payloads: {capsQ.data.payload_types.join(', ')}. Targets:{' '}
                {Object.entries(capsQ.data.targets).map(([os, arch]) => `${os} (${arch.join('/')})`).join(', ')}.
              </p>
              <Callout tone="amber" icon={AlertTriangle}>{capsQ.data.note}</Callout>
              <div className="an-stack" style={{ gap: 8, marginTop: 10 }}>
                <select className="tz-input" value={sc.analysis_id} onChange={(e) => setSc({ ...sc, analysis_id: e.target.value })} aria-label="Binary analysis">
                  <option value="">{analysesQ.isLoading ? 'Loading analyses…' : 'Select a binary analysis…'}</option>
                  {(analysesQ.data?.items ?? []).map((a) => (
                    <option key={a.analysis_id} value={a.analysis_id}>
                      {a.filename} — {a.status} ({a.analysis_id.slice(0, 8)})
                    </option>
                  ))}
                </select>
                <p className="an-hint" style={{ margin: 0 }}>
                  {analysesQ.data && analysesQ.data.items.length === 0
                    ? 'No analyses yet — upload a binary first.'
                    : 'Needs a confirmed finding; upload and analyse a binary first if it is not listed.'}{' '}
                  <Link href="/binary-analysis/upload">Upload a binary →</Link>
                </p>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <select className="tz-input" style={{ flex: 1, minWidth: 150 }} value={sc.type} onChange={(e) => setSc({ ...sc, type: e.target.value })} aria-label="Vulnerability type">
                    {['buffer_overflow', 'format_string', 'heap_overflow', 'use_after_free', 'integer_overflow'].map((t) => <option key={t} value={t}>{t}</option>)}
                  </select>
                  <input className="tz-input" style={{ flex: 1, minWidth: 110 }} placeholder="Address (0x…)" value={String(sc.address)} onChange={(e) => setSc({ ...sc, address: e.target.value })} aria-label="Address" />
                  <select className="tz-input" style={{ width: 120 }} value={sc.severity} onChange={(e) => setSc({ ...sc, severity: e.target.value })} aria-label="Severity">
                    {['low', 'medium', 'high', 'critical'].map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <select className="tz-input" style={{ width: 130 }} value={sc.evidence?.architecture} onChange={(e) => setSc({ ...sc, evidence: { ...sc.evidence, architecture: e.target.value } })} aria-label="Architecture">
                    {Object.values(capsQ.data.targets).flat().filter((v, i, a) => a.indexOf(v) === i).map((a) => <option key={a} value={a}>{a}</option>)}
                  </select>
                  <select className="tz-input" style={{ width: 130 }} value={sc.evidence?.platform} onChange={(e) => setSc({ ...sc, evidence: { ...sc.evidence, platform: e.target.value } })} aria-label="Platform">
                    {Object.keys(capsQ.data.targets).map((p) => <option key={p} value={p}>{p}</option>)}
                  </select>
                  <input className="tz-input" style={{ flex: 1, minWidth: 160 }} placeholder="Finding description" value={sc.description} onChange={(e) => setSc({ ...sc, description: e.target.value })} aria-label="Description" />
                </div>
                <div>
                  <button type="button" className="tz-btn tz-btn-primary" disabled={!sc.analysis_id || shellcodeMut.isPending} onClick={() => { if (confirmAuthorizedStrict('Generate an exploit/shellcode from this binary analysis.')) shellcodeMut.mutate(); }}>
                    <Terminal /> {shellcodeMut.isPending ? 'Generating…' : 'Generate shellcode'}
                  </button>
                </div>
                {shellcodeMut.error ? <ErrorBlock title="Generation refused" message={errMsg(shellcodeMut.error, 'request failed')} /> : null}
                {shellcodeMut.data && (
                  <Callout tone="green">
                    Exploit generated — id <b>{shellcodeMut.data.exploit_id}</b> saved to analysis {shellcodeMut.data.analysis_id}.
                  </Callout>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

export default ThreatActorPicker;
