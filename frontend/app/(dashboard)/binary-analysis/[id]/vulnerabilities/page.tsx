'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { ChevronRight, Shield } from 'lucide-react';
import { Fragment, use, useMemo, useState } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import Link from 'next/link';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { formatAddress } from '@/lib/utils/formatters';
import { Vulnerability, FuzzCrashRecord } from '@/types';
import { SandboxPanel } from '@/components/features/binary-analysis/SandboxPanel';
import {
  Card,
  CodeBlock,
  DetailTabs,
  EmptyBlock,
  ErrorBlock,
  SeverityChip,
  StripCell,
  Tag,
  TableSkeleton,
  errMsg,
} from '@/components/features/analysis-kit';

type Tier = 'confirmed' | 'needs_review' | 'suppressed';

const TIER_TABS: { id: Tier; label: string; hint: string }[] = [
  { id: 'confirmed', label: 'Confirmed', hint: 'Proven by the binary itself (header flags, imported unsafe API, W+X section).' },
  { id: 'needs_review', label: 'Needs review', hint: 'Specific evidence; confirm reachability or intent before acting.' },
  { id: 'suppressed', label: 'Hidden signals', hint: 'Capabilities and keyword signals. Not findings; shown for transparency only.' },
];

const TIER_TONE: Record<Tier, 'red' | 'amber' | undefined> = {
  confirmed: 'red',
  needs_review: 'amber',
  suppressed: undefined,
};

const tierOf = (v: Vulnerability): Tier =>
  v.confidence_tier === 'confirmed' || v.confidence_tier === 'suppressed' ? v.confidence_tier : 'needs_review';

// Mirrors siorf/api/routers/binary_analysis.py _EXPLOIT_SUPPORTED_TYPES /
// _EXPLOIT_TYPE_ALIASES - the backend rejects anything else, so don't offer
// a link the server will 422 on.
const EXPLOIT_TYPE_ALIASES: Record<string, string> = { stack_overflow: 'buffer_overflow', uaf: 'use_after_free' };
const EXPLOIT_SUPPORTED_TYPES = new Set(['buffer_overflow', 'format_string', 'heap_overflow', 'use_after_free']);
const exploitEligible = (v: Vulnerability): boolean => {
  if (tierOf(v) !== 'confirmed') return false;
  const type = EXPLOIT_TYPE_ALIASES[v.type?.toLowerCase?.() ?? ''] ?? v.type?.toLowerCase?.();
  return EXPLOIT_SUPPORTED_TYPES.has(type ?? '');
};

/** Sandbox crashes carry the crashing input; let the user save it for replay. */
function reproducerOf(v: Vulnerability): { b64: string; sha: string } | null {
  if (v.verification !== 'sandbox_replay' || !v.evidence) return null;
  try {
    const ev = JSON.parse(v.evidence);
    return ev?.input_b64 ? { b64: ev.input_b64, sha: String(ev.input_sha256 || 'input').slice(0, 12) } : null;
  } catch {
    return null;
  }
}

function downloadReproducer(b64: string, name: string) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `crash-${name}.bin`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const EXPLOITABILITY_SEVERITY: Record<string, 'critical' | 'high' | 'medium' | 'low'> = {
  exploitable: 'critical',
  probably_exploitable: 'high',
  probably_not_exploitable: 'low',
  unknown: 'medium',
};

const EXPLOITABILITY_LABEL: Record<string, string> = {
  exploitable: 'Exploitable',
  probably_exploitable: 'Probably Exploitable',
  probably_not_exploitable: 'Probably Not Exploitable',
  unknown: 'Unknown',
};

export default function VulnerabilitiesPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  // First get analysis status to determine if we should auto-refresh
  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const { data: vulnerabilities, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', params.id, 'vulnerabilities'],
    queryFn: () => binaryAnalysisApi.getVulnerabilities(params.id),
    retry: 2,
    refetchOnWindowFocus: false,
    // Auto-refresh every 2 seconds if analysis is still running
    refetchInterval: (query) => {
      const status = analysis?.status;
      return status === 'running' || status === 'paused' ? 2000 : false;
    },
  });

  const { data: fuzzResult } = useQuery({
    queryKey: ['binary-analysis', params.id, 'fuzz', 'results'],
    queryFn: () => binaryAnalysisApi.getFuzzingResults(params.id),
    retry: 0,
    refetchOnWindowFocus: false,
    // Fuzzing results are opt-in and may not exist for every analysis; a 404 is expected, not an error.
    throwOnError: false,
  });

  const vulnerabilitiesList = Array.isArray(vulnerabilities) ? vulnerabilities : [];
  const crashRecords = Array.isArray(fuzzResult?.crash_records) ? fuzzResult.crash_records : [];

  // Keep each item's index in the full API list: the exploit builder link
  // addresses findings by that index.
  const indexed = useMemo(
    () => vulnerabilitiesList.map((vuln: Vulnerability, index: number) => ({ vuln, index })),
    [vulnerabilitiesList]
  );
  const counts = useMemo(() => {
    const c: Record<Tier, number> = { confirmed: 0, needs_review: 0, suppressed: 0 };
    indexed.forEach(({ vuln }) => { c[tierOf(vuln)] += 1; });
    return c;
  }, [indexed]);
  const [selectedTier, setSelectedTier] = useState<Tier | null>(null);
  const [openRow, setOpenRow] = useState<number | null>(null);
  const activeTier: Tier = selectedTier ?? (counts.confirmed > 0 ? 'confirmed' : 'needs_review');
  const shown = indexed.filter(({ vuln }) => tierOf(vuln) === activeTier);
  const activeTab = TIER_TABS.find((t) => t.id === activeTier)!;
  const crit = indexed.filter(({ vuln }) => vuln.severity === 'critical' || vuln.severity === 'high').length;

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="vulnerabilities"
        analysis={analysis}
        crumb="Vulnerabilities"
        title="Vulnerabilities"
        icon={Shield}
        subtitle={`${counts.confirmed} confirmed · ${counts.needs_review} need review${counts.suppressed > 0 ? ` · ${counts.suppressed} hidden signals` : ''}`}
        extraCells={
          <>
            <StripCell label="Confirmed" sub="proven by the binary">
              <span style={counts.confirmed ? { color: 'var(--red)' } : undefined}>{isLoading ? '-' : counts.confirmed}</span>
            </StripCell>
            <StripCell label="High + critical" sub={`${counts.needs_review} need review`}>
              {isLoading ? '-' : crit}
            </StripCell>
          </>
        }
      />

      <Card
        title="Findings"
        icon={Shield}
        sub={activeTab.hint}
        bodyClass=""
      >
        <DetailTabs
          ariaLabel="Finding confidence"
          value={activeTier}
          onChange={(id) => {
            setSelectedTier(id as Tier);
            setOpenRow(null);
          }}
          tabs={TIER_TABS.map((t) => ({ id: t.id, label: t.label, count: counts[t.id] }))}
        />
        {isLoading ? (
          <TableSkeleton rows={6} cols={5} />
        ) : error ? (
          <ErrorBlock title="Could not load vulnerabilities" message={errMsg(error, 'Failed to load vulnerabilities')} onRetry={() => refetch()} />
        ) : shown.length === 0 ? (
          <EmptyBlock
            icon={Shield}
            title={`No ${activeTab.label.toLowerCase()} items`}
            text={
              analysis?.status === 'running' || analysis?.status === 'paused'
                ? 'Analysis is still in progress.'
                : 'Nothing in this category for this artifact. Static analysis cannot prove the absence of bugs.'
            }
          />
        ) : (
          <div className="an-table-wrap">
            <table className="tz-table is-min-760">
              <thead>
                <tr>
                  <th style={{ width: 28 }} aria-label="Expand" />
                  <th>Severity</th>
                  <th>Type</th>
                  <th>Description</th>
                  <th>Address</th>
                  <th className="tz-col-act" style={{ width: 150 }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {shown.map(({ vuln, index }) => {
                  const repro = reproducerOf(vuln);
                  const open = openRow === index;
                  const hasDetail = Boolean(vuln.evidence || vuln.recommendation || repro);
                  return (
                    <Fragment key={index}>
                      <tr
                        className="tz-row"
                        tabIndex={0}
                        aria-expanded={hasDetail ? open : undefined}
                        onClick={() => hasDetail && setOpenRow(open ? null : index)}
                        onKeyDown={(e) => {
                          if (hasDetail && (e.key === 'Enter' || e.key === ' ')) {
                            e.preventDefault();
                            setOpenRow(open ? null : index);
                          }
                        }}
                      >
                        <td style={{ paddingRight: 0 }}>
                          {hasDetail && (
                            <ChevronRight className="tz-muted" style={{ width: 14, height: 14, transform: open ? 'rotate(90deg)' : undefined, transition: 'transform .12s' }} aria-hidden />
                          )}
                        </td>
                        <td>
                          <SeverityChip severity={vuln.severity} />
                        </td>
                        <td style={{ maxWidth: 220 }}>
                          <span className="tz-cell-title" title={vuln.type}>{vuln.type}</span>
                          <span className="tz-cell-sub" style={{ display: 'flex', gap: 6, alignItems: 'center', overflow: 'visible' }}>
                            <Tag tone={TIER_TONE[tierOf(vuln)]}>{TIER_TABS.find((t) => t.id === tierOf(vuln))?.label}</Tag>
                            {vuln.cwe_id && <span className="tz-mono">{vuln.cwe_id}</span>}
                          </span>
                        </td>
                        <td style={{ maxWidth: 420 }}>
                          <span className="tz-ellipsis" title={vuln.description}>{vuln.description}</span>
                        </td>
                        <td className="tz-mono" style={{ color: 'var(--accent)' }}>{formatAddress(vuln.address)}</td>
                        <td className="tz-col-act" style={{ width: 150 }}>
                          {exploitEligible(vuln) ? (
                            <Link
                              href={`/binary-analysis/${params.id}/exploits?vuln_idx=${index}`}
                              className="an-link"
                              style={{ whiteSpace: 'nowrap', fontSize: 12.5 }}
                              onClick={(e) => e.stopPropagation()}
                            >
                              Exploit builder →
                            </Link>
                          ) : (
                            <span
                              className="tz-muted"
                              style={{ whiteSpace: 'nowrap', fontSize: 12.5, cursor: 'default' }}
                              title={
                                tierOf(vuln) !== 'confirmed'
                                  ? 'Not confirmed yet - review evidence/reachability before exploit generation.'
                                  : 'Exploit generation is not supported for this finding type.'
                              }
                            >
                              Review evidence
                            </span>
                          )}
                        </td>
                      </tr>
                      {open && hasDetail && (
                        <tr>
                          <td />
                          <td colSpan={5} style={{ background: 'rgb(var(--c-veil) / 0.02)' }}>
                            <div className="an-stack" style={{ gap: 10, padding: '4px 0' }}>
                              {vuln.description && <p className="tz-lead" style={{ fontSize: 13 }}>{vuln.description}</p>}
                              {vuln.recommendation && (
                                <div className="tz-note" data-tone="green">
                                  <b>Fix:</b> {vuln.recommendation}
                                </div>
                              )}
                              {repro && (
                                <div>
                                  <button type="button" className="tz-btn" onClick={() => downloadReproducer(repro.b64, repro.sha)}>
                                    Download crashing input
                                  </button>
                                </div>
                              )}
                              {vuln.evidence && (
                                <CodeBlock
                                  title="Evidence"
                                  code={vuln.evidence.length > 2000 ? `${vuln.evidence.slice(0, 2000)}…` : vuln.evidence}
                                  maxHeight={240}
                                />
                              )}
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
        )}
      </Card>

      <SandboxPanel analysisId={params.id} />

      {crashRecords.length > 0 && (
        <Card
          title="Emulation fuzzing output"
          sub={`${crashRecords.length} emulator fault(s) recorded. This mode mutates the file's own bytes and executes them without a loader or real input, so these faults are not findings and are not counted above.`}
        >
          <div className="an-stack" style={{ gap: 10 }}>
            {[...crashRecords]
              .sort((a, b) => {
                const order = ['exploitable', 'probably_exploitable', 'unknown', 'probably_not_exploitable'];
                const ai = order.indexOf(a.exploitability?.exploitability ?? 'unknown');
                const bi = order.indexOf(b.exploitability?.exploitability ?? 'unknown');
                return ai - bi;
              })
              .map((crash, index) => (
                <CrashCard key={`${crash.input_hash}-${index}`} analysisId={params.id} crash={crash} />
              ))}
          </div>
        </Card>
      )}
    </div>
  );
}

function CrashCard({ analysisId, crash }: { analysisId: string; crash: FuzzCrashRecord }) {
  const tier = crash.exploitability?.exploitability ?? 'unknown';

  const symbolicMutation = useMutation({
    mutationFn: () => binaryAnalysisApi.runSymbolicExecution(analysisId, crash.address_hex),
  });

  const aiSuggestionMutation = useMutation({
    mutationFn: () =>
      binaryAnalysisApi.suggestExploitPrimitive(
        crash as unknown as Record<string, unknown>,
        (crash.exploitability ?? {}) as unknown as Record<string, unknown>
      ),
  });

  const symbolicResult = symbolicMutation.data?.results;
  const aiSuggestion = aiSuggestionMutation.data;

  return (
    <div className="tz-sub-card" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div className="an-row" style={{ justifyContent: 'space-between' }}>
        <div className="an-row">
          <span className="tz-sev" data-sev={EXPLOITABILITY_SEVERITY[tier] ?? 'medium'}>{EXPLOITABILITY_LABEL[tier] ?? tier}</span>
          <span style={{ fontWeight: 500, fontSize: 13 }}>{crash.type}</span>
          {crash.exploitability?.controllable_pc && <Tag tone="red">controllable PC</Tag>}
        </div>
        <div className="an-row">
          <span className="tz-mono" style={{ color: 'var(--accent)' }}>{crash.address_hex}</span>
          <button type="button" className="tz-btn" onClick={() => symbolicMutation.mutate()} disabled={symbolicMutation.isPending}>
            {symbolicMutation.isPending ? 'Exploring paths…' : 'Generate reaching input'}
          </button>
          <button type="button" className="tz-btn" onClick={() => aiSuggestionMutation.mutate()} disabled={aiSuggestionMutation.isPending}>
            {aiSuggestionMutation.isPending ? 'Asking AI…' : 'AI suggestion'}
          </button>
        </div>
      </div>
      {crash.exploitability?.rationale && <p className="an-hint">{crash.exploitability.rationale}</p>}
      {aiSuggestion && !aiSuggestion.available && (
        <p className="an-hint">{aiSuggestion.message || 'Local LLM is not available for exploit primitive suggestions.'}</p>
      )}
      {aiSuggestion?.available && (
        <div className="tz-note" data-tone="accent">
          <b>AI suggestion ({aiSuggestion.confidence} confidence):</b> {aiSuggestion.suggested_technique}
          {aiSuggestion.rationale && <div className="tz-muted" style={{ marginTop: 4 }}>{aiSuggestion.rationale}</div>}
        </div>
      )}
      {symbolicMutation.isError && (
        <div className="tz-note" data-tone="red">
          {symbolicMutation.error instanceof Error ? symbolicMutation.error.message : 'Symbolic execution failed'}
        </div>
      )}
      {symbolicResult && symbolicResult.status === 'unavailable' && (
        <p className="an-hint">Symbolic execution is unavailable on this server (z3-solver not installed).</p>
      )}
      {symbolicResult && symbolicResult.status !== 'unavailable' && (
        <div className="an-stack" style={{ gap: 8 }}>
          <p className="an-hint">
            {symbolicResult.paths_explored} path(s) explored ({symbolicResult.status})
            {typeof symbolicResult.elapsed_seconds === 'number' && ` in ${symbolicResult.elapsed_seconds}s`}
          </p>
          {symbolicResult.satisfiable_paths.length === 0 ? (
            <p className="an-hint">No proven-reaching input found within the explored bound.</p>
          ) : (
            symbolicResult.satisfiable_paths.map((path, i) => (
              <CodeBlock key={i} title={`Reaching input ${i + 1}`} code={JSON.stringify(path.concrete_input, null, 2)} maxHeight={200} />
            ))
          )}
        </div>
      )}
    </div>
  );
}
