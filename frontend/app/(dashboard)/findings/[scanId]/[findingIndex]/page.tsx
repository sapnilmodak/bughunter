'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useFinding } from '@/lib/hooks/useFindings';
import { findingsApi, FindingComment } from '@/lib/api/findings';
import { NeonButton } from '@/components/ui/NeonButton';
import { RemediationGuide, RelatedFindingsGraph, WorkbenchTabs } from '@/components/features/findings';
import { HEADER_GUIDE, describeFinding, headerLines, humanizeVulnerability, isGenericDescription, isIncompleteCheck, missingHeaders, splitEvidence } from '@/components/features/findings/findingPresentation';
import { ConsoleHeader } from '@/components/console';
import { Card, CodeBlock, CopyButton, EmptyBlock, RelTime, SeverityChip, StatusDot, Tag, pretty } from '@/components/features/scans/TriageKit';
import { ProofCard } from '@/components/findings/ProofCard';
import { TransportEvidenceCard } from '@/components/findings/TransportEvidenceCard';
import { FindingWorkflowPanel } from '@/components/features/findings/workflow/FindingWorkflowPanel';
import { CreateJiraIssue } from '@/components/features/findings/CreateJiraIssue';
import { CampaignScope, useCampaignScope } from '@/components/features/scans/CampaignScope';
import { Modal } from '@/components/ui/Modal';
import { useUIStore } from '@/lib/store/uiStore';
import { useAuthStore } from '@/lib/store/authStore';
import { formatDate } from '@/lib/utils/formatters';
import { FindingSeverity, Finding, FindingStatus } from '@/types';
import { CheckCircle2, XCircle, AlertTriangle, MessageSquare, DatabaseZap, ShieldCheck, ShieldAlert, RotateCcw, FileJson, FileText, FlaskConical, Globe, ScrollText, Sparkles, Bug, Link2, Info, SearchX, Radar } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { Fragment, use, useEffect, useState } from 'react';

/** finding.evidence is `string | Record<string, any>` - narrow to the object shape before reading sub-fields. */
function evidenceObject(finding: { evidence?: string | Record<string, any> }): Record<string, any> {
  return finding.evidence && typeof finding.evidence === 'object' ? finding.evidence : {};
}

const LIFECYCLE_STATUSES: FindingStatus[] = [
  'open',
  'in-progress',
  'triaged',
  'accepted-risk',
  'false-positive',
  'fixed',
  'retest-needed',
  'verified',
  'revoke_recommended' as FindingStatus,
];

function statusLabel(status?: string) {
  return (status || 'open').replace(/_/g, '-').replace(/-/g, ' ');
}

function dueDateInputValue(timestamp?: number | null) {
  if (!timestamp) return '';
  return new Date(timestamp * 1000).toISOString().slice(0, 10);
}

function dueDateFromInput(value: string) {
  if (!value) return null;
  const timestamp = new Date(`${value}T23:59:59`).getTime();
  return Number.isFinite(timestamp) ? Math.floor(timestamp / 1000) : null;
}

function isOverdue(timestamp?: number | null) {
  return Boolean(timestamp && timestamp * 1000 < Date.now());
}

/** Mirrors siorf/api/routers/findings.py:_has_automated_evidence - whether the
 * scanner's own pipeline backs this finding up, independent of a human click. */
function hasAutomatedEvidence(finding: Record<string, any>): boolean {
  if (finding.proof?.assessment) return finding.proof.assessment.status === 'evidence_confirmed';
  const exploitValidation = (finding as any).exploit_validation;
  if (exploitValidation && typeof exploitValidation === 'object' && exploitValidation.confirmed) return true;
  if ((finding as any).poc_verified === true) return true;
  if ((finding as any).verification_error) return false;
  const responseStatus = (finding as any).proof?.redacted_response?.status_code;
  if (responseStatus !== null && responseStatus !== undefined) return true;
  return Boolean((finding as any).poc?.verification);
}

function CommentBlock({ comment, depth = 0 }: { comment: FindingComment; depth?: number }) {
  const queryClient = useQueryClient();
  const me = useAuthStore((s) => s.user);
  const canManage = Boolean(me && (me.user_id === comment.user_id || me.role === 'admin'));
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(comment.content);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['finding-comments'] });
  const saveMutation = useMutation({
    mutationFn: () => findingsApi.updateComment(comment.comment_id, draft.trim()),
    onSuccess: () => {
      setEditing(false);
      refresh();
    },
  });
  const deleteMutation = useMutation({
    mutationFn: () => findingsApi.deleteComment(comment.comment_id),
    onSuccess: refresh,
  });
  const edited = comment.updated_at && comment.created_at && comment.updated_at - comment.created_at > 1;
  return (
    <div style={depth ? { marginTop: 12, marginLeft: 12, paddingLeft: 12, borderLeft: '1px solid var(--hair-strong)' } : undefined}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, flexWrap: 'wrap', fontSize: 13 }}>
        <strong>{comment.username || comment.user_id}</strong>
        <RelTime value={comment.created_at} />
        {edited ? <span className="tz-muted" style={{ fontSize: 12 }}>(edited)</span> : null}
        {canManage && !editing && (
          <span style={{ marginLeft: 'auto', display: 'inline-flex', gap: 6 }}>
            {confirmDelete ? (
              <>
                <span className="tz-muted" style={{ fontSize: 12 }}>Delete this comment?</span>
                <button type="button" className="tz-btn" data-tone="danger" style={{ height: 24, fontSize: 11.5 }} disabled={deleteMutation.isPending} onClick={() => deleteMutation.mutate()}>
                  {deleteMutation.isPending ? 'Deleting...' : 'Delete'}
                </button>
                <button type="button" className="tz-btn" style={{ height: 24, fontSize: 11.5 }} onClick={() => setConfirmDelete(false)}>Cancel</button>
              </>
            ) : (
              <>
                <button type="button" className="tz-btn" style={{ height: 24, fontSize: 11.5 }} onClick={() => { setDraft(comment.content); setEditing(true); }}>Edit</button>
                <button type="button" className="tz-btn" style={{ height: 24, fontSize: 11.5 }} onClick={() => setConfirmDelete(true)}>Delete</button>
              </>
            )}
          </span>
        )}
      </div>
      {editing ? (
        <div style={{ marginTop: 6 }}>
          <textarea value={draft} onChange={(e) => setDraft(e.target.value)} rows={3} style={{ width: '100%' }} aria-label="Edit comment" />
          <div style={{ display: 'flex', gap: 8, marginTop: 6, alignItems: 'center' }}>
            <button type="button" className="tz-btn" data-tone="primary" disabled={!draft.trim() || saveMutation.isPending} onClick={() => saveMutation.mutate()}>
              {saveMutation.isPending ? 'Saving...' : 'Save'}
            </button>
            <button type="button" className="tz-btn" onClick={() => setEditing(false)}>Cancel</button>
            {saveMutation.isError && <span style={{ color: 'var(--amber)', fontSize: 12 }}>Could not save. Check permissions.</span>}
          </div>
        </div>
      ) : (
        <p className="tz-lead" style={{ marginTop: 4 }}>{comment.content}</p>
      )}
      {deleteMutation.isError && <p style={{ color: 'var(--amber)', fontSize: 12, margin: '4px 0 0' }}>Could not delete. Check permissions.</p>}
      {comment.replies?.map((r) => (
        <CommentBlock key={r.comment_id} comment={r} depth={depth + 1} />
      ))}
    </div>
  );
}

function SubHead({ children, tone }: { children: React.ReactNode; tone?: 'green' | 'red' }) {
  return (
    <span className="tz-label" style={tone ? { color: tone === 'green' ? 'var(--green)' : 'var(--red)' } : undefined}>
      {children}
    </span>
  );
}

/** Collapsed block for reference material that should not compete with the evidence. */
function Disclosure({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <details>
      <summary style={{ cursor: 'pointer', fontSize: 12.5, color: 'rgb(var(--c-muted))' }}>{label}</summary>
      <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 12 }}>{children}</div>
    </details>
  );
}

/** Triage evidence as a key/value list; scanner bookkeeping is kept behind a disclosure. */
function EvidenceView({ evidence }: { evidence: string | Record<string, any> }) {
  if (typeof evidence === 'string') return <CodeBlock title="Evidence" code={evidence} />;
  const { main, internal } = splitEvidence(evidence);
  const scalars = main.filter(([, v]) => typeof v !== 'object');
  const nested = main.filter(([, v]) => typeof v === 'object');
  const hasInternal = Object.keys(internal).length > 0;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {!main.length && <p className="tz-muted" style={{ margin: 0 }}>No additional evidence beyond what is shown above.</p>}
      {scalars.length > 0 && (
        <dl className="tz-kv" style={{ gridTemplateColumns: '150px minmax(0, 1fr)' }}>
          {scalars.map(([k, v]) => (
            <Fragment key={k}>
              <dt>{k.replace(/_/g, ' ')}</dt>
              <dd className="tz-mono">{String(v)}</dd>
            </Fragment>
          ))}
        </dl>
      )}
      {nested.map(([k, v]) => (
        <CodeBlock key={k} title={k.replace(/_/g, ' ')} code={pretty(v)} maxHeight={260} />
      ))}
      {hasInternal && (
        <Disclosure label="Raw scanner data">
          <CodeBlock title="Scanner internals" code={pretty(internal)} maxHeight={320} />
        </Disclosure>
      )}
    </div>
  );
}

const stepText = (step: unknown) => String(step).replace(/^\d+[.)]\s*/, '');

function PocBlock({ poc }: { poc: NonNullable<Finding['poc']> }) {
  const formats = Object.entries(poc.formats || {});
  const [format, setFormat] = useState(formats[0]?.[0] ?? '');
  const p = poc as any;
  const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);
  const confirm = list(p.confirm);
  const exploit = list(p.exploit);
  const manualSteps = list(p.manual_steps);
  const falsePositiveChecks = list(p.false_positive_check);
  // The hand-written guide is the better set of steps; the generated four-liner is only a fallback.
  const steps = manualSteps.length ? manualSteps : list(poc.steps);
  const summary = p.summary || (isGenericDescription(poc.description) ? '' : poc.description);
  const activeFormat = formats.find(([name]) => name === format) ?? formats[0];

  return (
    <Card title="How to verify" icon={FlaskConical}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        {p.source === 'auto_template' && (
          <div className="tz-note" data-tone="accent">
            Guide generated from the finding&apos;s recorded data — it is NOT proof. Follow the steps below and only
            mark the finding verified if you reproduce it yourself.
          </div>
        )}
        {summary && <p className="tz-lead">{summary}</p>}
        {confirm.length > 0 && (
          <div>
            <SubHead tone="green">Safe, read-only commands</SubHead>
            <CodeBlock title="Commands" code={confirm.join('\n')} />
            {p.expected && <p className="tz-muted" style={{ margin: '6px 0 0', fontSize: 12 }}>Expected: {p.expected}</p>}
          </div>
        )}
        {steps.length > 0 && (
          <div>
            <SubHead>Steps</SubHead>
            <ol className="tz-steps">{steps.map((s, i) => <li key={i}><span>{stepText(s)}</span></li>)}</ol>
          </div>
        )}
        {falsePositiveChecks.length > 0 && (
          <div>
            <SubHead>How to rule out a false positive</SubHead>
            <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13, lineHeight: 1.6, color: 'rgb(var(--c-text-2))' }}>
              {falsePositiveChecks.map((s, i) => <li key={i}>{s}</li>)}
            </ul>
          </div>
        )}
        {exploit.length > 0 && (
          <div>
            <SubHead tone="red">Exploit (authorized only{p.destructive ? ', destructive' : ''})</SubHead>
            <CodeBlock title="Commands" code={exploit.join('\n')} />
          </div>
        )}
        {activeFormat && (
          <Disclosure label="Request as code (curl, Python, HTTP, JavaScript)">
            <div className="tz-group" role="group" aria-label="Code format">
              {formats.map(([name]) => (
                <button key={name} type="button" className="tz-btn" data-tone={name === activeFormat[0] ? 'primary' : undefined} aria-pressed={name === activeFormat[0]} onClick={() => setFormat(name)}>
                  {name}
                </button>
              ))}
            </div>
            <CodeBlock title={activeFormat[0]} code={String(activeFormat[1])} maxHeight={280} />
          </Disclosure>
        )}
        {poc.evidence && (
          <Disclosure label="PoC evidence">
            <CodeBlock title="PoC evidence" code={pretty(poc.evidence)} maxHeight={240} />
          </Disclosure>
        )}
      </div>
    </Card>
  );
}

function HttpPanel({ kind, data }: { kind: 'request' | 'response'; data: Record<string, any> }) {
  const status = data.status_code;
  const statusTone = typeof status === 'number' ? (status >= 500 ? 'var(--red)' : status >= 400 ? 'var(--amber)' : 'var(--green)') : undefined;
  const filled = (v: unknown) => v !== undefined && v !== null && v !== '';
  const extra = kind === 'request'
    ? [filled(data.parameter) ? `parameter: ${data.parameter}` : '', filled(data.payload) ? `payload: ${pretty(data.payload)}` : '']
    : [];
  const text = [headerLines(data.headers), ...extra, filled(data.body) ? pretty(data.body) : ''].filter(Boolean).join('\n\n');
  const full = kind === 'request' ? `${data.method || 'GET'} ${data.url || ''}\n${text}`.trim() : `HTTP ${status ?? ''}\n${text}`.trim();
  return (
    <div className="tz-code">
      <div className="tz-code-head">
        <span className="tz-code-title">{kind === 'request' ? 'Request' : 'Response'}</span>
        <CopyButton text={full} />
      </div>
      {kind === 'request' ? (
        <div className="tz-http-line">
          <span className="tz-method">{String(data.method || 'GET')}</span>
          <span>{String(data.url || '')}</span>
        </div>
      ) : (
        <div className="tz-http-line">
          <span className="tz-code-status" style={{ color: statusTone }}>{status ?? '—'}</span>
          <span className="tz-muted">{status ? 'response status' : 'no response status recorded'}</span>
        </div>
      )}
      <pre style={{ maxHeight: 280 }}>{text || (kind === 'request' ? 'No headers or body recorded.' : 'No headers or body captured.')}</pre>
    </div>
  );
}

/** Merge two records, ignoring blank values so a captured value is never overwritten by an empty one. */
function mergeFilled(...parts: Array<Record<string, any> | undefined>): Record<string, any> {
  const out: Record<string, any> = {};
  for (const part of parts) {
    for (const [k, v] of Object.entries(part || {})) {
      if (v !== undefined && v !== null && v !== '' && !(typeof v === 'object' && !Object.keys(v).length)) out[k] = v;
    }
  }
  return out;
}

function NextGenActions({ scanId, findingIndex }: { scanId: string; findingIndex: number }) {
  const queryClient = useQueryClient();
  const [narrative, setNarrative] = useState<{ text: string; source: string; available: boolean } | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [intel, setIntel] = useState<Record<string, any> | null>(null);
  const [shot, setShot] = useState<string | null>(null);
  const [shotError, setShotError] = useState<string | null>(null);

  const narrativeMut = useMutation({
    mutationFn: () => findingsApi.generateNarrative(scanId, findingIndex),
    onSuccess: (d) => setNarrative(d),
  });
  const verifyMut = useMutation({
    mutationFn: () => findingsApi.activeVerify(scanId, findingIndex),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['finding', scanId, findingIndex] }),
  });
  const intelMut = useMutation({
    mutationFn: () => findingsApi.exploitIntel(scanId, findingIndex),
    onSuccess: (d) => setIntel(d.exploit_intel || null),
  });
  const shotMut = useMutation({
    mutationFn: () => findingsApi.captureScreenshot(scanId, findingIndex),
    onSuccess: (blob) => { setShotError(null); setShot(URL.createObjectURL(blob)); },
    onError: (e: any) => setShotError(String(e?.response?.data?.detail || e?.message || e)),
  });

  const download = async () => {
    setDownloading(true);
    try {
      const blob = await findingsApi.downloadReproBundle(scanId, findingIndex);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `repro-${scanId}-${findingIndex}.zip`;
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setDownloading(false);
    }
  };

  const av = verifyMut.data?.active_verification;
  const avTone = av ? (av.confirmed === true ? 'green' : av.confirmed === false ? 'amber' : undefined) : undefined;

  return (
    <Card title="Next-gen verification & exploit" icon={FlaskConical}>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>
        <button type="button" className="tz-btn" data-tone="primary" disabled={verifyMut.isPending}
          onClick={() => verifyMut.mutate()}>
          <FlaskConical style={{ width: 15, height: 15 }} /> {verifyMut.isPending ? 'Running safe check…' : 'Run safe verification'}
        </button>
        <button type="button" className="tz-btn" disabled={narrativeMut.isPending}
          onClick={() => narrativeMut.mutate()}>
          <Sparkles style={{ width: 15, height: 15 }} /> {narrativeMut.isPending ? 'Explaining…' : 'Explain (local AI)'}
        </button>
        <button type="button" className="tz-btn" disabled={downloading} onClick={download}>
          <FileText style={{ width: 15, height: 15 }} /> {downloading ? 'Preparing…' : 'Download repro bundle'}
        </button>
        <button type="button" className="tz-btn" disabled={intelMut.isPending} onClick={() => intelMut.mutate()}>
          <Bug style={{ width: 15, height: 15 }} /> {intelMut.isPending ? 'Matching…' : 'Exploit intel (CVE/ExploitDB)'}
        </button>
        <button type="button" className="tz-btn" disabled={shotMut.isPending} onClick={() => shotMut.mutate()}>
          <Globe style={{ width: 15, height: 15 }} /> {shotMut.isPending ? 'Capturing…' : 'Screenshot proof'}
        </button>
      </div>

      <p className="tz-muted" style={{ fontSize: 11.5, margin: '0 0 12px' }}>
        Safe verification re-runs this finding&apos;s own read-only check against the authorized target and records the live result. Explanation is written by the local model — nothing leaves this host.
      </p>

      {verifyMut.isError && <p className="tz-muted" style={{ color: 'var(--red, #f87171)', fontSize: 12 }}>Verification failed: {String((verifyMut.error as any)?.message || verifyMut.error)}</p>}
      {av && (
        <div style={{ marginBottom: 12 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
            <Tag tone={avTone}>{av.confirmed === true ? 'Confirmed live' : av.confirmed === false ? 'Not confirmed' : 'Replayed — manual review'}</Tag>
            <span className="tz-muted" style={{ fontSize: 12 }}>signal: {av.signal} · {av.duration_ms}ms · read-only</span>
          </div>
          {av.note && <p style={{ fontSize: 13, margin: '0 0 6px' }}>{av.note}</p>}
          {av.evidence && <CodeBlock title="Live evidence" code={pretty(av.evidence)} maxHeight={220} />}
        </div>
      )}

      {narrative && (
        <div style={{ marginBottom: 12 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
            <Tag tone={narrative.source === 'local_llm' ? 'green' : undefined}>{narrative.source === 'local_llm' ? 'Local AI' : 'Template (AI offline)'}</Tag>
          </div>
          <CodeBlock title="Analyst briefing" code={narrative.text} maxHeight={260} />
        </div>
      )}

      {intel && (
        <div style={{ marginBottom: 12 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6, flexWrap: 'wrap' }}>
            <Tag tone="amber">Exploit intel</Tag>
            {intel.exploitability && <span className="tz-muted" style={{ fontSize: 12 }}>exploitability: {String(intel.exploitability?.score ?? intel.exploitability?.tier ?? '')}</span>}
            {Array.isArray(intel.matches) && <span className="tz-muted" style={{ fontSize: 12 }}>· {intel.matches.length} ExploitDB match(es)</span>}
          </div>
          <CodeBlock title="Exploit intelligence (local brain)" code={pretty(intel)} maxHeight={320} />
        </div>
      )}

      {shotError && <p className="tz-muted" style={{ color: 'var(--amber, #fbbf24)', fontSize: 12 }}>Screenshot: {shotError}</p>}
      {shot && (
        <div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
            <Tag tone="green">Screenshot proof</Tag>
          </div>
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src={shot} alt="Finding endpoint screenshot" style={{ maxWidth: '100%', borderRadius: 8, border: '1px solid var(--hair, #334155)' }} />
        </div>
      )}
    </Card>
  );
}

function AttackChainCard({ scanId }: { scanId: string }) {
  const queryClient = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: ['attack-chain', scanId],
    queryFn: () => findingsApi.attackChain(scanId),
  });
  const [triage, setTriage] = useState<any>(null);
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [oob, setOob] = useState<any>(null);

  const triageMut = useMutation({
    mutationFn: () => findingsApi.aiTriage(scanId),
    onSuccess: (d) => setTriage(d),
  });
  const verifyMut = useMutation({
    mutationFn: () => findingsApi.autoVerifyScan(scanId),
    onSuccess: (d) => {
      setVerifyMsg(`Verified ${d.verified}, confirmed ${d.confirmed} live, skipped ${d.skipped}.`);
      queryClient.invalidateQueries({ queryKey: ['attack-chain', scanId] });
    },
    onError: (e: any) => setVerifyMsg(String(e?.response?.data?.detail || e?.message || e)),
  });
  const oobMut = useMutation({
    mutationFn: () => findingsApi.oobScan(scanId),
    onSuccess: (d) => setOob(d),
    onError: (e: any) => setOob({ available: false, reason: String(e?.response?.data?.detail || e?.message || e), confirmed: [] }),
  });

  if (isLoading || !data) return null;
  const tone = data.confidence === 'high' ? 'green' : data.confidence === 'medium' ? 'amber' : undefined;
  const hasChain = (data.chain?.length ?? 0) > 0;

  return (
    <Card title="Scan attack chain & triage" icon={Link2}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 10, flexWrap: 'wrap' }}>
        {hasChain && <Tag tone={tone}>confidence: {data.confidence}</Tag>}
        <span className="tz-muted" style={{ fontSize: 12 }}>{data.finding_count} finding(s) across {data.stages?.length ?? 0} stage(s)</span>
      </div>

      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
        <button type="button" className="tz-btn" data-tone="primary" disabled={verifyMut.isPending} onClick={() => verifyMut.mutate()}>
          <FlaskConical style={{ width: 15, height: 15 }} /> {verifyMut.isPending ? 'Verifying scan…' : 'Auto-verify scan (safe)'}
        </button>
        <button type="button" className="tz-btn" disabled={triageMut.isPending} onClick={() => triageMut.mutate()}>
          <Sparkles style={{ width: 15, height: 15 }} /> {triageMut.isPending ? 'Triaging…' : 'AI triage (local)'}
        </button>
        <button type="button" className="tz-btn" disabled={oobMut.isPending} onClick={() => oobMut.mutate()}>
          <Radar style={{ width: 15, height: 15 }} /> {oobMut.isPending ? 'OOB probing…' : 'OOB blind-vuln scan'}
        </button>
      </div>
      <p className="tz-muted" style={{ fontSize: 11.5, margin: '0 0 12px' }}>
        Auto-verify re-runs each confirmable finding&apos;s read-only check against the authorized target and marks live-confirmed ones. AI triage ranks by exploitability and writes an exec summary locally.
      </p>
      {verifyMsg && <p style={{ fontSize: 12.5, marginBottom: 10 }}>{verifyMsg}</p>}

      {hasChain && (
        <>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', marginBottom: 12 }}>
            {data.chain.map((c, i) => (
              <Fragment key={i}>
                <span style={{ fontSize: 12.5, padding: '4px 10px', borderRadius: 6, border: '1px solid var(--hair, #334155)' }}>
                  <b>{String(c.vuln_class)}</b>{c.confirmed ? ' ✓' : ''}
                </span>
                {i < data.chain.length - 1 && <span className="tz-muted">→</span>}
              </Fragment>
            ))}
          </div>
          <CodeBlock title="Kill-chain narrative" code={data.narrative} maxHeight={240} />
        </>
      )}

      {triage && (
        <div style={{ marginTop: 12 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
            <Tag tone={triage.source === 'local_llm' ? 'green' : undefined}>{triage.source === 'local_llm' ? 'Local AI triage' : 'Triage (template)'}</Tag>
          </div>
          <CodeBlock title="Executive summary" code={triage.summary} maxHeight={200} />
        </div>
      )}

      {oob && (
        <div style={{ marginTop: 12 }}>
          {!oob.available ? (
            <p className="tz-muted" style={{ fontSize: 12 }}>OOB scan unavailable: {oob.reason || 'no Interactsh server configured'}</p>
          ) : (oob.confirmed?.length ?? 0) === 0 ? (
            <p className="tz-muted" style={{ fontSize: 12.5 }}>OOB: no blind callback ({oob.sent} payload(s) sent across {oob.parameters_tested} param(s)). No blind SSRF/RCE/XXE/SQLi observed.</p>
          ) : (
            <>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
                <Tag tone="red">{oob.confirmed.length} blind vuln confirmed (OOB callback)</Tag>
              </div>
              {oob.confirmed.map((c: any, i: number) => (
                <div key={i} style={{ fontSize: 12.5, marginBottom: 3 }}>
                  <span className="tz-tag" style={{ borderColor: '#f87171' }}>{c.payload_class}</span>{' '}
                  param <span className="tz-mono">{c.parameter}</span> — {c.evidence}
                </div>
              ))}
            </>
          )}
        </div>
      )}
    </Card>
  );
}

export default function FindingDetailPage({
  params: paramsPromise,
}: {
  params: Promise<{ scanId: string; findingIndex: string }>;
}) {
  const params = use(paramsPromise);
  const router = useRouter();
  const queryClient = useQueryClient();
  const addToast = useUIStore((state) => state.addToast);
  // parseInt on a malformed URL segment (e.g. /findings/scan123/abc) used
  // to silently produce NaN here with no guard, which then flowed into
  // useFinding/getRelated/listComments/createComment as a query key and API
  // param — those calls just failed and the page fell through to the
  // generic "Finding not found" state, indistinguishable from a real 404
  // for a valid-but-missing index. useFinding itself now rejects a
  // non-integer/negative index (see its NaN guard), so passing NaN through
  // here is safe — the query simply won't run — but we still track
  // validity explicitly to show a clearer message than "Finding not found".
  const parsedFindingIndex = parseInt(params.findingIndex, 10);
  const hasValidFindingIndex = Number.isInteger(parsedFindingIndex) && parsedFindingIndex >= 0;
  const findingIndex = parsedFindingIndex;
  const { finding, isLoading, verify, isVerifying } = useFinding(params.scanId, findingIndex);
  const [verificationStatus, setVerificationStatus] = useState<boolean | null>(null);
  const [commentDraft, setCommentDraft] = useState('');
  const [lifecycleStatus, setLifecycleStatus] = useState<FindingStatus>('open');
  const [owner, setOwner] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [slaPolicy, setSlaPolicy] = useState('');
  const [riskReason, setRiskReason] = useState('');
  const [resolutionSummary, setResolutionSummary] = useState('');
  const [tags, setTags] = useState('');
  const [revocationChecklist, setRevocationChecklist] = useState('');

  // Fetch related findings
  const { data: relatedFindings } = useQuery({
    queryKey: ['finding-related', params.scanId, findingIndex],
    queryFn: () => findingsApi.getRelated(params.scanId, findingIndex),
    enabled: !!finding,
  });

  const commentsQuery = useQuery({
    queryKey: ['finding-comments', params.scanId, findingIndex],
    queryFn: () => findingsApi.listComments(params.scanId, findingIndex),
    enabled: !!finding,
  });

  const addCommentMutation = useMutation({
    mutationFn: (content: string) => findingsApi.createComment(params.scanId, findingIndex, content),
    onSuccess: () => {
      setCommentDraft('');
      queryClient.invalidateQueries({ queryKey: ['finding-comments', params.scanId, findingIndex] });
    },
  });

  const lifecycleMutation = useMutation({
    mutationFn: () => {
      const checklist = revocationChecklist
        .split('\n')
        .map((step) => step.trim())
        .filter(Boolean);
      return findingsApi.updateStatus(params.scanId, findingIndex, {
        status: lifecycleStatus,
        owner: owner.trim() || undefined,
        due_date: dueDateFromInput(dueDate),
        sla_policy: slaPolicy.trim() || undefined,
        risk_acceptance_reason: riskReason.trim() || undefined,
        resolution_summary: resolutionSummary.trim() || undefined,
        tags: tags
          .split(',')
          .map((tag) => tag.trim())
          .filter(Boolean),
        revocation_checklist:
          lifecycleStatus === 'revoke_recommended' ? checklist : checklist.length ? checklist : undefined,
        comment:
          lifecycleStatus === 'revoke_recommended' && !checklist.length
            ? resolutionSummary.trim() || undefined
            : undefined,
      });
    },
    onSuccess: () => {
      addToast('Finding lifecycle updated.', 'success');
      queryClient.invalidateQueries({ queryKey: ['finding', params.scanId, findingIndex] });
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      queryClient.invalidateQueries({ queryKey: ['findings-workflow'] });
    },
    onError: (error: any) => {
      addToast(error?.message || 'Failed to update finding lifecycle.', 'error');
    },
  });

  const campaignScope = useCampaignScope();

  const retestMutation = useMutation({
    mutationFn: () =>
      findingsApi.retest(params.scanId, findingIndex, {
        reason: resolutionSummary.trim() || 'Analyst requested retest from finding detail',
        profile: 'quick',
        start_scan: true,
        ...(campaignScope.selection ? { campaign_id: campaignScope.selection.campaignId } : {}),
      }, campaignScope.selection?.workspaceId),
    onSuccess: (result) => {
      const suffix = result.retest_scan_id
        ? ` Retest scan: ${result.retest_scan_id}`
        : result.scan_error
        ? ` Scan not started: ${result.scan_error}`
        : '';
      addToast(`Retest requested.${suffix}`, result.scan_error ? 'warning' : 'success');
      queryClient.invalidateQueries({ queryKey: ['finding', params.scanId, findingIndex] });
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      queryClient.invalidateQueries({ queryKey: ['findings-workflow'] });
    },
    onError: (error: any) => {
      addToast(error?.message || 'Failed to request retest.', 'error');
    },
  });

  const replayBundleMutation = useMutation({
    mutationFn: () => findingsApi.replayBundle(params.scanId, findingIndex),
    onSuccess: (bundle) => {
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${bundle.bundle_id}.json`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      addToast('Bundle exported.', 'success');
    },
    onError: (error: any) => {
      addToast(error?.message || 'Failed to export bundle.', 'error');
    },
  });

  useEffect(() => {
    if (!finding) return;
    const lifecycle = finding.lifecycle || {};
    setLifecycleStatus((lifecycle.status || finding.status || 'open') as FindingStatus);
    setOwner(String(lifecycle.owner || finding.owner || ''));
    setDueDate(dueDateInputValue(lifecycle.due_date ?? finding.due_date));
    setSlaPolicy(String(lifecycle.sla_policy || finding.sla_policy || ''));
    setRiskReason(String(lifecycle.risk_acceptance_reason || ''));
    setResolutionSummary(String(lifecycle.resolution_summary || ''));
    setTags((lifecycle.tags || []).join(', '));
    setRevocationChecklist((lifecycle.revocation_checklist || []).join('\n'));
  }, [finding]);

  const [verifyModalOpen, setVerifyModalOpen] = useState(false);
  const [verifyNotes, setVerifyNotes] = useState('');

  const submitVerify = async (verified: boolean, notes: string) => {
    try {
      await verify({ verified, notes });
      setVerificationStatus(verified);
      setVerifyModalOpen(false);
      setVerifyNotes('');
    } catch (error: any) {
      // Previously console.error only — a transient network blip made the
      // Verify/False Positive buttons appear to silently do nothing, with
      // no visible error or retry affordance for the user.
      addToast(error?.message || 'Failed to update verification status. Please try again.', 'error');
    }
  };

  const handleVerify = async (verified: boolean) => {
    // Marking verified=true with no automated proof (no captured response,
    // no confirmed exploit_validation/poc replay) now requires the human's
    // own justification server-side - see _has_automated_evidence in
    // siorf/api/routers/findings.py. Ask for it up front instead of letting
    // the API 400 with no way to enter notes.
    if (verified && finding && !hasAutomatedEvidence(finding)) {
      setVerifyModalOpen(true);
      return;
    }
    await submitVerify(verified, '');
  };

  const handleLifecycleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    if (lifecycleStatus === 'accepted-risk' && !riskReason.trim() && !commentDraft.trim()) {
      addToast('A reason is required to accept the risk.', 'error');
      return;
    }
    if (lifecycleStatus === 'revoke_recommended') {
      const checklist = revocationChecklist
        .split('\n')
        .map((step) => step.trim())
        .filter(Boolean);
      if (!checklist.length && !resolutionSummary.trim() && !commentDraft.trim()) {
        addToast('Revoke recommended requires a checklist or resolution summary.', 'error');
        return;
      }
    }
    lifecycleMutation.mutate();
  };

  if (!hasValidFindingIndex) {
    return (
      <div className="tz-card">
        <EmptyBlock icon={SearchX} title="Invalid finding link" text="The finding index in this URL isn't valid.">
          <NeonButton onClick={() => router.push('/findings')}>Back to Findings</NeonButton>
        </EmptyBlock>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="console-stack" aria-busy="true" aria-label="Loading finding">
        <div className="tz-layout">
          <div className="tz-card"><div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>{Array.from({ length: 7 }).map((_, i) => <span key={i} className="tz-skel" style={{ width: `${55 + ((i * 13) % 40)}%` }} />)}</div></div>
          <div className="tz-card"><div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>{Array.from({ length: 5 }).map((_, i) => <span key={i} className="tz-skel" style={{ width: `${55 + ((i * 13) % 40)}%` }} />)}</div></div>
        </div>
      </div>
    );
  }

  if (!finding) {
    return (
      <div className="tz-card">
        <EmptyBlock icon={SearchX} title="Finding not found" text="It may have been deleted, or the link is incorrect.">
          <NeonButton onClick={() => router.push('/findings')}>Back to Findings</NeonButton>
        </EmptyBlock>
      </div>
    );
  }


  const ev = evidenceObject(finding);
  const lifecycleStatusNow = finding.lifecycle?.status || finding.status;
  const dueTs = (finding.lifecycle?.due_date ?? finding.due_date) as number | null | undefined;
  const ownerNow = finding.lifecycle?.owner || finding.owner;
  const rawConf = ev.confidence ?? finding.proof?.confidence;
  const confidenceText =
    typeof rawConf === 'number' ? `${Math.round((rawConf <= 1 ? rawConf * 100 : rawConf))}%` : rawConf ? String(rawConf) : null;
  const cweText = ev.cwe ? String(ev.cwe) : null;
  const owaspText = ev.owasp ? String(ev.owasp) : null;
  const cvssScore = finding.cvss ? (finding.cvss.environmental_score ?? finding.cvss.base_score ?? null) : null;
  const llmVerdictTop = ev.llm_verdict || finding.triage?.llm_verdict;
  const detailPoc = finding.poc || (ev as any).poc;
  const assessment = finding.proof?.assessment;
  const requestData = mergeFilled(finding.proof?.redacted_request, finding.request as Record<string, any> | undefined);
  const responseData = mergeFilled(finding.proof?.redacted_response, finding.response as Record<string, any> | undefined);
  const title = humanizeVulnerability(finding.vulnerability);
  const headersMissing = missingHeaders(ev);
  const incomplete = isIncompleteCheck(finding.vulnerability, ev);
  const fixText: string = String((detailPoc as any)?.fix || ev.remediation || '');
  const impactText: string = String((detailPoc as any)?.impact || '');
  const remediationSteps: string[] = Array.isArray(finding.remediation?.steps) ? finding.remediation.steps : [];
  // The API fills a missing timestamp with the request time, so prefer the moment the scanner recorded.
  const recordedAt = typeof ev.attack_proof?.generated_at === 'number' ? ev.attack_proof.generated_at : null;
  const detectedAt = recordedAt ?? finding.created_at;
  const exploitConfirmed = finding.poc_verified === true || Boolean(finding.exploit_validation?.confirmed);
  // A 0.0 score on a medium/high finding is a scoring gap, not a "no risk" result.
  const cvssUsable = typeof cvssScore === 'number' && (cvssScore > 0 || ['info', 'none'].includes(String(finding.severity).toLowerCase()));

  return (
    <div className="console-stack">
      {/* Header */}
      <ConsoleHeader
        crumbs={['Findings', 'Detail']}
        title={title}
        subtitle={finding.endpoint ? <span className="font-code">{finding.endpoint}</span> : undefined}
        pills={
          <>
            <SeverityChip severity={finding.severity} />
            <StatusDot status={lifecycleStatusNow} />
            {(finding as any).verification_method === 'manual_attestation_no_automated_proof' && (
              <Tag tone="amber">Manually attested — no automated proof</Tag>
            )}
            {!assessment && (exploitConfirmed ? <Tag tone="green">Exploit confirmed</Tag> : <Tag>Not exploit-confirmed</Tag>)}
            {!assessment && finding.exploit_validation?.evidence?.confidence_tier === 'behavioral' && <Tag tone="green">Behavioral proof</Tag>}
            {!assessment && finding.exploit_validation?.evidence?.confidence_tier === 'keyword_match' && <Tag>Keyword match only</Tag>}
            {llmVerdictTop && (
              <Tag tone={llmVerdictTop === 'confirmed' ? 'green' : llmVerdictTop === 'false_positive' ? undefined : 'amber'}>
                {llmVerdictTop === 'confirmed' ? 'AI Confirmed' : llmVerdictTop === 'false_positive' ? 'AI: Likely False Positive' : 'AI: Uncertain'}
              </Tag>
            )}
            {ev.ai_generated && <Tag tone="blue">AI-Generated Payload</Tag>}
          </>
        }
        actions={
          <>
            <NeonButton variant="secondary" onClick={() => replayBundleMutation.mutate()} isLoading={replayBundleMutation.isPending}>
              <FileJson className="w-4 h-4 mr-2" />
              {assessment ? 'Export Evidence' : 'Replay Bundle'}
            </NeonButton>
            <CreateJiraIssue scanId={params.scanId} findingIndex={findingIndex} finding={finding as any} />
            <NeonButton variant="secondary" onClick={() => retestMutation.mutate()} isLoading={retestMutation.isPending}>
              <RotateCcw className="w-4 h-4 mr-2" />
              Retest
            </NeonButton>
            {finding.verified === undefined && (
              <>
                <NeonButton variant="secondary" onClick={() => handleVerify(true)} isLoading={isVerifying}>
                  <CheckCircle2 className="w-4 h-4 mr-2" />
                  Verify
                </NeonButton>
                <NeonButton variant="danger" onClick={() => handleVerify(false)} isLoading={isVerifying}>
                  <XCircle className="w-4 h-4 mr-2" />
                  False Positive
                </NeonButton>
              </>
            )}
            {finding.verified === true && (
              <Tag tone="green">
                <CheckCircle2 style={{ width: 12, height: 12, marginRight: 4 }} />
                Verified
              </Tag>
            )}
            {finding.verified === false && (
              <Tag tone="amber">
                <AlertTriangle style={{ width: 12, height: 12, marginRight: 4 }} />
                False Positive
              </Tag>
            )}
          </>
        }
      />

      <div className="tz-layout">
        <div className="tz-stack">
          <Card title="What was found" icon={FileText}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {incomplete && (
                <div className="tz-note" data-tone="amber">
                  This check did not complete, so it is not a confirmed vulnerability. Fix the connection problem and retest.
                </div>
              )}
              <p className="tz-lead">{assessment?.summary ?? describeFinding(finding, ev)}</p>
              {headersMissing.length > 0 && (
                <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
                  {headersMissing.map((name) => {
                    const guide = HEADER_GUIDE[name.toLowerCase()];
                    return (
                      <li key={name} style={{ padding: '9px 0', borderTop: '1px solid var(--hair)', overflowWrap: 'anywhere' }}>
                        <div className="tz-mono" style={{ fontWeight: 600 }}>{name}</div>
                        <div style={{ fontSize: 12.5, marginTop: 3 }}>{guide ? guide.why : 'Not present in the response.'}</div>
                        {guide && <div className="tz-mono tz-muted" style={{ fontSize: 11.5, marginTop: 3 }}>Suggested: {name}: {guide.value}</div>}
                      </li>
                    );
                  })}
                </ul>
              )}
              {((!assessment && impactText) || fixText) && (
                <div className="tz-grid2">
                  {!assessment && impactText && <div><SubHead>Impact</SubHead><p className="tz-lead">{impactText}</p></div>}
                  {fixText && <div><SubHead tone="green">How to fix</SubHead><p className="tz-lead">{fixText}</p></div>}
                </div>
              )}
            </div>
          </Card>

          {assessment && <TransportEvidenceCard assessment={assessment} />}

          {!assessment && (Boolean(finding.request) || Boolean(finding.response) || Boolean(finding.proof)) && (
            <Card title="Request and response" icon={Globe}>
              <div className="tz-grid2">
                <HttpPanel kind="request" data={requestData} />
                <HttpPanel kind="response" data={responseData} />
              </div>
            </Card>
          )}

          {(() => {
            const llmVerdict = ev.llm_verdict || finding.triage?.llm_verdict;
            const llmReason = ev.llm_reason || finding.triage?.llm_reason;
            const llmConfidence = ev.llm_confidence ?? finding.triage?.triage_score;
            const triageSource = finding.triage?.source;
            // Renders whenever any triage signal ran - not just the LLM judge.
            if (!llmVerdict && !triageSource) return null;
            // Older records carry "+ml" even though no model had been trained.
            const usedTrainedModel = Boolean(triageSource?.includes('+ml-model'));
            const usedLlm = Boolean(triageSource?.includes('+llm'));
            return (
              <Card title="AI Triage (Airgapped)" icon={Sparkles}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div className="tz-group">
                    {llmVerdict && (
                      <>
                        <span className="tz-muted">Verdict:</span>
                        <strong style={{ textTransform: 'capitalize' }}>{llmVerdict.replace('_', ' ')}</strong>
                      </>
                    )}
                    {typeof llmConfidence === 'number' && <span className="tz-muted">({Math.round(llmConfidence * 100)}% confidence)</span>}
                    {usedTrainedModel && <Tag tone="blue">Trained ML model</Tag>}
                    {usedLlm && <Tag tone="green">Local LLM reviewed</Tag>}
                  </div>
                  {llmReason && <p className="tz-lead">{llmReason}</p>}
                  {triageSource && <span className="tz-muted tz-mono" style={{ fontSize: 11.5 }}>source: {triageSource}</span>}
                </div>
              </Card>
            );
          })()}

          {!assessment && finding.evidence && (
            <Card
              title="Evidence"
              icon={ScrollText}
              aside={
                typeof finding.evidence === 'object' && finding.evidence.version_match?.matched ? (
                  <Tag tone={finding.evidence.version_match.match_type === 'exact_version_in_range' ? 'green' : undefined}>
                    {finding.evidence.version_match.match_type === 'exact_version_in_range'
                      ? `Exact version match: ${finding.evidence.version_match.cve_id}`
                      : `Product match: ${finding.evidence.version_match.cve_id}`}
                  </Tag>
                ) : undefined
              }
            >
              <EvidenceView evidence={finding.evidence} />
            </Card>
          )}

          {!assessment && detailPoc ? <PocBlock key={`${params.scanId}-${findingIndex}`} poc={detailPoc} /> : null}

          <NextGenActions scanId={params.scanId} findingIndex={findingIndex} />

          <AttackChainCard scanId={params.scanId} />


          {!assessment && finding.proof && !incomplete && <ProofCard proof={finding.proof} scanId={params.scanId} findingIndex={findingIndex} />}

          {!assessment && finding.exploit_validation && finding.exploit_validation.tested === false && !finding.exploit_validation.evidence && (
            <Card title="Exploit Validation" icon={ShieldCheck}>
              <p className="tz-lead">
                Automatic replay was not run{finding.exploit_validation.reason ? `: ${finding.exploit_validation.reason}.` : '.'} This is not a pass or a fail; use the verification steps above.
              </p>
            </Card>
          )}

          {!assessment && finding.exploit_validation && !(finding.exploit_validation.tested === false && !finding.exploit_validation.evidence) && (
            <Card
              title="Exploit Validation"
              icon={ShieldCheck}
              aside={
                finding.exploit_validation.evidence?.confidence_tier === 'behavioral' ? (
                  <Tag tone="green">Behavioral proof</Tag>
                ) : finding.exploit_validation.evidence?.confidence_tier === 'keyword_match' ? (
                  <Tag>Keyword match only</Tag>
                ) : undefined
              }
            >
              <div className="tz-grid-stats">
                <div className="tz-mini"><span>Tested</span><b>{finding.exploit_validation.tested ? 'Yes' : 'No'}</b></div>
                <div className="tz-mini"><span>Confirmed</span><b>{finding.exploit_validation.confirmed ? 'Yes' : 'No'}</b></div>
                <div className="tz-mini"><span>Method</span><b style={{ fontSize: 13 }}>{finding.exploit_validation.method || 'generated_poc_replay'}</b></div>
              </div>
              {(finding.exploit_validation.reason || finding.exploit_validation.error) && (
                <div className="tz-note" data-tone="amber" style={{ marginTop: 12 }}>
                  {finding.exploit_validation.reason || finding.exploit_validation.error}
                </div>
              )}
              {finding.exploit_validation.evidence?.dom_verification && (
                <div className="tz-note" style={{ marginTop: 12 }}>
                  <strong style={{ color: 'rgb(var(--c-text))' }}>Real headless-browser DOM confirmation</strong>
                  <div style={{ marginTop: 3 }}>
                    {finding.exploit_validation.evidence.dom_verification.dom_confirmed
                      ? `Payload executed - ${finding.exploit_validation.evidence.dom_verification.trigger || 'dialog'}(${
                          finding.exploit_validation.evidence.dom_verification.dialog_message ?? ''
                        }) fired in a real browser.`
                      : finding.exploit_validation.evidence.dom_verification.attempted
                      ? 'Browser ran, no dialog fired - payload did not execute.'
                      : `Not attempted (${finding.exploit_validation.evidence.dom_verification.error || 'Playwright unavailable'}).`}
                  </div>
                </div>
              )}
              {typeof finding.exploit_validation.evidence?.differential_gap === 'number' && (
                <div className="tz-note" style={{ marginTop: 12 }}>
                  <strong style={{ color: 'rgb(var(--c-text))' }}>SQLi differential re-test</strong>
                  <div style={{ marginTop: 3 }}>
                    Response gap: {(finding.exploit_validation.evidence.differential_gap * 100).toFixed(1)}%
                    {' '}(true={finding.exploit_validation.evidence.true_status}, false={finding.exploit_validation.evidence.false_status})
                  </div>
                </div>
              )}
              {finding.exploit_validation.evidence && (
                <details style={{ marginTop: 12 }}>
                  <summary style={{ cursor: 'pointer', fontSize: 12, color: 'rgb(var(--c-muted))' }}>Raw evidence</summary>
                  <div style={{ marginTop: 8 }}>
                    <CodeBlock title="exploit_validation.evidence" code={pretty(finding.exploit_validation.evidence)} maxHeight={260} />
                  </div>
                </details>
              )}
            </Card>
          )}

          {(() => {
            const evidence = finding.evidence && typeof finding.evidence === 'object' ? finding.evidence : {};
            if (!('mutation' in evidence) && !('swept_to' in evidence)) return null;
            return (
              <Card title="Single-Session IDOR Sweep" icon={ShieldCheck} sub="The same authenticated session accessed an adjacent object ID and got a distinct, successful response - no second role/account was needed to detect this.">
                <dl className="tz-kv" style={{ gridTemplateColumns: '150px minmax(0, 1fr)' }}>
                  {evidence.mutation && (<><dt>Mutation</dt><dd className="tz-mono">{evidence.mutation}</dd></>)}
                  {typeof evidence.diff_score === 'number' && (<><dt>Response difference</dt><dd>{(evidence.diff_score * 100).toFixed(1)}%</dd></>)}
                  {evidence.swept_from && (<><dt>From</dt><dd className="tz-mono">{evidence.swept_from}</dd></>)}
                  {evidence.swept_to && (<><dt>To</dt><dd className="tz-mono">{evidence.swept_to}</dd></>)}
                </dl>
              </Card>
            );
          })()}

          {finding.deep_exploitation?.attempted && (
            <Card
              title="Deep Exploitation"
              icon={Bug}
              aside={finding.deep_exploitation.success ? <Tag tone="red">Real-world impact confirmed</Tag> : <Tag tone="amber">Attempted, not confirmed</Tag>}
              sub={'One bounded, read-only extraction step run against this confirmed finding on an authorized target, to show what it actually exposes beyond "exploitable".'}
            >
              {finding.deep_exploitation.technique && (
                <p style={{ margin: '0 0 10px', fontSize: 13 }}>
                  Technique: <span className="tz-mono">{finding.deep_exploitation.technique}</span>
                </p>
              )}
              {(finding.deep_exploitation.reason || finding.deep_exploitation.error) && (
                <div className="tz-note" data-tone="amber" style={{ marginBottom: 10 }}>
                  {finding.deep_exploitation.reason || finding.deep_exploitation.error}
                </div>
              )}
              {finding.deep_exploitation.evidence && <CodeBlock title="Extraction evidence" code={pretty(finding.deep_exploitation.evidence)} maxHeight={260} />}
            </Card>
          )}

          {finding.exploitdb_matches && finding.exploitdb_matches.length > 0 && (
            <Card title="Exploit-DB Matches" icon={DatabaseZap} bodyClass="">
              {finding.exploitdb_matches.map((entry) => (
                <div key={entry.edb_id} className="tz-list-row" style={{ flexDirection: 'column', gap: 6 }}>
                  <div className="tz-group">
                    <span className="tz-mono tz-muted">EDB-{entry.edb_id}</span>
                    {entry.verified && <Tag tone="green">Verified</Tag>}
                    {entry.platform && <Tag tone="accent">{entry.platform}</Tag>}
                    {entry.type && <Tag tone="amber">{entry.type}</Tag>}
                  </div>
                  <div style={{ fontSize: 13.5 }}>{entry.title}</div>
                  {entry.cve_ids.length > 0 && (
                    <div className="tz-group">
                      {entry.cve_ids.map((cve) => <Tag key={cve} tone="red">{cve}</Tag>)}
                    </div>
                  )}
                </div>
              ))}
            </Card>
          )}

          {finding.cve_ids && finding.cve_ids.length > 0 && (
            <Card title="CVE References" icon={ShieldAlert}>
              <div className="tz-group">
                {finding.cve_ids.map((cve) => (
                  <a key={cve} href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noopener noreferrer" style={{ textDecoration: 'none' }}>
                    <Tag tone="red">{cve}</Tag>
                  </a>
                ))}
              </div>
            </Card>
          )}

          {finding.exploit_intelligence && (
            <Card title="Exploit Intelligence" icon={ShieldCheck} sub="Generic reference suggestions from the local index. Not evidence about this finding.">
              <Disclosure label="Show reference data">
                <CodeBlock title="Intelligence" code={pretty(finding.exploit_intelligence)} maxHeight={300} />
              </Disclosure>
            </Card>
          )}

          {finding.exploit_playbook && (
            <Card title="NVD/CVE Exploit Playbook" icon={DatabaseZap}>
              <div className="tz-grid-stats">
                <div className="tz-mini"><span>Mode</span><b style={{ fontSize: 13 }}>{finding.exploit_playbook.mode || 'airgapped-playbook'}</b></div>
                <div className="tz-mini"><span>Public PoC auto run</span><b style={{ fontSize: 13 }}>{finding.exploit_playbook.auto_execute_public_exploit ? 'Enabled' : 'Blocked'}</b></div>
                <div className="tz-mini"><span>Authorization</span><b style={{ fontSize: 13 }}>{finding.exploit_playbook.requires_authorized_target ? 'Required' : 'Not required'}</b></div>
              </div>
              {finding.exploit_playbook.cve_ids && finding.exploit_playbook.cve_ids.length > 0 && (
                <div className="tz-group" style={{ marginTop: 14 }}>
                  {finding.exploit_playbook.cve_ids.map((cve) => <Tag key={cve} tone="red">{cve}</Tag>)}
                </div>
              )}
              {finding.exploit_playbook.payload_classes && finding.exploit_playbook.payload_classes.length > 0 && (
                <div style={{ marginTop: 14 }}>
                  <SubHead>Payload classes</SubHead>
                  <div className="tz-group">{finding.exploit_playbook.payload_classes.map((item) => <Tag key={item} tone="accent">{item}</Tag>)}</div>
                </div>
              )}
              {finding.exploit_playbook.safe_payloads && finding.exploit_playbook.safe_payloads.length > 0 && (
                <div style={{ marginTop: 14 }}>
                  <SubHead>Safe payloads</SubHead>
                  <div className="tz-grid2">
                    {finding.exploit_playbook.safe_payloads.map((payload) => (
                      <code key={`${payload.class}-${payload.payload}`} className="tz-mono" style={{ padding: '8px 10px', borderRadius: 8, background: 'var(--bg-sunken)', boxShadow: 'inset 0 0 0 1px var(--hair)', overflowWrap: 'anywhere' }}>
                        {payload.class}: {payload.payload}
                      </code>
                    ))}
                  </div>
                </div>
              )}
              {finding.exploit_playbook.gates && finding.exploit_playbook.gates.length > 0 && (
                <div style={{ marginTop: 14 }}>
                  <SubHead>Safety gates</SubHead>
                  <ul className="tz-steps">
                    {finding.exploit_playbook.gates.map((gate) => <li key={gate}>{gate}</li>)}
                  </ul>
                </div>
              )}
            </Card>
          )}

          {remediationSteps.length > 0 && (
            <RemediationGuide
              key={`${params.scanId}-${findingIndex}`}
              steps={remediationSteps.map((step, index) => ({
                step: index + 1,
                title: `Step ${index + 1}`,
                description: step,
                completed: false,
              }))}
            />
          )}

          {relatedFindings && relatedFindings.length > 0 && (
            <Card title="Related Findings" icon={Link2}>
              <RelatedFindingsGraph
                findings={relatedFindings || []}
                selectedFinding={finding}
                onFindingClick={(f) => {
                  router.push(`/findings/${f.scan_id}/${f.finding_index}`);
                }}
              />
            </Card>
          )}

          <div id="finding-workflow" className="scroll-mt-24">
            <FindingWorkflowPanel scanId={params.scanId} findingIndex={findingIndex} />
          </div>

          <WorkbenchTabs scanId={params.scanId} findingIndex={findingIndex} hasEvidenceProfile={Boolean(assessment)} />

          <Card title="Comments" icon={MessageSquare} aside={<span className="tz-muted">{commentsQuery.data?.length ?? 0}</span>}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {commentsQuery.isLoading && <p className="tz-muted" style={{ margin: 0 }}>Loading comments…</p>}
              {commentsQuery.isError && <div className="tz-note" data-tone="amber">Could not load comments. Check that you are signed in.</div>}
              {commentsQuery.data && commentsQuery.data.length === 0 && !commentsQuery.isLoading && (
                <p className="tz-muted" style={{ margin: 0 }}>No comments yet. Add a note for your team below.</p>
              )}
              {commentsQuery.data?.map((c) => (
                <CommentBlock key={c.comment_id} comment={c} />
              ))}
              <div style={{ paddingTop: 12, borderTop: '1px solid var(--hair)' }}>
                <label className="tz-field" style={{ marginBottom: 8 }}>
                  <span>Add comment (markdown-friendly)</span>
                  <textarea
                    style={{ minHeight: 96 }}
                    placeholder="Triaged, scope notes, @mentions…"
                    value={commentDraft}
                    onChange={(e) => setCommentDraft(e.target.value)}
                    disabled={addCommentMutation.isPending}
                  />
                </label>
                <NeonButton
                  size="sm"
                  onClick={() => {
                    const t = commentDraft.trim();
                    if (t) addCommentMutation.mutate(t);
                  }}
                  isLoading={addCommentMutation.isPending}
                  disabled={!commentDraft.trim()}
                >
                  Post comment
                </NeonButton>
                {addCommentMutation.isError && <p style={{ color: 'var(--amber)', fontSize: 12, margin: '8px 0 0' }}>Failed to post. Try again or check permissions.</p>}
              </div>
            </div>
          </Card>
        </div>

        {/* Metadata + lifecycle sidebar */}
        <aside className="tz-stack" aria-label="Finding metadata">
          <Card title="Details" icon={Info}>
            <dl className="tz-kv">
              <dt>Severity</dt>
              <dd><SeverityChip severity={finding.severity} /></dd>
              <dt>Status</dt>
              <dd><StatusDot status={lifecycleStatusNow} /></dd>
              {cvssScore !== null && (<><dt>CVSS</dt><dd>{cvssUsable ? (<><b>{String(cvssScore)}</b>{finding.cvss?.vector_string ? <div className="tz-mono tz-muted" style={{ fontSize: 11, marginTop: 2 }}>{finding.cvss.vector_string}</div> : null}</>) : <span className="tz-muted">Not scored</span>}</dd></>)}
              {confidenceText && (<><dt>Confidence</dt><dd style={{ textTransform: 'capitalize' }}>{confidenceText}</dd></>)}
              <dt>Asset</dt>
              <dd className="tz-mono">{finding.endpoint || '-'}</dd>
              <dt>Rule</dt>
              <dd className="tz-mono">{finding.vulnerability}</dd>
              {cweText && (<><dt>CWE</dt><dd><Tag>{cweText}</Tag></dd></>)}
              {owaspText && (<><dt>OWASP</dt><dd>{owaspText}</dd></>)}
              <dt>Owner</dt>
              <dd>{ownerNow || <span className="tz-muted">Unassigned</span>}</dd>
              {dueTs ? (<><dt>Due</dt><dd style={isOverdue(dueTs) ? { color: 'var(--red)', fontWeight: 600 } : undefined}>{formatDate(dueTs * 1000, 'PPp')}</dd></>) : null}
              {(finding.lifecycle?.sla_policy || finding.sla_policy) && (<><dt>SLA</dt><dd>{finding.lifecycle?.sla_policy || finding.sla_policy}</dd></>)}
              <dt>Detected</dt>
              <dd><RelTime value={detectedAt} /><div className="tz-muted" style={{ fontSize: 11.5 }}>{formatDate(detectedAt, 'PPp')}</div></dd>
              <dt>Scan</dt>
              <dd><Link href={`/scans/${finding.scan_id}`} className="tz-mono" style={{ color: 'var(--accent)' }}>{finding.scan_id}</Link></dd>
              {(finding.lifecycle?.tags || []).length > 0 && (
                <>
                  <dt>Tags</dt>
                  <dd><div className="tz-group">{(finding.lifecycle?.tags || []).map((tag) => <Tag key={tag}>{tag}</Tag>)}</div></dd>
                </>
              )}
              {finding.lifecycle?.risk_acceptance_reason && (<><dt>Risk reason</dt><dd>{finding.lifecycle.risk_acceptance_reason}</dd></>)}
              {(finding.lifecycle?.revocation_checklist || []).length > 0 && (
                <>
                  <dt>Revocation</dt>
                  <dd>
                    <ul style={{ margin: 0, paddingLeft: 16 }}>
                      {(finding.lifecycle?.revocation_checklist || []).map((step) => <li key={step}>{step}</li>)}
                    </ul>
                  </dd>
                </>
              )}
              <dt>Fingerprint</dt>
              <dd className="tz-mono" style={{ fontSize: 11.5 }}>{finding.lifecycle?.fingerprint || finding.fingerprint || 'pending'}</dd>
            </dl>
          </Card>

          <Card
            title="Lifecycle"
            icon={RotateCcw}
            aside={finding.lifecycle?.retest_requested_at ? <Tag tone="accent">Retest queued</Tag> : undefined}
          >
            <form onSubmit={handleLifecycleSubmit}>
              <label className="tz-field">
                <span>Status</span>
                <select value={lifecycleStatus} onChange={(event) => setLifecycleStatus(event.target.value as FindingStatus)}>
                  {LIFECYCLE_STATUSES.map((status) => (
                    <option key={status} value={status}>
                      {statusLabel(status)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="tz-field">
                <span>Owner</span>
                <input value={owner} onChange={(event) => setOwner(event.target.value)} placeholder="security-owner" />
              </label>
              <div className="tz-grid2" style={{ gap: 10 }}>
                <label className="tz-field">
                  <span>Due date</span>
                  <input type="date" value={dueDate} onChange={(event) => setDueDate(event.target.value)} />
                </label>
                <label className="tz-field">
                  <span>SLA policy</span>
                  <input value={slaPolicy} onChange={(event) => setSlaPolicy(event.target.value)} placeholder="critical-7d" />
                </label>
              </div>
              {isOverdue(finding.lifecycle?.due_date ?? finding.due_date) && (
                <div className="tz-note" data-tone="red" style={{ marginBottom: 12 }}>SLA overdue</div>
              )}
              <label className="tz-field">
                <span>Risk acceptance reason</span>
                <textarea value={riskReason} onChange={(event) => setRiskReason(event.target.value)} placeholder="Business justification for accepted risk" />
              </label>
              <label className="tz-field">
                <span>Resolution summary</span>
                <textarea value={resolutionSummary} onChange={(event) => setResolutionSummary(event.target.value)} placeholder="Fix, verification, or retest notes" />
              </label>
              {(lifecycleStatus === 'revoke_recommended' || (finding.lifecycle?.revocation_checklist || []).length > 0) && (
                <label className="tz-field">
                  <span>Revocation checklist</span>
                  <textarea
                    style={{ minHeight: 104 }}
                    value={revocationChecklist}
                    onChange={(event) => setRevocationChecklist(event.target.value)}
                    placeholder={'One step per line, e.g.\nRotate or revoke the exposed credential\nInvalidate active sessions/tokens\nRemove the secret from source history'}
                  />
                  <small className="tz-muted" style={{ fontSize: 11.5 }}>Required when status is revoke recommended. Persisted on the finding lifecycle.</small>
                </label>
              )}
              <label className="tz-field">
                <span>Tags</span>
                <input value={tags} onChange={(event) => setTags(event.target.value)} placeholder="pci, internet-facing" />
              </label>
              <NeonButton type="submit" size="sm" className="w-full" isLoading={lifecycleMutation.isPending}>
                <RotateCcw className="mr-2 h-4 w-4" />
                Update Lifecycle
              </NeonButton>
            </form>
            {finding.lifecycle?.last_changed_at && (
              <p className="tz-muted" style={{ margin: '12px 0 0', fontSize: 12 }}>
                Changed: <span style={{ color: 'rgb(var(--c-text))' }}>{formatDate(finding.lifecycle.last_changed_at * 1000, 'PPp')}</span>
              </p>
            )}
          </Card>

          <Card title="Retest authorization" icon={ShieldCheck}>
            <p className="tz-lead">The Retest scan uses the source scan&apos;s campaign unless you choose another one here.</p>
            <CampaignScope scope={campaignScope} />
          </Card>
        </aside>
      </div>

      <Modal isOpen={verifyModalOpen} onClose={() => setVerifyModalOpen(false)} title="Confirm verification" size="md">
        <div className="space-y-4">
          {assessment ? (
            <p className="text-sm text-amber-400">
              The scanner evidence is insufficient to verify this finding. Record what you personally observed so your team can review the decision.
            </p>
          ) : <p className="text-sm text-amber-400">
            This finding has no automated proof — the scanner couldn&apos;t capture a real
            response (no status code, no confirmed exploit replay, or replay reported:{' '}
            <span className="font-code">
              {String((finding as any)?.verification_error || 'no replayable endpoint/payload')}
            </span>
            ). Marking it &quot;Verified&quot; here means you personally confirmed it manually — explain
            how below so this isn&apos;t indistinguishable from a scanner-confirmed exploit.
          </p>}
          <div>
            <label htmlFor="finding-verify-notes" className="block text-xs text-text-secondary mb-2">How did you confirm this? (required)</label>
            <textarea
              id="finding-verify-notes"
              className="w-full min-h-[100px] rounded-lg border border-veil/10 bg-shade/30 px-3 py-2 text-sm text-text-primary placeholder-text-muted focus:outline-none focus:border-accent/50"
              placeholder="e.g. Reproduced manually in browser at 2026-08-13, confirmed via DevTools network tab…"
              value={verifyNotes}
              onChange={(e) => setVerifyNotes(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            <NeonButton variant="secondary" onClick={() => setVerifyModalOpen(false)}>
              Cancel
            </NeonButton>
            <NeonButton onClick={() => submitVerify(true, verifyNotes)} isLoading={isVerifying} disabled={!verifyNotes.trim()}>
              <CheckCircle2 className="w-4 h-4 mr-2" />
              Confirm verified
            </NeonButton>
          </div>
        </div>
      </Modal>
    </div>
  );
}
