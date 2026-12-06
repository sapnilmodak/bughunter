'use client';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { codeAuditApi, type CodeAuditFinding, type CodeAuditResults, type SuppressionRule, type SuppressionScope } from '@/lib/api/code-audit';
import { FileTreeView } from '@/components/features/code-audit/FileTreeView';
import { useUIStore } from '@/lib/store/uiStore';
import {
  AlertTriangle,
  Bot,
  Download,
  Ghost,
  GitBranch,
  KeyRound,
  ListChecks,
  PackageSearch,
  ShieldCheck,
  ShieldOff,
  ShieldQuestion,
  Trash2,
  Wrench,
} from 'lucide-react';
import {
  AiReviewCard,
  Block,
  Card,
  CategoryTiles,
  ChipGroup,
  CodeBlock,
  type Col,
  DetailSkeleton,
  EmptyBlock,
  ExpandTable,
  FailedPanel,
  FilterBar,
  HeaderActions,
  MiniTable,
  Notice,
  NotFoundCard,
  ProgressPanel,
  Sev,
  SummaryStrip,
  Tag,
  TierTag,
  countBy,
} from '@/components/features/scanner/ScannerKit';
import { DeleteScanButton, useLiveProgress } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { isLiveStatus } from '@/components/features/scan-lifecycle/logic';
import { useRouter } from 'next/navigation';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

type SeverityFilter = 'all' | 'high' | 'medium' | 'low' | 'info';
type TierFilter = 'shown' | 'confirmed' | 'needs_review' | 'suppressed';
type TabId = 'findings' | 'evidence' | 'review' | 'analysis' | 'files';

const SEVS = ['high', 'medium', 'low', 'info'] as const;

// Which engine produced a finding - surfaces the proven-tool integration
// (Semgrep AST/taint, CodeQL dataflow, gitleaks secrets) vs the built-in
// pattern rules, so a reviewer can weight findings by engine.
const ENGINE_META: Record<string, { label: string; tone?: 'accent' | 'blue' | 'amber' }> = {
  semgrep: { label: 'Semgrep', tone: 'accent' },
  codeql: { label: 'CodeQL', tone: 'blue' },
  gitleaks: { label: 'gitleaks', tone: 'amber' },
  trufflehog: { label: 'TruffleHog', tone: 'amber' },
};
function engineMeta(engine?: string) {
  const key = (engine || '').toLowerCase();
  if (ENGINE_META[key]) return ENGINE_META[key];
  if (!key || key === 'pattern' || key === 'builtin') return { label: 'Built-in' as string, tone: undefined };
  return { label: engine as string, tone: undefined };
}

const CATEGORY_META: Record<string, { label: string; icon: any; hint: string }> = {
  possible_hardcoded_secret: {
    label: 'Hardcoded Secrets',
    icon: KeyRound,
    hint: 'Provider-format keys (confirmed) or high-entropy literals assigned to credential fields (review).',
  },
  possible_stub: {
    label: 'Unimplemented Functions',
    icon: Wrench,
    hint: 'Concrete (non-abstract) functions that only raise NotImplementedError or pass while their name promises behaviour.',
  },
  possible_fabricated_verdict: {
    label: 'Fake Checks / Verdicts',
    icon: ShieldQuestion,
    hint: 'Validators that always return True, crypto-named functions with no calls, or verdicts assigned from random().',
  },
  dependency_cve: {
    label: 'Vulnerable Dependencies',
    icon: PackageSearch,
    hint: 'Installed (lockfile / pinned) versions inside an OSV advisory range.',
  },
  external_llm_usage: {
    label: 'External LLM API Usage',
    icon: Bot,
    hint: 'References to OpenAI/Anthropic/Google LLM APIs or SDKs. Informational only.',
  },
  possible_mock: {
    label: 'Mock / Dummy / Placeholder Markers',
    icon: AlertTriangle,
    hint: "Identifiers or comments containing mock/dummy/fake/stub/placeholder.",
  },
  possible_orphaned_code: {
    label: 'Possibly Orphaned Code',
    icon: Ghost,
    hint: 'Symbols defined once and never referenced elsewhere - best-effort heuristic.',
  },
  workflow_gap: {
    label: 'Workflow / Implementation Gaps',
    icon: AlertTriangle,
    hint: 'Repo-level evidence that a workflow is mock-backed, incomplete, misplaced, or not wired to real persistence/API paths.',
  },
  incomplete_marker: {
    label: 'TODO / FIXME Markers',
    icon: ListChecks,
    hint: 'Explicit markers of unfinished work.',
  },
};

const DETECTION_METHOD_LABEL: Record<string, string> = {
  ast: 'AST-proven',
  pattern: 'pattern match',
  evidence: 'evidence-backed',
};

type PrComment = NonNullable<CodeAuditResults['pr_comments']>[number];

const SCOPE_OPTIONS: { id: SuppressionScope; label: string; hint: string }[] = [
  { id: 'finding', label: 'Just this finding', hint: 'This exact file and line, in any audit.' },
  { id: 'file', label: 'This rule, in this file', hint: 'Every match of this rule in this one file.' },
  { id: 'rule', label: 'This rule, everywhere', hint: 'Every match of this rule, in any file or audit.' },
];

/**
 * Inline "mark as false positive" control shown in a finding's expanded detail.
 * Creates a persistent suppression rule (siorf/code_audit/suppressions.py) that
 * applies immediately, no re-scan needed - distinct from the `# audit-ignore:`
 * source comment, which only takes effect on the next scan.
 */
function FalsePositiveControl({ finding, onDone }: { finding: CodeAuditFinding; onDone: () => void }) {
  const addToast = useUIStore((s) => s.addToast);
  const [open, setOpen] = useState(false);
  const [scope, setScope] = useState<SuppressionScope>('finding');
  const [reason, setReason] = useState('');

  const mutation = useMutation({
    mutationFn: () =>
      codeAuditApi.createSuppression({
        scope,
        rule_id: finding.rule_id,
        file: scope === 'rule' ? undefined : finding.file,
        line: scope === 'finding' ? finding.line : undefined,
        reason: reason.trim(),
      }),
    onSuccess: () => {
      addToast('Marked as a false positive', 'success');
      setOpen(false);
      setReason('');
      onDone();
    },
    onError: (e: Error) => addToast(e.message || 'Could not save the suppression rule', 'error'),
  });

  if (finding.confidence_tier === 'suppressed') {
    return (
      <span className="tz-muted" style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
        <ShieldOff size={14} /> Already hidden
      </span>
    );
  }

  if (!open) {
    return (
      <button type="button" className="tz-btn" onClick={() => setOpen(true)}>
        <ShieldOff size={14} /> Mark as false positive
      </button>
    );
  }

  return (
    <div className="sk-fp-form" style={{ display: 'flex', flexDirection: 'column', gap: 8, maxWidth: 420 }}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
        {SCOPE_OPTIONS.map((o) => (
          <label key={o.id} style={{ display: 'flex', alignItems: 'flex-start', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
            <input type="radio" name={`fp-scope-${finding.rule_id}-${finding.file}-${finding.line}`} checked={scope === o.id} onChange={() => setScope(o.id)} style={{ marginTop: 2 }} />
            <span>
              <span style={{ fontWeight: 600 }}>{o.label}</span>
              <span className="tz-muted" style={{ display: 'block' }}>{o.hint}</span>
            </span>
          </label>
        ))}
      </div>
      <input
        aria-label="Reason"
        placeholder="Why is this a false positive? (required)"
        value={reason}
        onChange={(e) => setReason(e.target.value)}
        maxLength={500}
      />
      <div style={{ display: 'flex', gap: 8 }}>
        <button
          type="button"
          className="tz-btn"
          data-tone="primary"
          disabled={!reason.trim() || mutation.isPending}
          onClick={() => mutation.mutate()}
        >
          {mutation.isPending ? 'Saving…' : 'Confirm'}
        </button>
        <button type="button" className="tz-btn" onClick={() => { setOpen(false); setReason(''); }}>
          Cancel
        </button>
      </div>
    </div>
  );
}

const SCOPE_LABEL: Record<SuppressionScope, string> = { finding: 'This finding', file: 'Rule, this file', rule: 'Rule, everywhere' };

/** Collapsible list of every active false-positive rule, with a Remove action. Global
 * across all audits (rules are matched by rule_id/file/line, not tied to one audit_id). */
function SuppressionsPanel({ onChanged }: { onChanged: () => void }) {
  const addToast = useUIStore((s) => s.addToast);
  const [open, setOpen] = useState(false);
  const { data, isLoading } = useQuery({
    queryKey: ['code-audit-suppressions'],
    queryFn: () => codeAuditApi.listSuppressions(),
    enabled: open,
  });
  const remove = useMutation({
    mutationFn: (id: string) => codeAuditApi.deleteSuppression(id),
    onSuccess: () => {
      addToast('Suppression rule removed - the finding(s) it hid will reappear', 'success');
      onChanged();
    },
    onError: (e: Error) => addToast(e.message || 'Could not remove the rule', 'error'),
  });
  const rules = data?.rules || [];

  return (
    <div className="tz-card" style={{ marginBottom: 12 }}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        style={{ display: 'flex', alignItems: 'center', gap: 8, width: '100%', padding: '10px 14px', background: 'none', border: 0, cursor: 'pointer', fontSize: 13, fontWeight: 600 }}
      >
        <ShieldOff size={15} />
        False-positive rules{data ? ` (${rules.length})` : ''}
        <span className="tz-muted" style={{ fontWeight: 400, marginLeft: 'auto', fontSize: 12 }}>{open ? 'Hide' : 'Show'}</span>
      </button>
      {open && (
        <div style={{ padding: '0 14px 14px' }}>
          {isLoading ? (
            <p className="tz-muted" style={{ fontSize: 12.5 }}>Loading…</p>
          ) : rules.length === 0 ? (
            <p className="tz-muted" style={{ fontSize: 12.5 }}>
              No rules yet. Mark a finding as a false positive below to create one.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {rules.map((r: SuppressionRule) => (
                <div
                  key={r.suppression_id}
                  style={{ display: 'flex', alignItems: 'flex-start', gap: 10, fontSize: 12.5, padding: '8px 10px', border: '1px solid var(--border)', borderRadius: 8 }}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <span className="tz-mono">{r.rule_id}</span>
                    <span className="tz-muted"> · {SCOPE_LABEL[r.scope]}</span>
                    {r.file && (
                      <span className="tz-ellipsis tz-mono tz-muted" style={{ display: 'block', maxWidth: 420 }} title={r.file}>
                        {r.file}
                        {r.line ? `:${r.line}` : ''}
                      </span>
                    )}
                    <span style={{ display: 'block' }}>{r.reason}</span>
                  </div>
                  <button
                    type="button"
                    className="tz-icon-btn"
                    aria-label={`Remove suppression rule for ${r.rule_id}`}
                    title="Remove - the finding(s) it hid will reappear"
                    disabled={remove.isPending}
                    onClick={() => {
                      if (window.confirm('Remove this false-positive rule? Any finding it hid will reappear.')) remove.mutate(r.suppression_id);
                    }}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function CodeAuditResultsPage(props: { params: Promise<{ id: string }> }) {
  return (
    <TenantGate>
      <CodeAuditResultsView {...props} />
    </TenantGate>
  );
}

function CodeAuditResultsView({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const addToast = useUIStore((state) => state.addToast);
  const qc = useQueryClient();
  const [expandedCategory, setExpandedCategory] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'category' | 'file'>('category');
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [tierFilter, setTierFilter] = useState<TierFilter>('confirmed');
  const [isExporting, setIsExporting] = useState(false);
  const [reportLang, setReportLang] = useState<'en' | 'ja'>('en');
  const [tab, setTab] = useState<TabId>('findings');

  const { data: audit, isLoading } = useQuery({
    queryKey: ['code-audit', params.id],
    queryFn: () => codeAuditApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      // Live updates come from /progress below; this slow refetch is only a fallback.
      return status === 'completed' || status === 'failed' ? false : 15000;
    },
  });
  const router = useRouter();
  const live = useLiveProgress({
    queryKey: ['code-audit', params.id],
    status: audit?.status,
    fetchProgress: () => codeAuditApi.getProgress(params.id),
  });

  const results = audit?.results;

  const findingsByCategory = useMemo(() => {
    const map: Record<string, CodeAuditFinding[]> = {};
    (results?.findings || []).forEach((f) => {
      map[f.category] = map[f.category] || [];
      map[f.category].push(f);
    });
    return map;
  }, [results]);

  const baseFindings = useMemo(() => {
    if (viewMode === 'file' && selectedFile) {
      return (results?.findings || []).filter((f) => f.file === selectedFile);
    }
    if (viewMode === 'category' && expandedCategory) {
      return findingsByCategory[expandedCategory] || [];
    }
    return results?.findings || [];
  }, [viewMode, selectedFile, expandedCategory, findingsByCategory, results]);

  const visibleFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return baseFindings.filter((f) => {
      // Audits stored before tiering have no confidence_tier; treat as review, never as confirmed.
      const tier = f.confidence_tier || 'needs_review';
      if (tierFilter === 'shown' ? tier === 'suppressed' : tier !== tierFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.description.toLowerCase().includes(q) ||
        f.file.toLowerCase().includes(q) ||
        f.snippet.toLowerCase().includes(q)
      );
    });
  }, [baseFindings, searchQuery, severityFilter, tierFilter]);

  const tierCounts = useMemo(() => {
    const c: Record<string, number> = { confirmed: 0, needs_review: 0, suppressed: 0 };
    (results?.findings || []).forEach((f) => {
      const tier = f.confidence_tier || 'needs_review';
      c[tier] = (c[tier] || 0) + 1;
    });
    return c;
  }, [results]);

  const evidenceCards = results?.evidence_cards || [];
  const workflowTables = (results?.workbook_tables || []).filter((table) =>
    /workflow|risk|evidence|poc|remediation|summary|decision|build/i.test(table.sheet)
  );

  const handleExport = async (format: 'pdf' | 'xlsx' | 'sarif') => {
    setIsExporting(true);
    try {
      const blob = format === 'pdf'
        ? await codeAuditApi.exportPdf(params.id, reportLang)
        : format === 'xlsx'
          ? await codeAuditApi.exportXlsx(params.id, reportLang)
          : await codeAuditApi.exportSarif(params.id);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `code-audit-${params.id}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (error: any) {
      addToast(error.message || 'Failed to export report', 'error');
    } finally {
      setIsExporting(false);
    }
  };

  const findingCols: Col<CodeAuditFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    {
      key: 'file',
      header: 'Location',
      cell: (f) => (
        <div style={{ minWidth: 0 }}>
          <span className="tz-ellipsis tz-mono" style={{ maxWidth: 320 }} title={`${f.file}:${f.line}`}>{f.file}</span>
          <span className="tz-cell-sub">line {f.line}</span>
        </div>
      ),
    },
    {
      key: 'conf',
      header: 'Confidence',
      cell: (f) => <TierTag tier={f.confidence_tier || 'needs_review'} title={(f.noise_reasons || []).join(', ') || undefined} />,
    },
    {
      key: 'method',
      header: 'Method',
      cell: (f) => <Tag tone={f.detection_method === 'ast' ? 'accent' : undefined}>{DETECTION_METHOD_LABEL[f.detection_method] || f.detection_method}</Tag>,
    },
    { key: 'desc', header: 'Description', cell: (f) => <span className="sk-clamp" style={{ minWidth: 260, maxWidth: 440 }} title={f.description}>{f.description}</span> },
  ];

  const evidenceCols: Col<CodeAuditFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    { key: 'conf', header: 'Confidence', cell: (f) => <TierTag tier={f.confidence_tier} /> },
    {
      key: 'file',
      header: 'Location',
      cell: (f) => (
        <span className="tz-ellipsis tz-mono" style={{ maxWidth: 300 }} title={`${f.file}${f.line ? `:${f.line}` : ''}`}>
          {f.file}{f.line ? `:${f.line}` : ''}
        </span>
      ),
    },
    { key: 'desc', header: 'Finding', cell: (f) => <span className="sk-clamp" style={{ minWidth: 260, maxWidth: 480 }} title={f.description}>{f.description}</span> },
  ];

  const prCols: Col<PrComment>[] = [
    { key: 'sev', header: 'Severity', cell: (c) => <Sev severity={c.severity} /> },
    { key: 'conf', header: 'Confidence', cell: (c) => <TierTag tier={c.confidence} title={c.confidence_reason} /> },
    {
      key: 'engine',
      header: 'Engine',
      cell: (c) => {
        const em = engineMeta(c.engine);
        return <Tag tone={em.tone} title="Engine that produced this finding">{em.label}</Tag>;
      },
    },
    {
      key: 'file',
      header: 'Location',
      cell: (c) => (
        <span className="tz-ellipsis tz-mono" style={{ maxWidth: 260 }} title={`${c.file}${c.line ? `:${c.line}` : ''}`}>
          {c.file}{c.line ? `:${c.line}` : ''}
        </span>
      ),
    },
    {
      key: 'issue',
      header: 'Issue',
      cell: (c) => (
        <span className="sk-clamp" style={{ minWidth: 260, maxWidth: 440 }} title={c.issue}>
          {c.cwe && <span className="tz-mono tz-muted" style={{ marginRight: 6 }}>{c.cwe}</span>}
          {c.issue}
        </span>
      ),
    },
  ];

  const header = (
    <ConsoleHeader
      crumbs={['Analysis', 'Code Audit', 'Detail']}
      title="Code Audit"
      subtitle={audit?.file_path ?? (isLoading ? 'Loading audit...' : undefined)}
      actions={
        audit ? (
          <HeaderActions status={audit.status}>
            <DeleteScanButton
              noun="audit"
              name={audit.file_path || params.id}
              status={audit.status}
              onDelete={() => codeAuditApi.delete(params.id)}
              invalidate={[['code-audits']]}
              onDeleted={() => router.push('/code-audit')}
            />
            {audit.status === 'completed' && (
              <>
                <select className="tz-btn" aria-label="Report language" value={reportLang} onChange={(e) => setReportLang(e.target.value as 'en' | 'ja')}>
                  <option value="en">English</option>
                  <option value="ja">日本語</option>
                </select>
                {(['pdf', 'xlsx', 'sarif'] as const).map((fmt) => (
                  <button key={fmt} type="button" className="tz-btn" onClick={() => handleExport(fmt)} disabled={isExporting}>
                    <Download />
                    {fmt.toUpperCase()}
                  </button>
                ))}
              </>
            )}
          </HeaderActions>
        ) : undefined
      }
    />
  );

  if (isLoading) {
    return (
      <div className="console-stack">
        {header}
        <DetailSkeleton />
      </div>
    );
  }

  if (!audit) {
    return (
      <div className="console-stack">
        {header}
        <NotFoundCard noun="Audit" />
      </div>
    );
  }

  const prComments = results?.pr_comments || [];
  const hasReview = Boolean(results?.ai_review) || prComments.length > 0;
  const hasAnalysis = Boolean(
    results &&
      (results.sast || results.workflow_graph || results.build_test_evidence || (results.dependency_risk && results.dependency_risk.findings.length > 0) || workflowTables.length > 0 || results.analysis_coverage)
  );
  const trustEntries = Object.entries(results?.file_trust_scores || {});
  const tabs: { id: TabId; label: string; n?: number }[] = [
    { id: 'findings', label: 'Findings', n: (results?.findings || []).length - tierCounts.suppressed },
    ...(evidenceCards.length > 0 ? [{ id: 'evidence' as TabId, label: 'Evidence and PoC', n: evidenceCards.length }] : []),
    ...(hasReview ? [{ id: 'review' as TabId, label: 'Review', n: prComments.length || undefined }] : []),
    ...(hasAnalysis ? [{ id: 'analysis' as TabId, label: 'Analysis' }] : []),
    ...(trustEntries.length > 0 ? [{ id: 'files' as TabId, label: 'File trust', n: trustEntries.length }] : []),
  ];
  const activeTab: TabId = tabs.some((t) => t.id === tab) ? tab : 'findings';
  const sevCounts = countBy(baseFindings, (f) => f.severity);

  return (
    <div className="console-stack">
      {header}

      {isLiveStatus(audit.status) && (
        <>
          <ProgressPanel noun="Audit" stage={(live.progress ?? audit.progress)?.stage} percentage={(live.progress ?? audit.progress)?.percentage} />
          {live.error && <Notice>Live progress unavailable: {live.error}</Notice>}
        </>
      )}
      {audit.status === 'failed' && <FailedPanel noun="Audit" error={audit.progress?.error} />}

      {audit.status === 'completed' && results && (
        <>
          {results.legacy_triage && (
            <Notice>
              This audit was produced by an earlier engine version whose &quot;confirmed&quot; tier included
              keyword matches. Upload the same source again to get the current evidence-based results.
            </Notice>
          )}

          <SummaryStrip
            status={audit.status}
            target={audit.file_path}
            createdAt={audit.created_at}
            updatedAt={audit.updated_at}
            riskScore={results.honesty_score}
            riskLabel="Honesty score"
            riskBand={results.honesty_band}
            findingCount={(results.findings || []).length - tierCounts.suppressed}
            counts={results.counts_by_severity}
            summaryText={`${results.files_scanned} files scanned${results.truncated ? ' - list truncated' : ''}`}
            extra={[
              {
                label: 'Confidence',
                value: <span>{tierCounts.confirmed} <span className="tz-muted" style={{ fontSize: 13, fontWeight: 400 }}>confirmed</span></span>,
                sub: `${tierCounts.needs_review} to review - ${tierCounts.suppressed} hidden`,
              },
            ]}
          />

          <Card
            title={results.final_verdict || 'Summary'}
            sub={results.final_verdict ? `Reviewer mode: ${results.reviewer_mode || 'production_readiness'}` : 'Score is computed from confirmed findings only.'}
          >
            {results.final_verdict && results.buyer_ready_statement && <p className="tz-lead" style={{ color: 'rgb(var(--c-text))', marginBottom: 8 }}>{results.buyer_ready_statement}</p>}
            <p className="tz-lead">{results.summary}</p>
            <div className="sk-chips" style={{ marginTop: 10 }}>
              {Object.entries(results.language_breakdown || {}).map(([lang, count]) => (
                <Tag key={lang}>{lang} ({count})</Tag>
              ))}
              {results.repo_ingestion && (
                <Tag>{results.repo_ingestion.files_seen} files seen, {results.repo_ingestion.manifests_detected.length} manifest(s)</Tag>
              )}
            </div>
          </Card>

          <section className="tz-card">
            <div className="tz-tabs" role="tablist" aria-label="Audit sections" style={{ padding: '0 6px' }}>
              {tabs.map((t) => (
                <button key={t.id} type="button" role="tab" className="tz-tab" aria-selected={activeTab === t.id} onClick={() => setTab(t.id)}>
                  {t.label}
                  {typeof t.n === 'number' && <span className="tz-n">{t.n}</span>}
                </button>
              ))}
            </div>

            {activeTab === 'findings' &&
              (Object.keys(results.counts_by_category || {}).length === 0 ? (
                <EmptyBlock
                  icon={ShieldCheck}
                  title="No confirmed or review findings"
                  text={`${tierCounts.suppressed > 0 ? `${tierCounts.suppressed} keyword-level signal(s) were hidden; see the XLSX/SARIF export for the raw list. ` : ''}Static review cannot prove the absence of bugs.`}
                />
              ) : (
                <>
                  <div className="sk-filterbar">
                    <ChipGroup
                      label="View"
                      value={viewMode}
                      onChange={(v) => {
                        setViewMode(v);
                        if (v === 'category') setSelectedFile(null);
                        else setExpandedCategory(null);
                      }}
                      options={[
                        { id: 'category', label: 'By Category' },
                        { id: 'file', label: 'By File' },
                      ]}
                    />
                  </div>

                  {viewMode === 'category' && (
                    <div style={{ padding: 12, borderBottom: '1px solid var(--hair)' }}>
                      <CategoryTiles
                        active={expandedCategory}
                        onToggle={(id) => setExpandedCategory(expandedCategory === id ? null : id)}
                        items={Object.entries(results.counts_by_category || {}).map(([category, count]) => {
                          const meta = CATEGORY_META[category] || { label: category, icon: AlertTriangle, hint: '' };
                          return { id: category, label: meta.label, count, icon: meta.icon, hint: meta.hint };
                        })}
                      />
                    </div>
                  )}

                  {viewMode === 'file' && (
                    <div style={{ padding: 12, borderBottom: '1px solid var(--hair)' }}>
                      <span className="tz-label">Files</span>
                      <FileTreeView
                        fileStats={results.file_stats || []}
                        selectedFile={selectedFile}
                        onSelectFile={(path) => setSelectedFile((prev) => (prev === path ? null : path))}
                      />
                    </div>
                  )}

                  <SuppressionsPanel onChanged={() => { qc.invalidateQueries({ queryKey: ['code-audit-suppressions'] }); qc.invalidateQueries({ queryKey: ['code-audit', params.id] }); }} />
                  <FilterBar
                    search={searchQuery}
                    onSearch={setSearchQuery}
                    placeholder="Search findings..."
                    severities={SEVS}
                    counts={sevCounts}
                    severity={severityFilter}
                    onSeverity={(v) => setSeverityFilter(v as SeverityFilter)}
                    shown={visibleFindings.length}
                    total={baseFindings.length}
                  >
                    <ChipGroup
                      label="Confidence filter"
                      value={tierFilter}
                      onChange={setTierFilter}
                      options={[
                        { id: 'confirmed', label: 'Proven', n: tierCounts.confirmed },
                        { id: 'needs_review', label: 'Needs review', n: tierCounts.needs_review },
                        { id: 'shown', label: 'Proven + review' },
                        { id: 'suppressed', label: 'Hidden signals', n: tierCounts.suppressed },
                      ]}
                    />
                  </FilterBar>
                  <ExpandTable
                    label="Code audit findings"
                    rows={visibleFindings}
                    empty={tierFilter === 'confirmed' && tierCounts.needs_review > 0
                      ? `No proven findings match. ${tierCounts.needs_review} finding(s) are waiting under "Needs review"; this does not show the code is safe.`
                      : undefined}
                    columns={findingCols}
                    minWidth={900}
                    maxHeight={640}
                    rowKey={(f, i) => `${f.file}:${f.line}:${f.rule_id}:${i}`}
                    renderDetail={(f) => (
                      <>
                        <Block label="Description">
                          <p>{f.description}</p>
                        </Block>
                        {f.snippet && <CodeBlock title={`${f.file}:${f.line}`} code={f.snippet} maxHeight={220} />}
                        <div className="sk-detail-grid">
                          <Block label="Category">
                            <p>{CATEGORY_META[f.category]?.label || f.category}</p>
                          </Block>
                          {f.evidence.git_blame && (
                            <Block label="Introduced by">
                              <p>
                                {f.evidence.git_blame.author} on {f.evidence.git_blame.date} in {f.evidence.git_blame.commit_sha.slice(0, 8)}
                                {f.evidence.git_blame.message ? ` - "${f.evidence.git_blame.message}"` : ''}
                              </p>
                            </Block>
                          )}
                          {(f.noise_reasons || []).length > 0 && (
                            <Block label="Noise signals">
                              <p>{f.noise_reasons.join(', ')}</p>
                            </Block>
                          )}
                        </div>
                        <div style={{ marginTop: 10 }}>
                          <FalsePositiveControl
                            finding={f}
                            onDone={() => { qc.invalidateQueries({ queryKey: ['code-audit', params.id] }); qc.invalidateQueries({ queryKey: ['code-audit-suppressions'] }); }}
                          />
                        </div>
                      </>
                    )}
                  />
                </>
              ))}

            {activeTab === 'evidence' && (
              <>
                <p className="tz-card-sub" style={{ padding: '10px 16px 0' }}>
                  Confirmed and needs-review items with exact file/line, verification step and fix. Hidden signals are excluded.
                </p>
                <ExpandTable
                  label="Evidence and PoC review"
                  rows={evidenceCards.slice(0, 30)}
                  columns={evidenceCols}
                  minWidth={780}
                  maxHeight={680}
                  rowKey={(f, i) => `${f.rule_id}-${i}`}
                  renderDetail={(finding) => {
                    const evidence = finding.evidence || {};
                    const checked = Array.isArray(evidence.checked) ? (evidence.checked as unknown[]) : [];
                    const verification =
                      evidence.verification && typeof evidence.verification === 'object'
                        ? (evidence.verification as { verdict?: string })
                        : undefined;
                    return (
                      <>
                        <Block label="Finding">
                          <p>{finding.description}</p>
                        </Block>
                        {finding.snippet ? <CodeBlock title={`${finding.file}${finding.line ? `:${finding.line}` : ''}`} code={finding.snippet} maxHeight={200} /> : null}
                        <div className="sk-detail-grid">
                          {typeof evidence.impact === 'string' && evidence.impact ? (
                            <Block label="Impact">
                              <p>{evidence.impact}</p>
                            </Block>
                          ) : null}
                          {typeof evidence.poc_step === 'string' && evidence.poc_step ? (
                            <Block label="PoC Step">
                              <p>{evidence.poc_step}</p>
                            </Block>
                          ) : null}
                          {typeof evidence.expected_poc_result === 'string' && evidence.expected_poc_result ? (
                            <Block label="Expected Result">
                              <p>{evidence.expected_poc_result}</p>
                            </Block>
                          ) : null}
                          {typeof evidence.fix_direction === 'string' && evidence.fix_direction ? (
                            <Block label="Fix Direction">
                              <p>{evidence.fix_direction}</p>
                            </Block>
                          ) : null}
                        </div>
                        {checked.length > 0 ? (
                          <Block label={`Checks performed${verification?.verdict ? ` (${verification.verdict})` : ''}`}>
                            <ul>
                              {checked.map((check, checkIdx) => (
                                <li key={checkIdx}>{String(check)}</li>
                              ))}
                            </ul>
                          </Block>
                        ) : null}
                      </>
                    );
                  }}
                />
              </>
            )}

            {activeTab === 'review' && (
              <div className="sk-pad">
                {results.ai_review && (
                  <AiReviewCard review={results.ai_review}>
                    {(results.ai_review.review_findings || []).slice(0, 8).map((finding) => (
                      <div key={finding.evidence_id} className="tz-sub-card" style={{ marginTop: 10 }}>
                        <p className="sk-mono-line">
                          {finding.evidence_id} - {finding.file}{finding.line ? `:${finding.line}` : ''}
                        </p>
                        <p className="sk-line" style={{ color: 'rgb(var(--c-text))', marginTop: 4 }}>{finding.issue}</p>
                        <p className="sk-line">Fix: {finding.fix}</p>
                      </div>
                    ))}
                  </AiReviewCard>
                )}
                {prComments.length > 0 && (
                  <div className="tz-card">
                    <div className="tz-card-head">
                      <div>
                        <h2 className="tz-card-title">PR-Style Code Review</h2>
                        <p className="tz-card-sub">Showing up to 40 comments, worst first.</p>
                      </div>
                    </div>
                    <ExpandTable
                      label="PR-style review comments"
                      rows={prComments.slice(0, 40)}
                      columns={prCols}
                      minWidth={900}
                      maxHeight={680}
                      rowKey={(c, i) => `${c.file}-${c.line}-${i}`}
                      renderDetail={(c) => (
                        <>
                          <Block label="Issue">
                            <p>{c.issue}</p>
                          </Block>
                          {c.snippet && <CodeBlock title={`${c.file}${c.line ? `:${c.line}` : ''}`} code={c.snippet} maxHeight={200} />}
                          {c.dataflow_steps && c.dataflow_steps.length > 0 && (
                            <Block label="Dataflow path">
                              <ol className="sk-flow">
                                {c.dataflow_steps.map((step, i) => (
                                  <li key={i}>
                                    {step.role ? `${step.role.replace('taint_', '')}: ` : `${i + 1}. `}
                                    {step.file ? `${step.file}:` : ''}{step.line} {step.message || step.content || ''}
                                  </li>
                                ))}
                              </ol>
                            </Block>
                          )}
                          <div className="sk-detail-grid">
                            <Block label="Impact">
                              <p>{c.impact}</p>
                            </Block>
                            <Block label="Fix">
                              <p>{c.fix_suggestion}</p>
                            </Block>
                            {c.corroborated_by && c.corroborated_by.length > 0 && (
                              <Block label="Also reported by">
                                <p>{c.corroborated_by.join(', ')}</p>
                              </Block>
                            )}
                            <Block label="Reference">
                              <p className="tz-mono">{c.evidence_id || c.module}</p>
                            </Block>
                          </div>
                        </>
                      )}
                    />
                  </div>
                )}
              </div>
            )}

            {activeTab === 'analysis' && (
              <div className="sk-pad">
                {results.analysis_coverage && (
                  <Card title="Analysis coverage" sub="What the static analysis could and could not see.">
                    <div className="tz-grid-stats">
                      <div className="tz-mini"><span>Entrypoints</span><b>{results.analysis_coverage.entrypoints_found}</b></div>
                      <div className="tz-mini"><span>Import edges</span><b>{results.analysis_coverage.import_edges}</b></div>
                      <div className="tz-mini"><span>Dynamic imports</span><b>{results.analysis_coverage.dynamic_import_sites}</b></div>
                      <div className="tz-mini"><span>Dead-code analysis</span><b>{results.analysis_coverage.file_level_dead_code_analysis ? 'On' : 'Off'}</b></div>
                    </div>
                  </Card>
                )}

                {results.sast && (
                  <Card title="Vulnerability Scan (SAST)" icon={ShieldQuestion}>
                    {results.sast.error ? (
                      <Notice tone="red">SAST pass failed: {results.sast.error}</Notice>
                    ) : (
                      <div style={{ display: 'grid', gap: 12 }}>
                        <div className="sk-chips">
                          <TierTag tier="confirmed" title="dataflow-proven" />
                          <span className="sk-line">{results.sast.tier_counts?.confirmed ?? 0} confirmed (dataflow-proven)</span>
                          <Tag tone="amber">{results.sast.tier_counts?.needs_review ?? 0} need review</Tag>
                          <Tag>{results.sast.tier_counts?.suppressed ?? 0} hidden</Tag>
                        </div>
                        <div className="tz-grid-stats">
                          {Object.entries(results.sast.engines || {}).map(([name, engine]) => (
                            <div key={name} className="tz-mini">
                              <span>{name.replace('_', ' ')}</span>
                              <b style={{ color: engine.ran ? 'var(--green)' : 'var(--amber)', fontSize: 14 }}>
                                {engine.ran ? 'ran' : engine.enabled === false ? 'disabled' : 'not available'}
                              </b>
                              {!engine.ran && engine.reason && <em>{engine.reason}</em>}
                            </div>
                          ))}
                        </div>
                        {Object.values(results.sast.engines || {}).some((e) => e.enabled !== false && !e.ran) && (
                          <Notice>Dataflow engines that did not run cannot confirm injection findings; coverage is reduced to pattern rules.</Notice>
                        )}
                      </div>
                    )}
                  </Card>
                )}

                {(results.workflow_graph || results.build_test_evidence) && (
                  <div className="sk-grid-2">
                    {results.workflow_graph && (
                      <Card title="Workflow Graph Review" icon={GitBranch}>
                        <div style={{ display: 'grid', gap: 8 }}>
                          {results.workflow_graph.observed_edges.map((edge, index) => (
                            <p key={index} className="sk-line">
                              {edge.from} {'->'} {edge.to}: {edge.evidence}
                            </p>
                          ))}
                          {results.workflow_graph.broken_edges.slice(0, 12).map((edge, index) => (
                            <Notice key={index}>
                              <strong style={{ fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.05em', marginRight: 8 }}>Needs verification</strong>
                              {edge.file}{edge.line ? `:${edge.line}` : ''}: {edge.issue}
                            </Notice>
                          ))}
                          {(results.workflow_graph.routes || []).slice(0, 8).map((route, index) => (
                            <p key={`route-${index}`} className="sk-mono-line">
                              {route.kind}: {route.endpoint} - {route.file}:{route.line}
                            </p>
                          ))}
                        </div>
                      </Card>
                    )}

                    {results.build_test_evidence && (
                      <Card title="Build/Test Evidence" icon={ListChecks}>
                        <div style={{ display: 'grid', gap: 8 }}>
                          <p className="sk-line">{results.build_test_evidence.manifests.length} manifest/build file(s) detected</p>
                          <p className="sk-line">{results.build_test_evidence.test_files_detected.length} test file(s) detected</p>
                          {Object.entries(results.build_test_evidence.commands || {}).map(([name, commands]) =>
                            commands.length ? (
                              <p key={name} className="sk-mono-line">
                                {name}: {commands.slice(0, 3).join(', ')}
                              </p>
                            ) : null
                          )}
                          {results.build_test_evidence.warnings.slice(0, 10).map((warning, index) => (
                            <Notice key={index}>{warning}</Notice>
                          ))}
                        </div>
                      </Card>
                    )}
                  </div>
                )}

                {results.dependency_risk && results.dependency_risk.findings.length > 0 && (
                  <Card title="Dependency Risk Evidence" icon={PackageSearch} bodyClass="">
                    <MiniTable
                      minWidth={620}
                      headers={['Severity', 'Confidence', 'Location', 'Evidence']}
                      rows={results.dependency_risk.findings.slice(0, 12).map((finding) => [
                        <Sev key="s" severity={String(finding.severity || 'info')} />,
                        <TierTag key="t" tier={String(finding.confidence_tier || 'needs_review')} />,
                        <span key="l" className="tz-mono">{String(finding.file || 'repository')}:{String(finding.line || '')}</span>,
                        <span key="d" className="sk-wrap">{String(finding.description || finding.rule_id || 'Dependency evidence')}</span>,
                      ])}
                    />
                  </Card>
                )}

                {workflowTables.length > 0 && (
                  <Card title="Workflow and Deep Audit Tables" sub="Preserved workbook sheets for workflow gaps, buyer-safe risks, build status, remediation, and evidence.">
                    <div style={{ display: 'grid', gap: 18 }}>
                      {workflowTables.slice(0, 8).map((table) => {
                        const heads = table.headers.filter(Boolean).slice(0, 8);
                        return (
                          <div key={table.sheet}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                              <span className="tz-label" style={{ margin: 0 }}>{table.sheet}</span>
                              <span className="tz-muted" style={{ fontSize: 12 }}>{table.row_count} row(s)</span>
                            </div>
                            <MiniTable
                              minWidth={Math.max(520, heads.length * 130)}
                              headers={heads}
                              rows={table.rows.slice(0, 12).map((row) => heads.map((h) => <span key={h} className="sk-wrap">{row[h] || ''}</span>))}
                            />
                          </div>
                        );
                      })}
                    </div>
                  </Card>
                )}
              </div>
            )}

            {activeTab === 'files' && (
              <MiniTable
                minWidth={620}
                headers={['File', 'Trust score', 'Band', 'Top categories']}
                rows={trustEntries
                  .sort(([, a], [, b]) => a.trust_score - b.trust_score)
                  .slice(0, 10)
                  .map(([path, trust]) => [
                    <span key="f" className="tz-ellipsis tz-mono" style={{ maxWidth: 360 }} title={path}>{path}</span>,
                    <b key="s" style={{ fontVariantNumeric: 'tabular-nums' }}>{trust.trust_score}</b>,
                    <span key="b" className="sk-band" data-band={trust.trust_band} style={{ marginTop: 0 }}>{trust.trust_band}</span>,
                    <span key="c" className="tz-muted">{trust.top_categories.join(', ')}</span>,
                  ])}
              />
            )}
          </section>
        </>
      )}
    </div>
  );
}
