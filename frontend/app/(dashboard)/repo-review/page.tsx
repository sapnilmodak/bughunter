'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { repoReviewApi, type ReviewerMode } from '@/lib/api/repo-review';
import { NeonButton } from '@/components/ui/NeonButton';
import { CompareRefs } from '@/components/features/repo-review/CompareRefs';
import { useUIStore } from '@/lib/store/uiStore';
import { Download, GitBranch, GitCompare, ListChecks, PackageSearch, ShieldCheck } from 'lucide-react';
import {
  AiReviewCard,
  Block,
  Card,
  CheckRow,
  CodeBlock,
  type Col,
  ExpandTable,
  FailedPanel,
  Field,
  MiniTable,
  Notice,
  ProgressPanel,
  Points,
  Sev,
  StatusDot,
  StripCell,
  SeverityBar,
  SeverityCounts,
  SegTabs,
  Tag,
  TierTag,
  UploadLayout,
  WhatItChecks,
} from '@/components/features/scanner/ScannerKit';

const MODE_LABEL: Record<ReviewerMode, string> = {
  production_readiness: 'Production Readiness Auditor',
  strict_security: 'Strict Security Reviewer',
  buyer_due_diligence: 'Startup Buyer Due Diligence',
  owasp_sast: 'OWASP/SAST Reviewer',
};

export default function RepoReviewPage() {
  const addToast = useUIStore((state) => state.addToast);
  const [repoUrl, setRepoUrl] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [monorepoPath, setMonorepoPath] = useState('');
  const [privateToken, setPrivateToken] = useState('');
  const [reviewerMode, setReviewerMode] = useState<ReviewerMode>('production_readiness');
  const [includeHistory, setIncludeHistory] = useState(true);
  const [reviewId, setReviewId] = useState<string | null>(null);
  const [isStarting, setIsStarting] = useState(false);
  const [isExporting, setIsExporting] = useState(false);
  const [reportLang, setReportLang] = useState<'en' | 'ja'>('en');
  const [view, setView] = useState<'single' | 'compare'>('single');

  const { data: job, isLoading } = useQuery({
    queryKey: ['repo-review', reviewId],
    queryFn: () => repoReviewApi.get(reviewId as string),
    enabled: Boolean(reviewId),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'completed' || status === 'failed' ? false : 2500;
    },
  });

  const results = job?.results;
  const [tier, setTier] = useState<'confirmed' | 'needs_review'>('confirmed');
  const tierComments = useMemo(
    () => (results?.pr_comments || []).filter((c) => (c.confidence === 'confirmed') === (tier === 'confirmed')),
    [results, tier]
  );
  const topComments = useMemo(() => tierComments.slice(0, 80), [tierComments]);

  const startReview = async () => {
    if (!repoUrl.trim()) {
      addToast('Repository URL is required', 'error');
      return;
    }
    setIsStarting(true);
    try {
      const started = await repoReviewApi.analyzeGit({
        repo_url: repoUrl.trim(),
        ref: repoRef.trim() || undefined,
        reviewer_mode: reviewerMode,
        include_full_git_history: includeHistory,
        monorepo_path: monorepoPath.trim() || undefined,
        private_token: privateToken.trim() || undefined,
      });
      setReviewId(started.review_id);
      addToast('Unified repo review started', 'success');
    } catch (error: any) {
      addToast(error.message || 'Failed to start repo review', 'error');
    } finally {
      setIsStarting(false);
    }
  };

  const downloadBlob = (blob: Blob, filename: string) => {
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  };

  const exportReport = async (format: 'pdf' | 'xlsx' | 'sarif') => {
    if (!reviewId) return;
    setIsExporting(true);
    try {
      const blob = format === 'pdf'
        ? await repoReviewApi.exportPdf(reviewId, reportLang)
        : format === 'xlsx'
          ? await repoReviewApi.exportXlsx(reviewId, reportLang)
          : await repoReviewApi.exportSarif(reviewId);
      downloadBlob(blob, `repo-review-${reviewId}.${format}`);
    } catch (error: any) {
      addToast(error.message || 'Export failed', 'error');
    } finally {
      setIsExporting(false);
    }
  };

  const runGate = async () => {
    if (!reviewId) return;
    try {
      const gate = await repoReviewApi.ciGate(reviewId, { fail_on: 'high', max_allowed: 0 });
      addToast(gate.summary, gate.passed ? 'success' : 'error');
    } catch (error: any) {
      addToast(error.message || 'CI gate failed', 'error');
    }
  };

  const badUrl = repoUrl.trim() !== '' && !/^(https?:\/\/|ssh:\/\/|git@|git:\/\/)/i.test(repoUrl.trim());
  type Comment = (typeof topComments)[number];
  const commentCols: Col<Comment>[] = [
    { key: 'sev', header: 'Severity', cell: (c) => <Sev severity={c.severity} /> },
    { key: 'conf', header: 'Confidence', cell: (c) => <TierTag tier={c.confidence === 'confirmed' ? 'confirmed' : 'needs_review'} title={c.confidence_reason} /> },
    { key: 'mod', header: 'Source', cell: (c) => <Tag>{c.evidence_id || c.module}</Tag> },
    {
      key: 'file',
      header: 'Location',
      cell: (c) => (
        <span className="tz-ellipsis tz-mono" style={{ maxWidth: 280 }} title={`${c.file}${c.line ? `:${c.line}` : ''}`}>
          {c.file}{c.line ? `:${c.line}` : ''}
        </span>
      ),
    },
    { key: 'issue', header: 'Issue', cell: (c) => <span className="sk-clamp" style={{ minWidth: 260, maxWidth: 480 }} title={c.issue}>{c.issue}</span> },
  ];

  const reviewing = Boolean(reviewId) && (isLoading || job?.status === 'running');

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Operations', 'Unified Repo Review']} title="Unified Repo Review" icon={GitCompare} subtitle="One Git URL runs code audit, secrets, SAST, container/IaC, and CSPM, then produces a single evidence-first review." />

      <SegTabs label="Review type" value={view} onChange={setView} options={[{ id: 'single', label: 'Single review', icon: GitBranch }, { id: 'compare', label: 'Compare two refs', icon: GitCompare }]} />

      {view === 'compare' ? (
        <CompareRefs />
      ) : (
      <>
      <UploadLayout
        main={
          <Card title="Repository" sub="Clone a Git repository and run every scanner against it in one pass.">
            <div className="sk-form">
              <div className="sk-two is-wide-left">
                <Field label="Repository URL" hint="HTTPS or SSH clone URL.">
                  <input
                    type="url"
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                    placeholder="https://github.com/org/repo.git"
                    aria-invalid={badUrl || undefined}
                  />
                  {badUrl && <p className="sk-hint" style={{ color: 'var(--red)' }}>Enter a full clone URL, e.g. https://github.com/org/repo.git</p>}
                </Field>
                <Field label="Branch or ref" hint="Optional.">
                  <input type="text" value={repoRef} onChange={(e) => setRepoRef(e.target.value)} placeholder="branch/ref" />
                </Field>
              </div>

              <div className="sk-two is-wide-left">
                <Field label="Monorepo path" hint="Optional. Review only this sub-directory.">
                  <input type="text" value={monorepoPath} onChange={(e) => setMonorepoPath(e.target.value)} placeholder="monorepo path, optional" />
                </Field>
                <Field label="Private repo token" hint="Only needed for private repositories.">
                  <input type="password" value={privateToken} onChange={(e) => setPrivateToken(e.target.value)} placeholder="private repo token" autoComplete="off" />
                </Field>
              </div>

              <div>
                <span className="tz-label">Reviewer mode</span>
                <div className="sk-modes">
                  {(Object.keys(MODE_LABEL) as ReviewerMode[]).map((mode) => (
                    <button key={mode} type="button" className="sk-mode" aria-pressed={reviewerMode === mode} onClick={() => setReviewerMode(mode)}>
                      {MODE_LABEL[mode]}
                    </button>
                  ))}
                </div>
              </div>

              <CheckRow
                checked={includeHistory}
                onChange={setIncludeHistory}
                title="Scan full Git history for removed secrets"
                text="Also scans past commits so secrets that were committed and later deleted are still reported."
              />

              <div className="sk-actions">
                <NeonButton onClick={startReview} disabled={isStarting || !repoUrl.trim()} isLoading={isStarting}>
                  <GitCompare className="mr-2 h-4 w-4" />
                  Start Unified Review
                </NeonButton>
              </div>
            </div>
          </Card>
        }
        aside={
          <WhatItChecks title="What runs">
            <Points
              items={[
                'Code audit: stubs, fabricated checks, orphaned code and LLM API usage.',
                'Secrets: working tree and, optionally, full git history.',
                'SAST, container/IaC and CSPM across every supported file in the repository.',
                'One evidence-first verdict with SARIF, PDF and XLSX exports and a CI gate.',
              ]}
            />
          </WhatItChecks>
        }
      />

      {reviewing && <ProgressPanel noun="Review" stage={job?.progress?.stage || 'starting'} percentage={job?.progress?.percentage} />}

      {job?.status === 'failed' && <FailedPanel noun="Review" error={job.progress?.error} />}

      {job?.status === 'completed' && results && (
        <>
          <div className="tz-strip" aria-label="Review summary">
            <StripCell label="Status" small>
              <StatusDot status={job.status} />
            </StripCell>
            <StripCell
              label="Verdict"
              wide
              small
              sub={results.repo_ingestion ? `${results.repo_ingestion.files_seen} files seen, ${results.repo_ingestion.manifests_detected.length} manifests detected` : undefined}
            >
              <span style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600 }}>
                <ShieldCheck style={{ width: 16, height: 16, color: 'var(--accent)', flex: 'none' }} />
                <span className="tz-ellipsis" title={results.final_verdict}>{results.final_verdict}</span>
              </span>
            </StripCell>
            <StripCell label="Ref" small sub={MODE_LABEL[results.reviewer_mode]}>
              <span className="tz-mono tz-ellipsis" title={results.resolved_ref}>{results.resolved_ref}</span>
            </StripCell>
            <StripCell label="Severity" wide>
              <SeverityBar counts={results.counts_by_severity || {}} />
              <SeverityCounts counts={results.counts_by_severity || {}} />
            </StripCell>
          </div>

          <Card
            title="Verdict"
            sub="Evidence-first review across all scanners."
            aside={
              <>
                <select className="tz-btn" aria-label="Report language" value={reportLang} onChange={(e) => setReportLang(e.target.value as 'en' | 'ja')}>
                  <option value="en">English</option>
                  <option value="ja">日本語</option>
                </select>
                {(['pdf', 'xlsx', 'sarif'] as const).map((fmt) => (
                  <button key={fmt} type="button" className="tz-btn" onClick={() => exportReport(fmt)} disabled={isExporting}>
                    <Download /> {fmt.toUpperCase()}
                  </button>
                ))}
                <button type="button" className="tz-btn" data-tone="primary" onClick={runGate}>
                  CI Gate
                </button>
              </>
            }
          >
            <p className="tz-lead" style={{ color: 'rgb(var(--c-text))' }}>{results.buyer_ready_statement}</p>
          </Card>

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

          <div className="sk-grid-2">
            <Card title="Workflow Graph Review" icon={GitBranch}>
              <div style={{ display: 'grid', gap: 8 }}>
                {results.workflow_graph.observed_edges.map((edge, index) => (
                  <p key={index} className="sk-line">
                    {edge.from} {'->'} {edge.to}: {edge.evidence}
                  </p>
                ))}
                {results.workflow_graph.broken_edges.map((edge, index) => (
                  <Notice key={index} tone="red">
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
                {results.build_test_evidence.warnings.map((warning, index) => (
                  <Notice key={index}>{warning}</Notice>
                ))}
              </div>
            </Card>
          </div>

          {results.dependency_risk && results.dependency_risk.findings.length > 0 && (
            <Card title="Dependency Risk Evidence" icon={PackageSearch} bodyClass="">
              <MiniTable
                minWidth={560}
                headers={['Location', 'Evidence']}
                rows={results.dependency_risk.findings.slice(0, 12).map((finding) => [
                  <span key="l" className="tz-mono">{finding.file}:{finding.line}</span>,
                  <span key="d" className="sk-wrap">{finding.description}</span>,
                ])}
              />
            </Card>
          )}

          {results.remediation_board && (
            <Card title="Client Remediation Board">
              <div className="tz-grid-stats">
                {Object.entries(results.remediation_board.counts || {}).map(([status, count]) => (
                  <div key={status} className="tz-mini">
                    <span style={{ textTransform: 'capitalize' }}>{status.replace(/_/g, ' ')}</span>
                    <b>{count}</b>
                  </div>
                ))}
              </div>
            </Card>
          )}

          <section className="tz-card">
            <div className="tz-card-head">
              <div>
                <h2 className="tz-card-title">PR-Style Comments ({tierComments.length})</h2>
                <p className="tz-card-sub">
                  {tier === 'confirmed'
                    ? 'Proven findings: the scanner holds direct evidence. Not tested at runtime.'
                    : 'Not proven: each needs a reviewer decision and may be a false positive.'}
                </p>
              </div>
              <div style={{ display: 'flex', gap: 6 }} role="group" aria-label="Confidence">
                {([['confirmed', 'Proven'], ['needs_review', 'Needs review']] as const).map(([id, label]) => (
                  <button key={id} type="button" className="tz-btn" data-tone={tier === id ? 'primary' : undefined} aria-pressed={tier === id} onClick={() => setTier(id)}>
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <ExpandTable
              label="PR-style comments"
              rows={topComments}
              columns={commentCols}
              minWidth={780}
              maxHeight={680}
              empty={tier === 'confirmed'
                ? 'No proven findings. Check "Needs review"; this does not show the code is safe.'
                : 'No review items.'}
              rowKey={(c, i) => `${c.file}-${c.line}-${i}`}
              renderDetail={(c) => (
                <>
                  <Block label="Issue">
                    <p>{c.issue}</p>
                  </Block>
                  {c.snippet && <CodeBlock title={`${c.file}${c.line ? `:${c.line}` : ''}`} code={c.snippet} maxHeight={200} />}
                  <div className="sk-detail-grid">
                    <Block label="Impact">
                      <p>{c.impact}</p>
                    </Block>
                    <Block label="Fix">
                      <p>{c.fix_suggestion}</p>
                    </Block>
                  </div>
                </>
              )}
            />
          </section>
        </>
      )}
      </>
      )}
    </div>
  );
}
