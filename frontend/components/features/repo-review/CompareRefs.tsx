'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GitCompare, ShieldCheck } from 'lucide-react';
import { repoReviewApi, type RepoReviewComment, type ReviewerMode } from '@/lib/api/repo-review';
import { useUIStore } from '@/lib/store/uiStore';
import { NeonButton } from '@/components/ui/NeonButton';
import {
  Block,
  Card,
  CheckRow,
  CodeBlock,
  type Col,
  ExpandTable,
  FailedPanel,
  Field,
  Points,
  ProgressPanel,
  SegTabs,
  Sev,
  StripCell,
  Tag,
  UploadLayout,
  WhatItChecks,
} from '@/components/features/scanner/ScannerKit';

const MODES: Record<ReviewerMode, string> = {
  production_readiness: 'Production Readiness Auditor',
  strict_security: 'Strict Security Reviewer',
  buyer_due_diligence: 'Startup Buyer Due Diligence',
  owasp_sast: 'OWASP/SAST Reviewer',
};

type Bucket = 'new' | 'fixed' | 'carried';

const cols: Col<RepoReviewComment>[] = [
  { key: 'sev', header: 'Severity', cell: (c) => <Sev severity={c.severity} /> },
  { key: 'mod', header: 'Source', cell: (c) => <Tag>{c.evidence_id || c.module}</Tag> },
  {
    key: 'file',
    header: 'Location',
    cell: (c) => (
      <span className="tz-ellipsis tz-mono" style={{ maxWidth: 280 }} title={`${c.file}${c.line ? `:${c.line}` : ''}`}>
        {c.file}
        {c.line ? `:${c.line}` : ''}
      </span>
    ),
  },
  { key: 'issue', header: 'Issue', cell: (c) => <span className="sk-clamp" style={{ minWidth: 260, maxWidth: 480 }} title={c.issue}>{c.issue}</span> },
];

/** "Compare two refs" panel: reviews a base and a head ref of one repository and diffs their findings. */
export function CompareRefs() {
  const addToast = useUIStore((s) => s.addToast);
  const [repoUrl, setRepoUrl] = useState('');
  const [baseRef, setBaseRef] = useState('');
  const [headRef, setHeadRef] = useState('');
  const [monorepoPath, setMonorepoPath] = useState('');
  const [token, setToken] = useState('');
  const [mode, setMode] = useState<ReviewerMode>('production_readiness');
  const [history, setHistory] = useState(false);
  const [reviewId, setReviewId] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [bucket, setBucket] = useState<Bucket>('new');

  const { data: job, isLoading } = useQuery({
    queryKey: ['repo-review-compare', reviewId],
    queryFn: () => repoReviewApi.getCompare(reviewId as string),
    enabled: Boolean(reviewId),
    refetchInterval: (q) => {
      const s = q.state.data?.status;
      return s === 'completed' || s === 'failed' ? false : 3000;
    },
  });
  const results = job?.results;

  const badUrl = repoUrl.trim() !== '' && !/^(https?:\/\/|ssh:\/\/|git@|git:\/\/)/i.test(repoUrl.trim());
  const sameRef = baseRef.trim() === headRef.trim();
  const canStart = repoUrl.trim() !== '' && !badUrl && baseRef.trim() !== '' && headRef.trim() !== '' && !sameRef;

  const start = async () => {
    setStarting(true);
    try {
      const common = {
        repo_url: repoUrl.trim(),
        reviewer_mode: mode,
        include_full_git_history: history,
        monorepo_path: monorepoPath.trim() || undefined,
        private_token: token.trim() || undefined,
      };
      const r = await repoReviewApi.compareGit({
        base: { ...common, ref: baseRef.trim() },
        head: { ...common, ref: headRef.trim() },
      });
      setReviewId(r.review_id);
      setBucket('new');
      addToast('Compare review started', 'success');
    } catch (e: any) {
      addToast(e?.message || 'Failed to start compare review', 'error');
    } finally {
      setStarting(false);
    }
  };

  const running = Boolean(reviewId) && (isLoading || job?.status === 'running');
  const counts = results?.remediation_progress ?? { new: 0, fixed: 0, carried: 0 };
  const rows: RepoReviewComment[] = !results ? [] : bucket === 'new' ? results.new_findings : bucket === 'fixed' ? results.fixed_findings : results.carried_findings;

  return (
    <>
      <UploadLayout
        main={
          <Card title="Compare two refs" sub="Review a base and a head ref of the same repository, then see which findings are new, fixed or carried over.">
            <form
              className="sk-form"
              onSubmit={(e) => {
                e.preventDefault();
                if (canStart && !starting) start();
              }}
            >
              <Field label="Repository URL" hint="HTTPS or SSH clone URL.">
                <input type="url" value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} placeholder="https://github.com/org/repo.git" aria-invalid={badUrl || undefined} />
                {badUrl && <p className="sk-hint" style={{ color: 'var(--red)' }}>Enter a full clone URL, e.g. https://github.com/org/repo.git</p>}
              </Field>
              <div className="sk-two">
                <Field label="Base ref" hint="Branch, tag or commit to compare from.">
                  <input type="text" value={baseRef} onChange={(e) => setBaseRef(e.target.value)} placeholder="main" />
                </Field>
                <Field label="Head ref" hint="Branch, tag or commit to compare to.">
                  <input type="text" value={headRef} onChange={(e) => setHeadRef(e.target.value)} placeholder="feature/login-fix" aria-invalid={(sameRef && headRef.trim() !== '') || undefined} />
                  {sameRef && headRef.trim() !== '' && <p className="sk-hint" style={{ color: 'var(--amber)' }}>Base and head are the same ref.</p>}
                </Field>
              </div>
              <div className="sk-two">
                <Field label="Monorepo path" hint="Optional. Review only this sub-directory.">
                  <input type="text" value={monorepoPath} onChange={(e) => setMonorepoPath(e.target.value)} placeholder="services/api" />
                </Field>
                <Field label="Private repo token" hint="Only needed for private repositories.">
                  <input type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" />
                </Field>
              </div>
              <div>
                <span className="tz-label">Reviewer mode</span>
                <div className="sk-modes">
                  {(Object.keys(MODES) as ReviewerMode[]).map((m) => (
                    <button key={m} type="button" className="sk-mode" aria-pressed={mode === m} onClick={() => setMode(m)}>
                      {MODES[m]}
                    </button>
                  ))}
                </div>
              </div>
              <CheckRow checked={history} onChange={setHistory} title="Scan full Git history for removed secrets" text="Slower: clones full history for both refs." />
              <div className="sk-actions">
                <NeonButton type="submit" disabled={!canStart || starting || running} isLoading={starting}>
                  <GitCompare className="mr-2 h-4 w-4" />
                  Compare refs
                </NeonButton>
              </div>
            </form>
          </Card>
        }
        aside={
          <WhatItChecks title="How it compares">
            <Points
              items={[
                'Both refs get the full unified review: code audit, secrets, SAST, container/IaC and CSPM.',
                'A finding is the same when file, line and issue text match.',
                'The verdict is judged on the head ref only.',
                'Each review clones the repository, so compares take roughly twice as long as one review.',
              ]}
            />
          </WhatItChecks>
        }
      />

      {running && <ProgressPanel noun="Compare" stage={job?.progress?.stage || 'starting'} percentage={job?.progress?.percentage} />}
      {job?.status === 'failed' && <FailedPanel noun="Compare" error={job.progress?.error} />}

      {job?.status === 'completed' && results && (
        <>
          <div className="tz-strip" aria-label="Compare summary">
            <StripCell label="Verdict (head)" wide small sub={results.head.ref ? `head ${results.head.ref}` : undefined}>
              <span style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600 }}>
                <ShieldCheck style={{ width: 16, height: 16, color: 'var(--accent)', flex: 'none' }} />
                <span className="tz-ellipsis" title={results.final_verdict}>{results.final_verdict}</span>
              </span>
            </StripCell>
            <StripCell label="New" sub="introduced in head"><span style={{ color: counts.new ? 'var(--red)' : undefined }}>{counts.new}</span></StripCell>
            <StripCell label="Fixed" sub="gone in head"><span style={{ color: counts.fixed ? 'var(--green)' : undefined }}>{counts.fixed}</span></StripCell>
            <StripCell label="Carried" sub="in both">{counts.carried}</StripCell>
          </div>

          <Card title="Summary">
            <p className="tz-lead" style={{ color: 'rgb(var(--c-text))' }}>{results.buyer_ready_statement}</p>
            <p className="tz-muted" style={{ fontSize: 12.5, margin: '8px 0 0' }}>
              Base <span className="tz-mono">{results.base.ref || '-'}</span> ({results.base.final_verdict || 'no verdict'}) to head <span className="tz-mono">{results.head.ref || '-'}</span>. Lists show up to 150 findings each.
            </p>
          </Card>

          <section className="tz-card">
            <div className="tz-card-head">
              <div>
                <h2 className="tz-card-title">Findings diff</h2>
                <p className="tz-card-sub">Open a row for the evidence and the suggested fix.</p>
              </div>
              <SegTabs
                label="Finding group"
                value={bucket}
                onChange={setBucket}
                options={[
                  { id: 'new', label: `New (${counts.new})` },
                  { id: 'fixed', label: `Fixed (${counts.fixed})` },
                  { id: 'carried', label: `Carried (${counts.carried})` },
                ]}
              />
            </div>
            <ExpandTable
              label={`${bucket} findings`}
              rows={rows}
              columns={cols}
              minWidth={780}
              maxHeight={620}
              empty={bucket === 'new' ? 'No new findings in the head ref.' : bucket === 'fixed' ? 'No findings were fixed between these refs.' : 'No findings carried over.'}
              rowKey={(c, i) => `${bucket}-${c.file}-${c.line}-${i}`}
              renderDetail={(c) => (
                <>
                  <Block label="Issue"><p>{c.issue}</p></Block>
                  {c.snippet && <CodeBlock title={`${c.file}${c.line ? `:${c.line}` : ''}`} code={c.snippet} maxHeight={200} />}
                  <div className="sk-detail-grid">
                    <Block label="Impact"><p>{c.impact}</p></Block>
                    <Block label="Fix"><p>{c.fix_suggestion}</p></Block>
                  </div>
                </>
              )}
            />
          </section>
        </>
      )}
    </>
  );
}
