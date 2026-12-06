'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { AlertTriangle, ExternalLink, GitPullRequest, RefreshCw, ShieldCheck, Sparkles } from 'lucide-react';
import { remediationApi } from '@/lib/api/remediation';
import { NeonButton } from '@/components/ui/NeonButton';
import { useUIStore } from '@/lib/store/uiStore';
import { EmptyBlock, RelTime, SkeletonRows, StatusDot, StripCell } from '@/components/features/scans/TriageKit';
import { Drawer, Field } from '../_ops/ops';
import { AttemptDrawer } from './AttemptDrawer';

export default function RemediationPage() {
  const addToast = useUIStore((state) => state.addToast);

  const [formOpen, setFormOpen] = useState(false);
  const [openAttemptId, setOpenAttemptId] = useState<string | null>(null);
  const [githubOwner, setGithubOwner] = useState('');
  const [githubRepo, setGithubRepo] = useState('');
  const [githubToken, setGithubToken] = useState('');
  const [filePath, setFilePath] = useState('');
  const [baseBranch, setBaseBranch] = useState('');
  const [vulnerability, setVulnerability] = useState('');
  const [description, setDescription] = useState('');
  const [cwe, setCwe] = useState('');
  const [line, setLine] = useState('');
  const [snippet, setSnippet] = useState('');
  const [severity, setSeverity] = useState('medium');

  const attemptsQuery = useQuery({
    queryKey: ['remediation', 'attempts'],
    queryFn: () => remediationApi.listAttempts({ limit: 20 }),
  });

  const generateMutation = useMutation({
    mutationFn: () =>
      remediationApi.generateFixPR({
        github_owner: githubOwner.trim(),
        github_repo: githubRepo.trim(),
        github_token: githubToken,
        file_path: filePath.trim(),
        base_branch: baseBranch.trim() || undefined,
        finding: {
          vulnerability: vulnerability.trim() || undefined,
          description: description.trim() || undefined,
          cwe: cwe.trim() || undefined,
          line: line.trim() ? Number(line.trim()) : undefined,
          snippet: snippet.trim() || undefined,
          severity,
        },
      }),
    onSuccess: async (result) => {
      addToast(`Pull request #${result.pr_number} opened for review`, 'success');
      setGithubToken('');
      await attemptsQuery.refetch();
    },
    onError: (error: any) => {
      addToast(error?.message || 'Failed to generate fix PR', 'error');
    },
  });

  const canSubmit = Boolean(
    githubOwner.trim() && githubRepo.trim() && githubToken.trim() && filePath.trim() && vulnerability.trim()
  );

  const attempts = attemptsQuery.data || [];
  const succeeded = attempts.filter((a) => a.status === 'succeeded').length;
  const failed = attempts.length - succeeded;
  const rate = attempts.length ? Math.round((succeeded / attempts.length) * 100) : 0;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Remediation']}
        title="GenAI Auto-Remediation"
        icon={Sparkles}
        subtitle="Generates an LLM fix for one finding and opens it as a pull request on your repository. The PR is always left open for human review — nothing is ever auto-merged."
        actions={
          <NeonButton onClick={() => setFormOpen(true)}>
            <Sparkles className="h-4 w-4 mr-2" />
            New fix PR
          </NeonButton>
        }
      />

      <div className="tz-strip" aria-label="Remediation summary">
        <StripCell label="Recent attempts" sub="Last 20">{attemptsQuery.isLoading ? '-' : attempts.length}</StripCell>
        <StripCell label="PRs opened" sub="Awaiting human review">{attemptsQuery.isLoading ? '-' : succeeded}</StripCell>
        <StripCell label="Failed" sub="Needs attention">
          <span style={failed > 0 ? { color: 'var(--red)' } : undefined}>{attemptsQuery.isLoading ? '-' : failed}</span>
        </StripCell>
        <StripCell label="Success rate" sub={attempts.length ? `${succeeded} of ${attempts.length} attempts` : 'No attempts yet'}>
          {attemptsQuery.isLoading ? '-' : attempts.length ? `${rate}%` : '-'}
          {attempts.length > 0 && (
            <div className="tz-meter" style={{ marginTop: 8 }} role="progressbar" aria-valuenow={rate} aria-valuemin={0} aria-valuemax={100}>
              <i style={{ width: `${rate}%` }} />
            </div>
          )}
        </StripCell>
      </div>

      <section className="tz-card" aria-label="Remediation attempts">
        <header className="tz-card-head">
          <div>
            <h2 className="tz-card-title"><GitPullRequest /> Recent Attempts</h2>
            <p className="tz-card-sub">Every generated fix and the pull request it produced. Failed attempts are listed first.</p>
          </div>
          <button type="button" className="tz-btn" onClick={() => void attemptsQuery.refetch()}>
            <RefreshCw /> Refresh
          </button>
        </header>
        {attemptsQuery.isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load attempts" text={(attemptsQuery.error as { message?: string })?.message || 'The API did not respond. Check the connection and try again.'}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void attemptsQuery.refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !attemptsQuery.isLoading && attempts.length === 0 ? (
          <EmptyBlock icon={Sparkles} title="No remediation attempts yet" text="Generate a fix for a SAST or Code Audit finding and it is opened as a pull request for human review.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => setFormOpen(true)}>
              <Sparkles /> New fix PR
            </button>
          </EmptyBlock>
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>File</th>
                  <th>Repository</th>
                  <th>Branch</th>
                  <th>Pull request</th>
                  <th>When</th>
                  <th aria-label="Details" />
                </tr>
              </thead>
              {attemptsQuery.isLoading ? (
                <SkeletonRows rows={5} cols={7} />
              ) : (
                <tbody>
                  {[...attempts]
                    .sort((a, b) => Number(a.status === 'succeeded') - Number(b.status === 'succeeded') || b.created_at - a.created_at)
                    .map((attempt) => (
                      <tr key={attempt.attempt_id}>
                        <td><StatusDot status={attempt.status === 'succeeded' ? 'completed' : 'failed'} label={attempt.status} /></td>
                        <td><code className="tz-mono tz-ellipsis" style={{ maxWidth: 280 }} title={attempt.file_path}>{attempt.file_path}</code></td>
                        <td className="tz-muted">
                          {attempt.github_owner}/{attempt.github_repo}
                        </td>
                        <td><code className="tz-mono tz-muted tz-ellipsis" style={{ maxWidth: 200 }}>{attempt.branch || '-'}</code></td>
                        <td>
                          {attempt.pr_url ? (
                            <a href={attempt.pr_url} target="_blank" rel="noreferrer" className="ops-link">
                              #{attempt.pr_number} <ExternalLink style={{ width: 11, height: 11, display: 'inline' }} />
                            </a>
                          ) : (
                            <span className="tz-muted tz-ellipsis" style={{ maxWidth: 260, color: attempt.error ? 'var(--red)' : undefined }} title={attempt.error || undefined}>
                              {attempt.error || '—'}
                            </span>
                          )}
                        </td>
                        <td><RelTime value={attempt.created_at} seconds /></td>
                        <td>
                          <button type="button" className="tz-btn" onClick={() => setOpenAttemptId(attempt.attempt_id)}>
                            Details
                          </button>
                        </td>
                      </tr>
                    ))}
                </tbody>
              )}
            </table>
          </div>
        )}
      </section>

      <AttemptDrawer attemptId={openAttemptId} onClose={() => setOpenAttemptId(null)} />

      <Drawer
        open={formOpen}
        onClose={() => setFormOpen(false)}
        title="Generate Fix PR"
        sub="Fetches the file from GitHub, drafts an LLM fix and opens a pull request."
        width={620}
        footer={
          <>
            <button type="button" className="tz-btn" onClick={() => setFormOpen(false)}>Close</button>
            <button
              type="button"
              className="tz-btn"
              data-tone="primary"
              onClick={() => generateMutation.mutate()}
              disabled={!canSubmit || generateMutation.isPending}
            >
              <Sparkles /> {generateMutation.isPending ? 'Generating fix and opening PR...' : 'Generate Fix PR'}
            </button>
          </>
        }
      >
        <div className="tz-note" data-tone="amber" style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
          <AlertTriangle style={{ width: 16, height: 16, flex: 'none', marginTop: 2, color: 'var(--amber)' }} />
          <div>
            <strong style={{ color: 'rgb(var(--c-text))' }}>Your GitHub token is used once, then discarded</strong>
            <p style={{ margin: '4px 0 0' }}>
              It is sent only for this request (to read the file and open the PR) and is never
              stored. This feature must also be enabled on the server
              (<span className="tz-mono">AUTO_REMEDIATION_PR_ENABLED</span>).
            </p>
          </div>
        </div>

        {generateMutation.data && (
          <div className="tz-note" data-tone="green" role="status">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--green)', fontWeight: 600 }}>
              <ShieldCheck style={{ width: 16, height: 16 }} />
              Pull request #{generateMutation.data.pr_number} opened
            </div>
            <p style={{ margin: '6px 0 0' }}>{generateMutation.data.explanation}</p>
            <a href={generateMutation.data.pr_url} target="_blank" rel="noreferrer" className="ops-link" style={{ display: 'inline-flex', alignItems: 'center', gap: 4, marginTop: 6 }}>
              View pull request <ExternalLink style={{ width: 12, height: 12 }} />
            </a>
          </div>
        )}

        <div>
          <h3 className="ops-section-h">Repository</h3>
          <div className="ops-form-grid">
            <Field label="GitHub owner/org">
              <input className="ops-mono" value={githubOwner} onChange={(e) => setGithubOwner(e.target.value)} placeholder="acme-corp" />
            </Field>
            <Field label="Repository">
              <input className="ops-mono" value={githubRepo} onChange={(e) => setGithubRepo(e.target.value)} placeholder="internal-app" />
            </Field>
            <Field label="GitHub token (repo write access)" full>
              <input className="ops-mono" type="password" value={githubToken} onChange={(e) => setGithubToken(e.target.value)} placeholder="ghp_..." autoComplete="off" />
            </Field>
            <Field label="File path" full>
              <input className="ops-mono" value={filePath} onChange={(e) => setFilePath(e.target.value)} placeholder="src/api/db.py" />
            </Field>
            <Field label="Base branch (optional)">
              <input className="ops-mono" value={baseBranch} onChange={(e) => setBaseBranch(e.target.value)} placeholder="main" />
            </Field>
            <Field label="Severity">
              <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                {['critical', 'high', 'medium', 'low'].map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </Field>
          </div>
        </div>

        <div>
          <h3 className="ops-section-h">Finding (from a SAST/Code Audit result)</h3>
          <div className="ops-form-grid">
            <Field label="Vulnerability">
              <input value={vulnerability} onChange={(e) => setVulnerability(e.target.value)} placeholder="SQL Injection" />
            </Field>
            <Field label="CWE (optional)">
              <input className="ops-mono" value={cwe} onChange={(e) => setCwe(e.target.value)} placeholder="CWE-89" />
            </Field>
            <Field label="Line (optional)">
              <input className="ops-mono" value={line} onChange={(e) => setLine(e.target.value)} placeholder="42" />
            </Field>
            <Field label="Description" full>
              <textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={2} placeholder="User input concatenated directly into a SQL query without parameterization." />
            </Field>
            <Field label="Snippet (optional)" full>
              <textarea className="ops-mono" value={snippet} onChange={(e) => setSnippet(e.target.value)} rows={3} placeholder={'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")'} />
            </Field>
          </div>
        </div>
      </Drawer>
    </div>
  );
}
