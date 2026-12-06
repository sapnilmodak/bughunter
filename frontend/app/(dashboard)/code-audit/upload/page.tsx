'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { codeAuditApi } from '@/lib/api/code-audit';
import { NeonButton } from '@/components/ui/NeonButton';
import { useUIStore } from '@/lib/store/uiStore';
import { GitBranch, Upload, ShieldCheck, Archive } from 'lucide-react';
import {
  UploadLayout,
  Card,
  DropZone,
  Field,
  CheckRow,
  UploadProgress,
  WhatItChecks,
  Points,
  RecentScans,
  Notice,
} from '@/components/features/scanner/ScannerKit';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

const MODE_LABEL = {
  production_readiness: 'Production Readiness Auditor',
  strict_security: 'Strict Security Reviewer',
  buyer_due_diligence: 'Startup Buyer Due Diligence',
  owasp_sast: 'OWASP/SAST Reviewer',
} as const;

type ReviewerMode = keyof typeof MODE_LABEL;

export default function CodeAuditUploadPage() {
  return (
    <TenantGate>
      <CodeAuditUploadView />
    </TenantGate>
  );
}

function CodeAuditUploadView() {
  const router = useRouter();
  const addToast = useUIStore((state) => state.addToast);
  const [file, setFile] = useState<File | null>(null);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);
  const [repoUrl, setRepoUrl] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [reviewerMode, setReviewerMode] = useState<ReviewerMode>('production_readiness');
  const [includeHistory, setIncludeHistory] = useState(false);
  const [monorepoPath, setMonorepoPath] = useState('');
  const [privateToken, setPrivateToken] = useState('');
  const [isGitStarting, setIsGitStarting] = useState(false);

  const handleUpload = async () => {
    if (!file) return;
    const lowerName = file.name.toLowerCase();
    if (!lowerName.endsWith('.zip') && !lowerName.endsWith('.xlsx')) {
      addToast('Upload a .zip source archive or .xlsx audit workbook', 'error');
      return;
    }

    setIsUploading(true);
    setUploadProgress(0);

    try {
      const result = lowerName.endsWith('.xlsx')
        ? await codeAuditApi.importWorkbook(file, (progress) => {
            setUploadProgress(progress);
          })
        : await codeAuditApi.analyze(file, (progress) => {
            setUploadProgress(progress);
          });

      addToast(lowerName.endsWith('.xlsx') ? 'Audit workbook imported' : 'Code audit started', 'success');
      router.push(`/code-audit/${result.audit_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to upload codebase', 'error');
      setIsUploading(false);
    }
  };

  const handleGitAudit = async () => {
    const trimmed = repoUrl.trim();
    if (!trimmed) {
      addToast('Enter a Git repository URL', 'error');
      return;
    }
    setIsGitStarting(true);
    try {
      const result = await codeAuditApi.analyzeGit({
        repo_url: trimmed,
        ref: repoRef.trim() || undefined,
        reviewer_mode: reviewerMode,
        include_full_git_history: includeHistory,
        monorepo_path: monorepoPath.trim() || undefined,
        private_token: privateToken.trim() || undefined,
      });
      addToast('Git code audit started', 'success');
      router.push(`/code-audit/${result.audit_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to start Git audit', 'error');
      setIsGitStarting(false);
    }
  };

  const busy = isGitStarting || isUploading;
  const lowerName = file?.name.toLowerCase() ?? '';
  const badFile = file !== null && !lowerName.endsWith('.zip') && !lowerName.endsWith('.xlsx');
  const badUrl = repoUrl.trim() !== '' && !/^(https?:\/\/|ssh:\/\/|git@|git:\/\/)/i.test(repoUrl.trim());

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Analysis', 'Code Audit', 'New Audit']} title="Code Audit" icon={ShieldCheck} subtitle="Upload a codebase .zip or a deep audit .xlsx workbook. Purely offline - your code is never executed." />

      <UploadLayout
        main={
          <>
            <Card title="Upload source" sub="A project .zip is audited; an audit .xlsx workbook is imported as evidence.">
              <div className="sk-form">
                <DropZone
                  file={file}
                  onFile={setFile}
                  accept=".zip,.xlsx"
                  icon={Archive}
                  prompt="Drag and drop a codebase .zip or audit .xlsx here"
                  formats={['.zip', '.xlsx']}
                  disabled={busy}
                />
                {badFile && <Notice tone="red">Upload a .zip source archive or .xlsx audit workbook.</Notice>}

                {isUploading && <UploadProgress value={uploadProgress} />}

                <div className="sk-actions">
                  <NeonButton onClick={handleUpload} disabled={!file || isUploading} isLoading={isUploading}>
                    <Upload className="w-4 h-4 mr-2" />
                    {isUploading ? 'Uploading...' : file?.name.toLowerCase().endsWith('.xlsx') ? 'Import Workbook' : 'Start Audit'}
                  </NeonButton>
                  <NeonButton variant="ghost" onClick={() => router.back()} disabled={isUploading}>
                    Cancel
                  </NeonButton>
                </div>
              </div>
            </Card>

            <Card title="Audit from Git" sub="Clone a branch or tag and run the same low-noise audit pipeline.">
              <div className="sk-form">
                <div className="sk-two is-wide-left">
                  <Field label="Repository URL" hint="HTTPS or SSH clone URL.">
                    <input
                      value={repoUrl}
                      onChange={(e) => setRepoUrl(e.target.value)}
                      placeholder="https://github.com/org/repo.git"
                      disabled={busy}
                      aria-invalid={badUrl || undefined}
                    />
                    {badUrl && <p className="sk-hint" style={{ color: 'var(--red)' }}>Enter a full clone URL, e.g. https://github.com/org/repo.git</p>}
                  </Field>
                  <Field label="Branch or tag" hint="Optional.">
                    <input value={repoRef} onChange={(e) => setRepoRef(e.target.value)} placeholder="branch/tag" disabled={busy} />
                  </Field>
                </div>
                <div className="sk-two is-wide-left">
                  <Field label="Monorepo path" hint="Optional. Audit only this sub-directory.">
                    <input value={monorepoPath} onChange={(e) => setMonorepoPath(e.target.value)} placeholder="monorepo path, optional" disabled={busy} />
                  </Field>
                  <Field label="Private repo token" hint="Only needed for private repositories.">
                    <input type="password" value={privateToken} onChange={(e) => setPrivateToken(e.target.value)} placeholder="private repo token" disabled={busy} autoComplete="off" />
                  </Field>
                </div>

                <div>
                  <span className="tz-label">Reviewer mode</span>
                  <div className="sk-modes">
                    {(Object.keys(MODE_LABEL) as ReviewerMode[]).map((mode) => (
                      <button
                        key={mode}
                        type="button"
                        className="sk-mode"
                        aria-pressed={reviewerMode === mode}
                        onClick={() => setReviewerMode(mode)}
                        disabled={busy}
                      >
                        {MODE_LABEL[mode]}
                      </button>
                    ))}
                  </div>
                </div>

                <CheckRow
                  checked={includeHistory}
                  onChange={setIncludeHistory}
                  disabled={busy}
                  title="Include full Git history for removed secrets"
                  text="Also scans past commits so secrets that were committed and later deleted are still reported."
                />

                <div className="sk-actions">
                  <NeonButton
                    type="button"
                    variant="secondary"
                    onClick={handleGitAudit}
                    disabled={!repoUrl.trim() || isGitStarting || isUploading}
                    isLoading={isGitStarting}
                  >
                    <GitBranch className="w-4 h-4 mr-2" />
                    {isGitStarting ? 'Starting Git Audit...' : 'Start Git Audit'}
                  </NeonButton>
                </div>
              </div>
            </Card>
          </>
        }
        aside={
          <>
            <WhatItChecks title="How it works">
              <Points
                items={[
                  'Upload source: a zip of the project or a git URL.',
                  'Verify: every finding is checked for proof by the verification gate.',
                  'Report: production-readiness verdict with SARIF, PDF and XLSX exports.',
                ]}
              />
            </WhatItChecks>
            <WhatItChecks>
              <Points
                items={[
                  'TODO and stub markers, hardcoded secrets, and functions with only a trivial return or pass body.',
                  'Random-based fabricated verdicts and unreferenced ("orphaned") symbols.',
                  'Any OpenAI, Anthropic or Google LLM API usage.',
                ]}
              />
            </WhatItChecks>
            <RecentScans queryKey="code-audits" fetcher={() => codeAuditApi.list()} hrefFor={(r) => `/code-audit/${r.audit_id}`} />
          </>
        }
      />
    </div>
  );
}
