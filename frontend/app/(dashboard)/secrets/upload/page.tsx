'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { secretsApi } from '@/lib/api/secrets';
import { NeonButton } from '@/components/ui/NeonButton';
import { useUIStore } from '@/lib/store/uiStore';
import { Upload, Archive, GitBranch } from 'lucide-react';
import {
  UploadLayout,
  Card,
  SegTabs,
  DropZone,
  Field,
  UploadProgress,
  WhatItChecks,
  Points,
  RecentScans,
  Notice,
} from '@/components/features/scanner/ScannerKit';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

export default function SecretsUploadPage() {
  return (
    <TenantGate>
      <SecretsUploadView />
    </TenantGate>
  );
}

function SecretsUploadView() {
  const router = useRouter();
  const addToast = useUIStore((state) => state.addToast);
  const [file, setFile] = useState<File | null>(null);
  const [sourceMode, setSourceMode] = useState<'upload' | 'git'>('upload');
  const [repoUrl, setRepoUrl] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);

  const handleUpload = async () => {
    if (sourceMode === 'git') {
      if (!repoUrl.trim()) {
        addToast('Repository URL is required', 'error');
        return;
      }
      setIsUploading(true);
      setUploadProgress(10);
      try {
        const result = await secretsApi.analyzeGit({
          repo_url: repoUrl.trim(),
          ref: repoRef.trim() || undefined,
        });
        addToast('Git secrets scan started', 'success');
        router.push(`/secrets/${result.scan_id}`);
      } catch (error: any) {
        addToast(error.message || 'Failed to clone repository', 'error');
        setIsUploading(false);
      }
      return;
    }

    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.zip')) {
      addToast('Only .zip uploads are supported', 'error');
      return;
    }

    setIsUploading(true);
    setUploadProgress(0);

    try {
      const result = await secretsApi.analyze(file, (progress) => {
        setUploadProgress(progress);
      });

      addToast('Secrets scan started', 'success');
      router.push(`/secrets/${result.scan_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to upload repository', 'error');
      setIsUploading(false);
    }
  };

  const badZip = sourceMode === 'upload' && file !== null && !file.name.toLowerCase().endsWith('.zip');
  const badUrl = sourceMode === 'git' && repoUrl.trim() !== '' && !/^(https?:\/\/|ssh:\/\/|git@|git:\/\/)/i.test(repoUrl.trim());

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Operations', 'Secrets', 'New scan']} title="Secrets Scan" subtitle="Upload your repository as a .zip. If it includes a .git directory, full commit history is scanned too (loose objects + packfiles) - secrets that were committed and later removed from the working tree are still caught." />

      <UploadLayout
        main={
          <Card title="Repository source" sub="Include the .git directory in a ZIP to scan commit history as well.">
            <div className="sk-form">
              <SegTabs
                label="Source"
                value={sourceMode}
                onChange={setSourceMode}
                disabled={isUploading}
                options={[
                  { id: 'upload', label: 'Upload ZIP', icon: Archive },
                  { id: 'git', label: 'Git Repository', icon: GitBranch },
                ]}
              />

              {sourceMode === 'git' ? (
                <div className="sk-two is-wide-left">
                  <Field label="Repository URL" hint="HTTPS or SSH clone URL. Full history is scanned.">
                    <input
                      type="url"
                      value={repoUrl}
                      onChange={(e) => setRepoUrl(e.target.value)}
                      placeholder="https://github.com/org/repo.git"
                      disabled={isUploading}
                      aria-invalid={badUrl || undefined}
                    />
                    {badUrl && <p className="sk-hint" style={{ color: 'var(--red)' }}>Enter a full clone URL, e.g. https://github.com/org/repo.git</p>}
                  </Field>
                  <Field label="Branch, tag or ref" hint="Optional. Defaults to the default branch.">
                    <input
                      type="text"
                      value={repoRef}
                      onChange={(e) => setRepoRef(e.target.value)}
                      placeholder="branch/tag/ref (optional)"
                      disabled={isUploading}
                    />
                  </Field>
                </div>
              ) : (
                <>
                  <DropZone
                    file={file}
                    onFile={setFile}
                    accept=".zip"
                    icon={Archive}
                    prompt="Drag and drop a repository .zip here"
                    hint="Include the .git directory to enable commit-history scanning."
                    formats={['.zip']}
                    disabled={isUploading}
                  />
                  {badZip && <Notice tone="red">Only .zip uploads are supported. Choose a different file.</Notice>}
                </>
              )}

              {isUploading && <UploadProgress value={uploadProgress} />}

              <div className="sk-actions">
                <NeonButton
                  onClick={handleUpload}
                  disabled={(sourceMode === 'upload' ? !file : !repoUrl.trim()) || isUploading}
                  isLoading={isUploading}
                >
                  <Upload className="w-4 h-4 mr-2" />
                  {isUploading ? 'Uploading...' : 'Start Scan'}
                </NeonButton>
                <NeonButton variant="ghost" onClick={() => router.back()} disabled={isUploading}>
                  Cancel
                </NeonButton>
              </div>
            </div>
          </Card>
        }
        aside={
          <>
            <WhatItChecks>
              <Points
                items={[
                  'Cloud provider keys (AWS, GCP, Azure), private keys and certificates.',
                  'Database connection strings and SaaS or API tokens (GitHub, Slack, Stripe, Twilio, SendGrid, OpenAI, Anthropic).',
                  'Generic high-entropy credentials.',
                  'Secret values are never stored in full. Only a redacted snippet is kept.',
                ]}
              />
            </WhatItChecks>
            <RecentScans queryKey="secrets-scans" fetcher={() => secretsApi.list()} hrefFor={(r) => `/secrets/${r.scan_id}`} />
          </>
        }
      />
    </div>
  );
}
