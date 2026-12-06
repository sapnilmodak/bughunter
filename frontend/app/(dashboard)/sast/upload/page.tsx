'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { sastApi } from '@/lib/api/sast';
import { NeonButton } from '@/components/ui/NeonButton';
import { useUIStore } from '@/lib/store/uiStore';
import { Upload, GitBranch, Archive } from 'lucide-react';
import {
  UploadLayout,
  Card,
  SegTabs,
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

export default function SASTUploadPage() {
  return (
    <TenantGate>
      <SASTUploadView />
    </TenantGate>
  );
}

function SASTUploadView() {
  const router = useRouter();
  const addToast = useUIStore((state) => state.addToast);
  const [file, setFile] = useState<File | null>(null);
  const [sourceMode, setSourceMode] = useState<'upload' | 'git'>('upload');
  const [repoUrl, setRepoUrl] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);
  const [deepScan, setDeepScan] = useState(false);

  const handleUpload = async () => {
    if (sourceMode === 'git') {
      if (!repoUrl.trim()) {
        addToast('Repository URL is required', 'error');
        return;
      }
      setIsUploading(true);
      setUploadProgress(10);
      try {
        const result = await sastApi.analyzeGit({
          repo_url: repoUrl.trim(),
          ref: repoRef.trim() || undefined,
          deep_scan: deepScan,
        });
        addToast('Git SAST scan started', 'success');
        router.push(`/sast/${result.scan_id}`);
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
      const result = await sastApi.analyze(file, (progress) => {
        setUploadProgress(progress);
      }, deepScan);

      addToast('SAST scan started', 'success');
      router.push(`/sast/${result.scan_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to upload codebase', 'error');
      setIsUploading(false);
    }
  };

  const badZip = sourceMode === 'upload' && file && !file.name.toLowerCase().endsWith('.zip');
  const badUrl = sourceMode === 'git' && repoUrl.trim() !== '' && !/^(https?:\/\/|ssh:\/\/|git@|git:\/\/)/i.test(repoUrl.trim());

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', "SAST Scan"]} title="SAST Scan" subtitle="Upload your codebase as a .zip for static vulnerability-pattern scanning: SQL injection, command injection, path traversal, SSRF, insecure deserialization, XSS sinks, and hardcoded/weak cryptography. Purely offline pattern matching - your code is never executed." />

      <UploadLayout
        main={
          <Card title="Scan source" sub="Choose where the code comes from.">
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
                  <Field label="Repository URL" hint="HTTPS or SSH clone URL. The repository is cloned read-only.">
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
                  <Field label="Branch, tag or ref" hint="Optional. Defaults to the repository's default branch.">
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
                    prompt="Drag and drop a codebase .zip here"
                    hint="Python, JavaScript/TypeScript, Go, Java, PHP and Ruby sources are scanned."
                    formats={['.zip']}
                    disabled={isUploading}
                  />
                  {badZip && <Notice tone="red">Only .zip uploads are supported. Choose a different file.</Notice>}
                </>
              )}

              <CheckRow
                checked={deepScan}
                onChange={setDeepScan}
                disabled={isUploading}
                title="Deep scan (dataflow / taint-tracking)"
                text="Adds a Semgrep AST pass with interprocedural taint-tracking (source to sink, sanitizer-aware) on top of the built-in pattern rules. Slower, but catches multi-step flows the pattern engine misses. Findings are labelled by engine."
              />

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
                  'Real, CWE-mapped vulnerability classes, not just style or honesty patterns.',
                  'Every finding is static pattern matching, phrased as "possible", never proof of exploitability.',
                  'Your code is never executed and stays on this server.',
                ]}
              />
            </WhatItChecks>
            <RecentScans queryKey="sast-scans" fetcher={() => sastApi.list()} hrefFor={(r) => `/sast/${r.scan_id}`} />
          </>
        }
      />
    </div>
  );
}
