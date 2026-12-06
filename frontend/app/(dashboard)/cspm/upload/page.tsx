'use client';


import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { cspmApi, type CSPMScanMode } from '@/lib/api/cspm';
import { NeonButton } from '@/components/ui/NeonButton';
import { useUIStore } from '@/lib/store/uiStore';
import { Upload, Cloud, FileStack, Package, Archive, GitBranch } from 'lucide-react';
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

const MODE_META: Record<
  CSPMScanMode,
  { label: string; icon: any; accept: string; hint: string }
> = {
  terraform: {
    label: 'Terraform',
    icon: Cloud,
    accept: '.tf,.json,.zip',
    hint: 'Upload a .tf.json file (parsed exactly, pure JSON) or a native .tf file / zip of files (best-effort: literal key=value pairs only, no variable interpolation or for_each/dynamic-block evaluation).',
  },
  cloudformation: {
    label: 'CloudFormation',
    icon: FileStack,
    accept: '.json,.yaml,.yml,.zip',
    hint: 'Upload a CloudFormation template (JSON or YAML, or a zip of them). Intrinsic-function shorthand (!Ref, !GetAtt, !Sub, etc.) in YAML is normalized automatically.',
  },
  helm: {
    label: 'Helm Chart',
    icon: Package,
    accept: '.zip',
    hint: 'Upload a Helm chart directory as a .zip (values.yaml + templates/). values.yaml is parsed exactly; template files using Go-template control flow (if/range/with) are skipped rather than guessed at.',
  },
};

function isRecognizedForMode(mode: CSPMScanMode, filename: string): boolean {
  const lower = filename.toLowerCase();
  if (mode === 'helm') return lower.endsWith('.zip');
  if (mode === 'terraform') {
    return lower.endsWith('.tf') || lower.endsWith('.tf.json') || lower.endsWith('.zip');
  }
  return lower.endsWith('.json') || lower.endsWith('.yaml') || lower.endsWith('.yml') || lower.endsWith('.zip');
}

export default function CSPMUploadPage() {
  return (
    <TenantGate>
      <CSPMUploadView />
    </TenantGate>
  );
}

function CSPMUploadView() {
  const router = useRouter();
  const addToast = useUIStore((state) => state.addToast);
  const [mode, setMode] = useState<CSPMScanMode>('terraform');
  const [file, setFile] = useState<File | null>(null);
  const [sourceMode, setSourceMode] = useState<'upload' | 'git'>('upload');
  const [repoUrl, setRepoUrl] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);

  const meta = MODE_META[mode];

  const handleModeChange = (next: CSPMScanMode) => {
    setMode(next);
    setFile(null);
  };

  const handleUpload = async () => {
    if (sourceMode === 'git') {
      if (!repoUrl.trim()) {
        addToast('Repository URL is required', 'error');
        return;
      }
      setIsUploading(true);
      setUploadProgress(10);
      try {
        const result = await cspmApi.analyzeGit({
          repo_url: repoUrl.trim(),
          ref: repoRef.trim() || undefined,
          modes: [mode],
        });
        addToast(`${result.scans.length} Git CSPM scan(s) started`, 'success');
        router.push(`/cspm/${result.scan_ids[0]}`);
      } catch (error: any) {
        addToast(error.message || 'Failed to clone repository', 'error');
        setIsUploading(false);
      }
      return;
    }

    if (!file) return;
    if (!isRecognizedForMode(mode, file.name)) {
      addToast(`Unrecognized file for ${meta.label} scan (expected: ${meta.accept})`, 'error');
      return;
    }

    setIsUploading(true);
    setUploadProgress(0);

    try {
      const analyzeFn =
        mode === 'terraform'
          ? cspmApi.analyzeTerraform
          : mode === 'cloudformation'
            ? cspmApi.analyzeCloudFormation
            : cspmApi.analyzeHelm;
      const result = await analyzeFn(file, (progress) => setUploadProgress(progress));

      addToast(`${meta.label} scan started`, 'success');
      router.push(`/cspm/${result.scan_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to upload file', 'error');
      setIsUploading(false);
    }
  };

  const wrongType = sourceMode === 'upload' && file !== null && !isRecognizedForMode(mode, file.name);
  const badUrl = sourceMode === 'git' && repoUrl.trim() !== '' && !/^(https?:\/\/|ssh:\/\/|git@|git:\/\/)/i.test(repoUrl.trim());

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Analysis', 'CSPM', 'New scan']} title="CSPM Scan" subtitle="Choose a format, then upload the matching file." />

      <UploadLayout
        main={
          <Card title="Scan configuration" sub="Pick the infrastructure format, then provide the file or repository.">
            <div className="sk-form">
              <div>
                <span className="tz-label">Format</span>
                <SegTabs
                  label="Format"
                  value={mode}
                  onChange={handleModeChange}
                  disabled={isUploading}
                  options={(Object.keys(MODE_META) as CSPMScanMode[]).map((m) => ({ id: m, label: MODE_META[m].label, icon: MODE_META[m].icon }))}
                />
                <p className="sk-hint">{meta.hint}</p>
              </div>

              <div>
                <span className="tz-label">Source</span>
                <SegTabs
                  label="Source"
                  value={sourceMode}
                  onChange={setSourceMode}
                  disabled={isUploading}
                  options={[
                    { id: 'upload', label: 'Upload File', icon: Archive },
                    { id: 'git', label: 'Git Repository', icon: GitBranch },
                  ]}
                />
              </div>

              {sourceMode === 'git' ? (
                <div className="sk-two is-wide-left">
                  <Field label="Repository URL" hint="HTTPS or SSH clone URL.">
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
                  <Field label="Branch, tag or ref" hint="Optional.">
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
                    accept={meta.accept}
                    icon={meta.icon}
                    prompt={`Drag and drop a ${meta.label.toLowerCase()} file here`}
                    formats={meta.accept.split(',')}
                    disabled={isUploading}
                  />
                  {wrongType && <Notice tone="red">This file does not match the {meta.label} format (expected: {meta.accept}).</Notice>}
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
                  meta.hint,
                  'Categories: public exposure (open security groups, public S3/RDS), IAM over-permission (wildcard policies), encryption gaps, and logging gaps.',
                ]}
              />
            </WhatItChecks>
            <RecentScans queryKey="cspm-scans" fetcher={() => cspmApi.list()} hrefFor={(r) => `/cspm/${r.scan_id}`} />
          </>
        }
      />
    </div>
  );
}
