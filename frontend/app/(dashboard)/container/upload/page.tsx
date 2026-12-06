'use client';


import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { containerApi, type ContainerScanMode } from '@/lib/api/container';
import { NeonButton } from '@/components/ui/NeonButton';
import { useUIStore } from '@/lib/store/uiStore';
import { Upload, FileCode, Layers, ShieldCheck, Archive, GitBranch } from 'lucide-react';
import {
  UploadLayout,
  Card,
  SegTabs,
  DropZone,
  Field,
  UploadProgress,
  WhatItChecks,
  RecentScans,
  Notice,
} from '@/components/features/scanner/ScannerKit';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

const MODE_META: Record<
  ContainerScanMode,
  { label: string; icon: any; accept: string; hint: string }
> = {
  dockerfile: {
    label: 'Dockerfile',
    icon: FileCode,
    accept: '.dockerfile,Dockerfile,*',
    hint: 'Upload a Dockerfile for a static lint scan - root user, unpinned base image, ADD vs COPY, secrets in ENV/ARG, and more. No image build, no daemon.',
  },
  image: {
    label: 'Image (tar export)',
    icon: Layers,
    accept: '.tar,.tar.gz,.tgz',
    hint: "Upload a `docker save image:tag -o image.tar` export. Installed Debian/Ubuntu (dpkg) or Alpine (apk) packages are extracted and checked against the live OSV.dev API - no Docker daemon access from this server.",
  },
  k8s_manifest: {
    label: 'K8s Manifest',
    icon: ShieldCheck,
    accept: '.yaml,.yml',
    hint: 'Upload a Kubernetes YAML manifest (single or multi-document) for misconfiguration and RBAC-over-permission scanning - privileged containers, missing resource limits, wildcard Role permissions, and more.',
  },
  compose: {
    label: 'Docker Compose',
    icon: ShieldCheck,
    accept: '.yaml,.yml',
    hint: 'Upload a docker-compose file for container-escape / tenant-isolation scanning - Docker socket mount, --network/--pid host, host bind mounts, privileged, dangerous capabilities. Each finding ships a reproducible proof-of-concept so you can confirm it by hand.',
  },
  sshd_config: {
    label: 'SSH (sshd_config)',
    icon: ShieldCheck,
    accept: '*',
    hint: 'Upload an sshd_config for an SSH hardening audit - root login, password auth, weak ciphers/MACs/KEX, missing per-user restriction. Each finding ships a PoC to confirm against the live SSH service.',
  },
  nginx: {
    label: 'nginx (.conf)',
    icon: ShieldCheck,
    accept: '.conf,*',
    hint: 'Upload an nginx.conf for a web/TLS/proxy security review - weak TLS protocols/ciphers, missing security headers, directory listing, version disclosure, SSRF-prone proxy_pass. Each finding ships a PoC (curl/testssl).',
  },
};

function isRecognizedForMode(mode: ContainerScanMode, filename: string): boolean {
  const lower = filename.toLowerCase();
  if (mode === 'dockerfile') return true; // any filename accepted (often literally "Dockerfile")
  if (mode === 'image') return lower.endsWith('.tar') || lower.endsWith('.tar.gz') || lower.endsWith('.tgz');
  if (mode === 'sshd_config' || mode === 'nginx') return true; // plain text config, any name (sshd_config, nginx.conf)
  return lower.endsWith('.yaml') || lower.endsWith('.yml');
}

export default function ContainerUploadPage() {
  return (
    <TenantGate>
      <ContainerUploadView />
    </TenantGate>
  );
}

function ContainerUploadView() {
  const router = useRouter();
  const addToast = useUIStore((state) => state.addToast);
  const [mode, setMode] = useState<ContainerScanMode>('dockerfile');
  const [file, setFile] = useState<File | null>(null);
  const [sourceMode, setSourceMode] = useState<'upload' | 'git'>('upload');
  const [repoUrl, setRepoUrl] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);

  const meta = MODE_META[mode];

  const handleModeChange = (next: ContainerScanMode) => {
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
        const result = await containerApi.analyzeGit({
          repo_url: repoUrl.trim(),
          ref: repoRef.trim() || undefined,
        });
        addToast(`${result.scans.length} repo container scan(s) started`, 'success');
        router.push(`/container/${result.scan_ids[0]}`);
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
        mode === 'dockerfile'
          ? containerApi.analyzeDockerfile
          : mode === 'image'
            ? containerApi.analyzeImage
            : mode === 'compose'
              ? containerApi.analyzeCompose
              : mode === 'sshd_config'
                ? containerApi.analyzeSshd
                : mode === 'nginx'
                  ? containerApi.analyzeNginx
                  : containerApi.analyzeK8sManifest;
      const result = await analyzeFn(file, (progress) => setUploadProgress(progress));

      addToast(`${meta.label} scan started`, 'success');
      router.push(`/container/${result.scan_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to upload file', 'error');
      setIsUploading(false);
    }
  };

  const wrongType = sourceMode === 'upload' && file !== null && !isRecognizedForMode(mode, file.name);
  const badUrl = sourceMode === 'git' && repoUrl.trim() !== '' && !/^(https?:\/\/|ssh:\/\/|git@|git:\/\/)/i.test(repoUrl.trim());

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Operations', 'Container/IaC', 'New scan']} title="Container/IaC Scan" subtitle="Choose a scan mode, then upload the matching file." />

      <UploadLayout
        main={
          <Card title="Scan configuration" sub="Pick what you are scanning, then provide the file or repository.">
            <div className="sk-form">
              <div>
                <span className="tz-label">Scan mode</span>
                <SegTabs
                  label="Scan mode"
                  value={mode}
                  onChange={handleModeChange}
                  disabled={isUploading}
                  options={(Object.keys(MODE_META) as ContainerScanMode[]).map((m) => ({ id: m, label: MODE_META[m].label, icon: MODE_META[m].icon }))}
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
                  <Field label="Repository URL" hint="HTTPS or SSH clone URL. Container and IaC files in the repository are discovered automatically.">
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
                    formats={meta.accept === '*' ? ['any file name'] : meta.accept.split(',').filter((a) => a !== '*')}
                    disabled={isUploading}
                  />
                  {wrongType && <Notice tone="red">This file does not match the {meta.label} mode (expected: {meta.accept}).</Notice>}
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
            <WhatItChecks>{meta.hint}</WhatItChecks>
            <RecentScans queryKey="container-scans" fetcher={() => containerApi.list()} hrefFor={(r) => `/container/${r.scan_id}`} />
          </>
        }
      />
    </div>
  );
}
