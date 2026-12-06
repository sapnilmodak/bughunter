'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { scaApi } from '@/lib/api/sca';
import { NeonButton } from '@/components/ui/NeonButton';
import { useUIStore } from '@/lib/store/uiStore';
import { Upload, PackageSearch } from 'lucide-react';
import {
  UploadLayout,
  Card,
  DropZone,
  UploadProgress,
  WhatItChecks,
  Points,
  RecentScans,
  Notice,
} from '@/components/features/scanner/ScannerKit';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

const ACCEPTED_EXT = '.zip,.txt,.toml,.json,.mod,.xml,.lock';

const RECOGNIZED_MANIFEST_BASENAMES = [
  'pyproject.toml',
  'package.json',
  'package-lock.json',
  'go.mod',
  'pom.xml',
  'gemfile.lock',
];

function isRecognizedUpload(filename: string): boolean {
  const lower = filename.toLowerCase();
  if (lower.endsWith('.zip')) return true;
  const basename = lower.split('/').pop()!.split('\\').pop()!;
  if (basename.startsWith('requirements') && basename.endsWith('.txt')) return true;
  return RECOGNIZED_MANIFEST_BASENAMES.includes(basename);
}

export default function SCAUploadPage() {
  return (
    <TenantGate>
      <SCAUploadView />
    </TenantGate>
  );
}

function SCAUploadView() {
  const router = useRouter();
  const addToast = useUIStore((state) => state.addToast);
  const [file, setFile] = useState<File | null>(null);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);

  const handleUpload = async () => {
    if (!file) return;
    if (!isRecognizedUpload(file.name)) {
      addToast(
        'Unrecognized file. Upload a .zip, or a single requirements.txt/pyproject.toml/' +
          'package.json/package-lock.json/go.mod/pom.xml/Gemfile.lock',
        'error'
      );
      return;
    }

    setIsUploading(true);
    setUploadProgress(0);

    try {
      const result = await scaApi.analyze(file, (progress) => {
        setUploadProgress(progress);
      });

      addToast('SCA scan started', 'success');
      router.push(`/sca/${result.scan_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to upload manifest', 'error');
      setIsUploading(false);
    }
  };

  const unrecognized = file !== null && !isRecognizedUpload(file.name);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Analysis', 'SCA', 'New scan']} title="SCA Scan" subtitle="Upload a dependency manifest (requirements.txt, pyproject.toml, package.json, package-lock.json, go.mod, pom.xml, Gemfile.lock) or a .zip containing several, and every dependency is checked against the live OSV.dev vulnerability database." />

      <UploadLayout
        main={
          <Card title="Dependency manifest" sub="One manifest file, or a .zip that contains several.">
            <div className="sk-form">
              <DropZone
                file={file}
                onFile={setFile}
                accept={ACCEPTED_EXT}
                icon={PackageSearch}
                prompt="Drag and drop a manifest file (or .zip) here"
                formats={['requirements.txt', 'pyproject.toml', 'package.json', 'package-lock.json', 'go.mod', 'pom.xml', 'Gemfile.lock', '.zip']}
                disabled={isUploading}
              />
              {unrecognized && (
                <Notice tone="red">
                  This file name is not recognized. Upload a .zip, or one of the supported manifests listed above.
                </Notice>
              )}

              {isUploading && <UploadProgress value={uploadProgress} />}

              <div className="sk-actions">
                <NeonButton onClick={handleUpload} disabled={!file || isUploading} isLoading={isUploading}>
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
                  'Every package and version pair is parsed from your manifest and queried against OSV.dev in real time.',
                  'Known CVEs and GHSAs are reported with CVSS severity and a fixed-version recommendation where one exists.',
                  'Dependencies the live query could not check are called out so they are never silently ignored.',
                ]}
              />
            </WhatItChecks>
            <RecentScans queryKey="sca-scans" fetcher={() => scaApi.list()} hrefFor={(r) => `/sca/${r.scan_id}`} />
          </>
        }
      />
    </div>
  );
}
