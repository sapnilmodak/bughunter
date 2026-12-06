'use client';


import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { mobileApi, type MobilePlatform } from '@/lib/api/mobile';
import { NeonButton } from '@/components/ui/NeonButton';
import { useUIStore } from '@/lib/store/uiStore';
import { TenantGate } from '@/components/features/workspaces/TenantGate';
import { Upload, Smartphone, Apple } from 'lucide-react';
import {
  UploadLayout,
  Card,
  SegTabs,
  DropZone,
  UploadProgress,
  WhatItChecks,
  RecentScans,
  Notice,
} from '@/components/features/scanner/ScannerKit';

const PLATFORM_META: Record<
  MobilePlatform,
  { label: string; icon: any; accept: string; hint: string }
> = {
  android: {
    label: 'Android (APK)',
    icon: Smartphone,
    accept: '.apk',
    hint: 'Upload an Android APK file. Parses AndroidManifest.xml (permissions, exported components, debuggable/allowBackup/cleartext flags, min/target SDK), DEX string tables, and resources.arsc - all via a pure-stdlib binary parser, no decompilation.',
  },
  ios: {
    label: 'iOS (IPA)',
    icon: Apple,
    accept: '.ipa',
    hint: 'Upload an iOS IPA file. Parses Info.plist (ATS/App Transport Security exceptions, custom URL schemes), entitlements, embedded provisioning profiles, and the main Mach-O executable for hardcoded secrets and strings.',
  },
};

function isRecognizedForPlatform(platform: MobilePlatform, filename: string): boolean {
  const lower = filename.toLowerCase();
  if (platform === 'android') return lower.endsWith('.apk');
  return lower.endsWith('.ipa');
}

export default function MobileUploadPage() {
  return (
    <TenantGate>
      <MobileUpload />
    </TenantGate>
  );
}

function MobileUpload() {
  const router = useRouter();
  const addToast = useUIStore((state) => state.addToast);
  const [platform, setPlatform] = useState<MobilePlatform>('android');
  const [file, setFile] = useState<File | null>(null);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);

  const meta = PLATFORM_META[platform];

  const handlePlatformChange = (next: MobilePlatform) => {
    setPlatform(next);
    setFile(null);
  };

  const handleUpload = async () => {
    if (!file) return;
    if (!isRecognizedForPlatform(platform, file.name)) {
      addToast(`Unrecognized file for ${meta.label} scan (expected: ${meta.accept})`, 'error');
      return;
    }

    setIsUploading(true);
    setUploadProgress(0);

    try {
      const analyzeFn = platform === 'android' ? mobileApi.analyzeApk : mobileApi.analyzeIpa;
      const result = await analyzeFn(file, (progress) => setUploadProgress(progress));

      addToast(`${meta.label} scan started`, 'success');
      router.push(`/mobile/${result.scan_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to upload file', 'error');
      setIsUploading(false);
    }
  };

  const wrongType = file !== null && !isRecognizedForPlatform(platform, file.name);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Analysis', 'Mobile', 'New Scan']} title="Mobile Scan" icon={Smartphone} subtitle="Choose a platform, then upload the app package." />

      <UploadLayout
        main={
          <Card title="App package" sub="Choose the platform, then upload the build you want analysed.">
            <div className="sk-form">
              <div>
                <span className="tz-label">Platform</span>
                <SegTabs
                  label="Platform"
                  value={platform}
                  onChange={handlePlatformChange}
                  disabled={isUploading}
                  options={(Object.keys(PLATFORM_META) as MobilePlatform[]).map((p) => ({ id: p, label: PLATFORM_META[p].label, icon: PLATFORM_META[p].icon }))}
                />
              </div>

              <DropZone
                file={file}
                onFile={setFile}
                accept={meta.accept}
                icon={meta.icon}
                prompt={`Drag and drop an ${meta.accept} package here`}
                formats={[meta.accept]}
                disabled={isUploading}
              />
              {wrongType && <Notice tone="red">This file does not match the {meta.label} platform (expected: {meta.accept}).</Notice>}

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
            <WhatItChecks>{meta.hint}</WhatItChecks>
            <RecentScans queryKey="mobile-scans" fetcher={() => mobileApi.list()} hrefFor={(r) => `/mobile/${r.scan_id}`} />
          </>
        }
      />
    </div>
  );
}
