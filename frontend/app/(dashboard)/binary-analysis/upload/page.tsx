'use client';

import { ConsoleHeader } from '@/components/console';
import { useState, useRef } from 'react';
import { useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { useUIStore } from '@/lib/store/uiStore';
import { Upload, File, Cpu, Boxes } from 'lucide-react';
import type { AnalysisProfileName } from '@/types';
import { asArray } from '@/lib/utils/asArray';
import { Callout, Card, OptionGrid } from '@/components/features/analysis-kit';
import { formatFileSize } from '@/lib/utils/formatters';

const PROFILES = [
  { value: 'quick', hint: 'Fast triage' },
  { value: 'deep', hint: 'Full reverse flow' },
  { value: 'malware', hint: 'IOC + execution focus' },
  { value: 'mobile', hint: 'APK / IPA focus' },
  { value: 'firmware', hint: 'Nested bundle focus' },
  { value: 'exploitability', hint: 'Mitigation + crash focus' },
] as const;

const TYPES = [
  { value: 'static', hint: 'Disassembly, functions, CFG, imports' },
  { value: 'dynamic', hint: 'Emulated execution and memory map' },
  { value: 'comprehensive', hint: 'Everything, recommended' },
] as const;

export default function BinaryUploadPage() {
  const router = useRouter();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const addToast = useUIStore((state) => state.addToast);
  const [file, setFile] = useState<File | null>(null);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);
  const [analysisType, setAnalysisType] = useState<'static' | 'dynamic' | 'comprehensive'>(
    'comprehensive'
  );
  const [profile, setProfile] = useState<AnalysisProfileName>('deep');
  const { data: toolkit } = useQuery({
    queryKey: ['binary-analysis', 'toolkit'],
    queryFn: () => binaryAnalysisApi.getToolkit(),
    staleTime: 5 * 60 * 1000,
  });

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selectedFile = e.target.files?.[0];
    if (selectedFile) {
      setFile(selectedFile);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const droppedFile = e.dataTransfer.files[0];
    if (droppedFile) {
      setFile(droppedFile);
    }
  };

  const handleUpload = async () => {
    if (!file) return;

    setIsUploading(true);
    setUploadProgress(0);

    try {
      const result = await binaryAnalysisApi.analyze(
        file,
        analysisType,
        profile,
        (progress) => {
          setUploadProgress(progress);
        }
      );

      addToast('Binary uploaded and analysis started', 'success');
      router.push(`/binary-analysis/${result.analysis_id}`);
    } catch (error: any) {
      addToast(error.message || 'Failed to upload binary', 'error');
      setIsUploading(false);
    }
  };

  return (
    <div className="console-stack an-form-narrow">
      <ConsoleHeader
        crumbs={['Console', 'Binary Analysis', 'Upload']}
        title="Upload Binary"
        icon={Upload}
        subtitle="Upload an ELF, PE, Mach-O, APK, IPA or firmware image for static and dynamic analysis"
      />

      {toolkit && (
        <Card title="Analysis package" icon={Cpu} sub="Native binaries, APK/IPA bundles, archives, firmware, hexdump, disassembly, function recovery, CFG and AFL-style fuzzing in one workflow.">
          <div className="an-stack" style={{ gap: 12 }}>
            <div className="tz-grid2">
              <div>
                <span className="tz-label">Artifact support</span>
                <p style={{ margin: 0, fontSize: 13 }}>
                  {[
                    ...asArray<string>(toolkit.artifact_support?.native),
                    ...asArray<string>(toolkit.artifact_support?.mobile),
                    ...asArray<string>(toolkit.artifact_support?.firmware_and_images),
                  ].join(', ')}
                </p>
              </div>
              <div>
                <span className="tz-label">Optional remote toolkit</span>
                <p style={{ margin: 0, fontSize: 13 }}>
                  {asArray<string>(toolkit.tooling?.optional_remote_packages).join(', ') || '-'}
                </p>
              </div>
            </div>
            <Callout icon={Boxes}>
              To enable the full package on a remote host, deploy with <span className="an-mono">INSTALL_BINARY_TOOLKIT=1</span>. For desktop decompiler workflows, GUI tools such as Ghidra or Cutter can be paired separately.
            </Callout>
          </div>
        </Card>
      )}

      <Card title="Configuration" icon={Cpu}>
        <div className="an-form">
          <div>
            <span className="tz-label">Analysis type</span>
            <OptionGrid label="Analysis type" value={analysisType} onChange={setAnalysisType} options={TYPES.map((t) => ({ value: t.value, hint: t.hint }))} />
          </div>
          <div>
            <span className="tz-label">Analysis profile</span>
            <OptionGrid label="Analysis profile" value={profile} onChange={(v) => setProfile(v as AnalysisProfileName)} options={PROFILES.map((p) => ({ value: p.value, hint: p.hint }))} />
          </div>
        </div>
      </Card>

      <Card title="Binary file" icon={File}>
        <div className="an-form">
          <div onDrop={handleDrop} onDragOver={(e) => e.preventDefault()} className={`an-drop${file ? ' is-file' : ''}`}>
            {file ? (
              <>
                <File className="big" />
                <p className="title">{file.name}</p>
                <p className="tz-muted">{formatFileSize(file.size)}</p>
                <button type="button" className="tz-btn" onClick={() => setFile(null)} disabled={isUploading}>
                  Remove
                </button>
              </>
            ) : (
              <>
                <Upload className="big" />
                <p className="title">Drag and drop a binary file here</p>
                <p className="tz-muted">or</p>
                <button type="button" className="tz-btn" onClick={() => fileInputRef.current?.click()}>
                  Browse Files
                </button>
                <input
                  type="file"
                  className="hidden"
                  ref={fileInputRef}
                  onChange={handleFileSelect}
                  accept=".exe,.dll,.so,.dylib,.bin,.elf,.pe,.apk,.ipa,.jar,.war,.ear,.pdf,.docx,.xlsx,.pptx,.zip,.rar,.7z,.tar,.gz,.tgz,.bz2,.xz,.wasm,.ps1,.sh,.py,.js,.ts,.go,.c,.cc,.cpp,.cxx,.h,.hpp,.java,.kt,.rs,.cs,.img,.iso,.msi"
                />
              </>
            )}
          </div>

          {isUploading && (
            <div className="an-progress" role="status" aria-label="Upload progress">
              <span style={{ fontSize: 12.5 }}>Uploading...</span>
              <div className="tz-meter">
                <i style={{ width: `${Math.min(100, uploadProgress)}%` }} />
              </div>
              <b>{Math.round(uploadProgress)}%</b>
            </div>
          )}

          <div className="an-row">
            <button type="button" className="tz-btn" data-tone="primary" style={{ height: 36, flex: 1 }} onClick={handleUpload} disabled={!file || isUploading}>
              {isUploading ? 'Uploading...' : 'Start Analysis'}
            </button>
            <button type="button" className="tz-btn" style={{ height: 36 }} onClick={() => router.back()} disabled={isUploading}>
              Cancel
            </button>
          </div>
        </div>
      </Card>
    </div>
  );
}
