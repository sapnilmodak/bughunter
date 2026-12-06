'use client';

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { BrainCircuit } from 'lucide-react';
import { Panel } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi } from '@/lib/api/ssdlc';
import { apiErrorMessage, inputClass } from './helpers';

type AuditResult = { frameworks?: unknown[]; imported_findings?: number; control_status?: string; control_reason?: string };
type DetectResult = { detected?: Array<Record<string, unknown>> };

/** AI/ML assurance: offline ZIP audit plus framework suggestions from a completed SCA scan. */
export function AiPanel({
  workspaceId,
  onChanged,
  onDetected,
}: {
  workspaceId: string;
  onChanged: () => void;
  onDetected: (rows: Array<Record<string, unknown>>) => void;
}) {
  const [zip, setZip] = useState<File>();
  const [scaId, setScaId] = useState('');

  const audit = useMutation({
    mutationFn: () => ssdlcApi.analyzeAiCodebase(workspaceId, zip!) as Promise<AuditResult>,
    onSuccess: () => {
      setZip(undefined);
      onChanged();
    },
  });
  const detect = useMutation({
    mutationFn: () => ssdlcApi.detectAiFromSca(workspaceId, scaId.trim()) as Promise<DetectResult>,
    onSuccess: (result) => {
      setScaId('');
      onDetected(result?.detected ?? []);
    },
  });

  return (
    <Panel
      title="AI/ML assurance"
      icon={BrainCircuit}
      subtitle="Framework and dependency evidence, unsafe model loading, prompt/tool risks, data indicators. Submitted code is never executed."
    >
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <p className="text-sm font-medium text-text-primary">Offline codebase audit</p>
          <input type="file" accept=".zip" onChange={(e) => setZip(e.target.files?.[0])} className="text-sm text-text-secondary" aria-label="Source ZIP" />
          <div>
            <NeonButton size="sm" disabled={!zip} isLoading={audit.isPending} onClick={() => audit.mutate()}>Analyze AI codebase</NeonButton>
          </div>
          {audit.isError && <p className="text-sm text-red-700 dark:text-red-300">{apiErrorMessage(audit.error, 'AI audit failed. Upload a valid source ZIP.')}</p>}
          {audit.isSuccess && (
            <p className={`text-sm ${audit.data?.control_status === 'passed' ? 'text-green-700 dark:text-green-300' : 'text-amber-700 dark:text-amber-300'}`}>
              Audit complete: {audit.data?.frameworks?.length ?? 0} framework(s), {audit.data?.imported_findings ?? 0} new finding(s). AI security tests {audit.data?.control_status}: {audit.data?.control_reason}.
            </p>
          )}
        </div>

        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (scaId.trim()) detect.mutate();
          }}
        >
          <p className="text-sm font-medium text-text-primary">Detect from SCA scan</p>
          <input value={scaId} onChange={(e) => setScaId(e.target.value)} className={`${inputClass} w-full`} placeholder="Completed SCA scan ID" aria-label="SCA scan ID" />
          <NeonButton size="sm" type="submit" disabled={!scaId.trim()} isLoading={detect.isPending}>Detect frameworks</NeonButton>
          {detect.isError && <p className="text-sm text-red-700 dark:text-red-300">{apiErrorMessage(detect.error, 'Detection failed. A completed SCA scan is required.')}</p>}
          {detect.isSuccess && <p className="text-sm text-green-700 dark:text-green-300">{detect.data?.detected?.length ?? 0} AI/ML framework(s) detected. New ones were added to the inventory form below; nothing is saved until you validate it.</p>}
        </form>
      </div>
    </Panel>
  );
}
