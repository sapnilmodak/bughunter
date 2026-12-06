'use client';

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { FlaskConical } from 'lucide-react';
import { Panel } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi, type ScanSource } from '@/lib/api/ssdlc';
import { SCAN_SOURCES, apiErrorMessage, inputClass } from './helpers';

/** Correlate a completed platform scan into control evidence and triaged findings. */
export function ScanPanel({
  workspaceId,
  source,
  onSourceChange,
  onChanged,
}: {
  workspaceId: string;
  source: ScanSource;
  onSourceChange: (s: ScanSource) => void;
  onChanged: () => void;
}) {
  const [scanId, setScanId] = useState('');
  const attach = useMutation({
    mutationFn: (scan: { source: ScanSource; scan_id: string }) => ssdlcApi.attachScan(workspaceId, scan),
    onSuccess: () => {
      setScanId('');
      onChanged();
    },
  });
  // An incomplete scan (truncated, unchecked or empty) is recorded as pending, not passed.
  const recorded = attach.data?.evidence?.find(
    (e) => e.reference === `${attach.variables?.source}:${attach.variables?.scan_id}`,
  );

  return (
    <Panel
      title="Automated scan correlation"
      icon={FlaskConical}
      subtitle="A completed scan passes its control and imports its findings. Scanner-suppressed noise is excluded."
    >
      <form
        className="flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (scanId.trim()) attach.mutate({ source, scan_id: scanId.trim() });
        }}
      >
        <select
          value={source}
          onChange={(e) => onSourceChange(e.target.value as ScanSource)}
          className={inputClass}
          aria-label="Scan source"
        >
          {SCAN_SOURCES.map((s) => (
            <option key={s.id} value={s.id}>{s.label}</option>
          ))}
        </select>
        <input
          value={scanId}
          onChange={(e) => setScanId(e.target.value)}
          className={`${inputClass} min-w-60 flex-1`}
          placeholder="Completed scan ID"
          aria-label="Scan ID"
        />
        <NeonButton size="sm" type="submit" disabled={!scanId.trim()} isLoading={attach.isPending}>Attach scan</NeonButton>
      </form>
      {attach.isError && <p className="mt-2 text-sm text-red-700 dark:text-red-300">{apiErrorMessage(attach.error, 'Scan could not be attached.')}</p>}
      {attach.isSuccess && (recorded?.status === 'pending' ? (
        <p className="mt-2 text-sm text-amber-700 dark:text-amber-300">Scan attached, but the control is pending. {recorded.notes}</p>
      ) : (
        <p className="mt-2 text-sm text-green-700 dark:text-green-300">Scan attached. Control evidence and findings updated.</p>
      ))}
    </Panel>
  );
}
