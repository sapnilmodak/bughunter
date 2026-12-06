'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Download, Scale } from 'lucide-react';
import { Panel } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi, type ComplianceStatus } from '@/lib/api/ssdlc';
import { apiErrorMessage, humanize, saveBlob } from './helpers';

const STATUS_STYLE: Record<ComplianceStatus, { label: string; cls: string }> = {
  satisfied: { label: 'Satisfied', cls: 'bg-green-500/15 text-green-700 dark:text-green-300' },
  partial: { label: 'Partial', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  gap: { label: 'Gap', cls: 'bg-red-500/15 text-red-700 dark:text-red-300' },
};

/** Framework coverage derived from control evidence: NIST SSDF, SAMM, ISO 27001, SOC 2, OWASP LLM, NIST AI RMF. */
export function CompliancePanel({ workspaceId, dataVersion }: { workspaceId: string; dataVersion?: number }) {
  const [frameworkId, setFrameworkId] = useState<string>();
  const [onlyOpen, setOnlyOpen] = useState(false);

  const { data: raw, isLoading, isError } = useQuery({
    queryKey: ['ssdlc-compliance', workspaceId, dataVersion],
    queryFn: () => ssdlcApi.compliance(workspaceId),
  });
  const data = raw && Array.isArray(raw.frameworks) ? raw : undefined;
  const exportCsv = useMutation({
    mutationFn: async () => saveBlob(await ssdlcApi.complianceCsv(workspaceId), `ssdlc-compliance-${workspaceId}.csv`, 'text/csv'),
  });

  const active = data?.frameworks.find((f) => f.id === frameworkId) ?? data?.frameworks[0];
  const rows = (active?.requirements ?? []).filter((r) => !onlyOpen || r.status !== 'satisfied');

  return (
    <Panel
      title="Compliance mapping"
      icon={Scale}
      subtitle="Secure-development frameworks scored from your control evidence"
      aside={
        <NeonButton size="sm" variant="secondary" isLoading={exportCsv.isPending} onClick={() => exportCsv.mutate()}>
          <Download className="mr-1 h-4 w-4" />Auditor CSV
        </NeonButton>
      }
    >
      {isLoading && <p className="text-sm text-text-secondary">Evaluating frameworks…</p>}
      {isError && <p className="text-sm text-red-700 dark:text-red-300">Compliance view unavailable.</p>}
      {exportCsv.isError && <p className="mb-2 text-sm text-red-700 dark:text-red-300">{apiErrorMessage(exportCsv.error, 'Export failed.')}</p>}

      {data && active && (
        <div className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
            {data.frameworks.map((f) => {
              const selected = f.id === active.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setFrameworkId(f.id)}
                  aria-pressed={selected}
                  className={`rounded border p-3 text-left transition ${selected ? 'border-primary/50 bg-primary/10' : 'border-veil/10 bg-veil/5 hover:border-primary/30'}`}
                >
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-sm font-medium text-text-primary">{f.name}</span>
                    <span className="text-lg font-bold text-text-primary">{f.coverage_percent}%</span>
                  </div>
                  <div className="mt-2 flex h-1.5 overflow-hidden rounded-full bg-veil/10" role="img" aria-label={`${f.satisfied} satisfied, ${f.partial} partial, ${f.gap} gaps`}>
                    <span style={{ width: `${(f.satisfied / f.total) * 100}%`, background: 'var(--green)' }} />
                    <span style={{ width: `${(f.partial / f.total) * 100}%`, background: 'var(--amber)' }} />
                  </div>
                  <p className="mt-1 text-xs text-text-secondary">{f.satisfied} satisfied · {f.partial} partial · {f.gap} gap</p>
                </button>
              );
            })}
          </div>

          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-text-primary">{active.name}</h3>
            <label className="flex items-center gap-2 text-xs text-text-secondary">
              <input type="checkbox" checked={onlyOpen} onChange={(e) => setOnlyOpen(e.target.checked)} />
              Show gaps only
            </label>
          </div>

          <ul className="space-y-1.5">
            {rows.map((r) => (
              <li key={r.ref} className="rounded bg-veil/5 px-3 py-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-sm text-text-primary"><b>{r.ref}</b> · {r.title}</p>
                  <span className={`rounded px-2 py-0.5 text-xs ${STATUS_STYLE[r.status].cls}`}>{STATUS_STYLE[r.status].label}</span>
                </div>
                {r.missing_controls.length > 0 && (
                  <p className="mt-1 text-xs text-text-secondary">
                    Needs: {r.missing_controls.map((m) => humanize(m.split(':')[1] ?? m)).join(', ')}
                  </p>
                )}
              </li>
            ))}
            {!rows.length && <li className="text-sm text-green-700 dark:text-green-300">Every requirement in this framework is satisfied.</li>}
          </ul>
          <p className="text-xs text-text-secondary/80">{data.disclaimer}</p>
        </div>
      )}
    </Panel>
  );
}
