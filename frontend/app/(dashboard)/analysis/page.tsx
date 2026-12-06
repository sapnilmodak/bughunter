'use client';

import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { scansApi } from '@/lib/api/scans';
import { NeonButton } from '@/components/ui/NeonButton';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { ConsoleHeader, Panel, StepRibbon } from '@/components/console';
import { Microscope, ArrowRight } from 'lucide-react';

export default function AnalysisIndexPage() {
  const { data, isLoading } = useQuery({
    queryKey: ['scans-for-analysis'],
    queryFn: () => scansApi.list({ limit: 100, offset: 0 }),
  });

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Analysis', 'Workbench']}
        title="Security Workbench"
        icon={Microscope}
        subtitle="Pick a scan to run the full pipeline, 3D attack graph, fuzzing, and validation."
      />
      <StepRibbon title="Security workbench" steps={[{"label":"Pick a scan","hint":"Choose a finished scan from the list below"},{"label":"Open the workbench","hint":"Attack graph, validation and PoC tools for that scan"},{"label":"Run the pipeline","hint":"Triage, replay and export findings"}]} />

      {isLoading && (
        <div className="flex justify-center py-12">
          <LoadingSpinner size="lg" />
        </div>
      )}

      {!isLoading && data && (
        <Panel title="Scans" icon={Microscope} aside={<span>{data.items.length} total</span>}>
          {data.items.length === 0 ? (
            <div className="py-12 text-center">
              <Microscope className="mx-auto mb-3 h-10 w-10 text-text-muted opacity-50" aria-hidden />
              <p className="text-text-secondary">No scans yet.</p>
              <p className="mt-1 text-sm text-text-muted">Create one from Scans to open it in the workbench.</p>
            </div>
          ) : (
            <ul className="space-y-2">
              {data.items.map((s) => (
                <li key={s.id}>
                  <Link
                    href={`/analysis/${s.id}`}
                    className="group flex items-center justify-between gap-4 rounded-lg border border-theme px-4 py-3 transition-colors hover:border-accent/40 hover:bg-theme-hover"
                  >
                    <div className="min-w-0">
                      <p className="font-code text-sm text-text-primary truncate">{s.id}</p>
                      <p className="text-xs text-text-secondary truncate">{s.target || '—'}</p>
                    </div>
                    <span className="flex shrink-0 items-center gap-1.5 text-sm text-accent opacity-70 transition-opacity group-hover:opacity-100">
                      Open workbench
                      <ArrowRight className="h-4 w-4" />
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      )}
    </div>
  );
}
