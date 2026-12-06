'use client';

import { Workflow } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { PipelineEditor } from '@/components/features/pipelines/PipelineEditor';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

export default function PipelinesPage() {
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Pipelines']}
        title="Scan Pipelines"
        icon={Workflow}
        subtitle="Connect scanners into one run: source or target, scan, filter, quality gate, report."
      />
      <TenantGate>
        <PipelineEditor />
      </TenantGate>
    </div>
  );
}
