'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Check, Copy, Sparkles } from 'lucide-react';
import { Panel, Pill } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi, type SSDLCSummary } from '@/lib/api/ssdlc';

const POSTURE: Record<SSDLCSummary['posture'], { label: string; tone: 'live' | 'warn' | 'accent' | 'default' }> = {
  critical: { label: 'Critical risk', tone: 'warn' },
  elevated: { label: 'Elevated risk', tone: 'warn' },
  in_progress: { label: 'In progress', tone: 'accent' },
  stable: { label: 'Stable', tone: 'live' },
};

const PRIORITY_COLOR = { high: 'var(--red)', medium: 'var(--amber)', low: 'var(--muted)' } as const;

/**
 * Executive summary + prioritized next actions. Produced by a deterministic rules
 * engine from live gate/finding/SLA state (no external model, nothing leaves the
 * platform), so every sentence is traceable to workspace data.
 */
export function SummaryPanel({ workspaceId, dataVersion }: { workspaceId: string; dataVersion?: number }) {
  const [copied, setCopied] = useState(false);
  const { data: raw, isLoading, isError } = useQuery({
    queryKey: ['ssdlc-summary', workspaceId, dataVersion],
    queryFn: () => ssdlcApi.summary(workspaceId),
  });
  // Tolerate a partial/foreign response shape instead of crashing the Overview tab.
  const data = raw && typeof raw.headline === 'string' ? raw : undefined;

  const copy = async () => {
    if (!data) return;
    try {
      await navigator.clipboard.writeText(data.text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      /* clipboard unavailable (insecure context); the text stays selectable on screen */
    }
  };

  return (
    <Panel
      title="Executive summary"
      icon={Sparkles}
      subtitle="Generated from live evidence, findings and SLAs by a rules engine"
      aside={
        data && (
          <div className="flex items-center gap-2">
            <Pill tone={(POSTURE[data.posture] ?? POSTURE.in_progress).tone} dot>{(POSTURE[data.posture] ?? POSTURE.in_progress).label}</Pill>
            <NeonButton size="sm" variant="ghost" onClick={copy}>
              {copied ? <Check className="mr-1 h-3.5 w-3.5" /> : <Copy className="mr-1 h-3.5 w-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </NeonButton>
          </div>
        )
      }
    >
      {isLoading && <p className="text-sm text-text-secondary">Summarizing…</p>}
      {isError && <p className="text-sm text-red-700 dark:text-red-300">Summary unavailable.</p>}
      {data && (
        <div className="space-y-4">
          <p className="text-sm font-medium text-text-primary">{data.headline}</p>
          <ul className="list-disc space-y-0.5 pl-5 text-sm text-text-secondary">
            {(data.highlights ?? []).map((h) => <li key={h}>{h}</li>)}
          </ul>
          {(data.next_actions ?? []).length > 0 && (
            <div>
              <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-text-secondary">Next actions</p>
              <ol className="space-y-1.5">
                {(data.next_actions ?? []).map((a, i) => (
                  <li key={`${i}-${a.text}`} className="flex items-start gap-2 rounded bg-veil/5 px-3 py-2 text-sm">
                    <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full" style={{ background: PRIORITY_COLOR[a.priority] ?? PRIORITY_COLOR.low }} aria-label={`${a.priority} priority`} />
                    <span className="text-text-primary">{a.text}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}
