'use client';

import { useEffect, useState } from 'react';
import { CheckCircle2, ChevronDown, ChevronUp, FileArchive, Globe, Loader2 } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { NeonButton } from '@/components/ui/NeonButton';
import {
  DiscoveryCandidate,
  DiscoveryConfidence,
  DiscoveryJob,
} from '@/lib/api/saas-intake-discovery';
import { Chip, type Tone } from './ui';

const CONFIDENCE_TONE: Record<DiscoveryConfidence, Tone> = {
  high: 'success',
  medium: 'warn',
  low: 'error',
};

const FIELD_LABELS: Record<string, string> = {
  domains: 'Domains',
  subdomains: 'Subdomains',
  api_endpoints: 'API endpoints',
  mobile_api_endpoints: 'Mobile/API endpoints',
  cloud_assets: 'Cloud assets',
  auth_methods: 'Auth methods',
};

function formatSuggested(value: unknown): string {
  if (Array.isArray(value)) return value.length ? value.join(', ') : '(none)';
  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).filter(([, v]) => v);
    return entries.length ? entries.map(([k]) => k).join(', ') : '(none)';
  }
  return String(value ?? '');
}

function FieldRow({
  fieldKey,
  candidate,
  accepted,
  onToggle,
}: {
  fieldKey: string;
  candidate: DiscoveryCandidate['fields'][string];
  accepted: boolean;
  onToggle: (checked: boolean) => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const hasEvidence = Boolean(candidate.evidence?.length);

  return (
    <div className="rounded-lg border border-veil/10 bg-veil/[0.03] p-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <input
            type="checkbox"
            checked={accepted}
            onChange={(event) => onToggle(event.target.checked)}
            className="mt-1 h-4 w-4 accent-accent"
            aria-label={`Accept ${FIELD_LABELS[fieldKey] || fieldKey}`}
          />
          <div className="min-w-0">
            <p className="text-sm font-medium text-text-primary">{FIELD_LABELS[fieldKey] || fieldKey}</p>
            <p className="mt-1 break-words text-xs text-text-muted">Suggested: {formatSuggested(candidate.suggested)}</p>
            {candidate.caveat ? <p className="mt-1 text-xs text-warning">{candidate.caveat}</p> : null}
          </div>
        </div>
        <Chip tone={CONFIDENCE_TONE[candidate.confidence]}>{candidate.confidence}</Chip>
      </div>
      {hasEvidence ? (
        <div className="mt-2">
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            className="flex items-center gap-1 text-xs text-accent hover:underline"
          >
            {expanded ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
            {expanded ? 'Hide evidence' : `Show evidence (${candidate.evidence?.length})`}
          </button>
          {expanded ? (
            <div className="mt-2 space-y-1">
              {(candidate.evidence || []).slice(0, 20).map((item, index) => (
                <div key={index} className="break-all rounded border border-veil/10 px-2 py-1 text-xs text-text-secondary">
                  <span className="text-text-muted">{item.file}:{item.line}</span> <code>{item.snippet}</code>
                </div>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function DiscoveryReviewPanel({
  job,
  onApply,
  isApplying,
}: {
  job: DiscoveryJob;
  onApply: (acceptedFields: Record<string, boolean>) => void;
  isApplying: boolean;
}) {
  // Every suggestion is reviewed here and starts unchecked: scope decides what
  // gets tested, so nothing is applied without an explicit selection.
  const fields = job.candidate?.fields || {};
  const fieldKeys = Object.keys(fields);
  const [accepted, setAccepted] = useState<Record<string, boolean>>({});

  useEffect(() => {
    const defaults: Record<string, boolean> = {};
    for (const key of fieldKeys) {
      defaults[key] = false;
    }
    setAccepted(defaults);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job.job_id]);

  if (!fieldKeys.length) {
    return null;
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2 text-sm text-text-primary">
        {job.source_type === 'url_recon' ? <Globe className="h-4 w-4 text-accent" /> : <FileArchive className="h-4 w-4 text-accent" />}
        Review each suggestion and select what belongs in scope. Nothing is applied until you choose it.
      </div>
      <div className="space-y-2">
        {fieldKeys.map((key) => (
          <FieldRow
            key={key}
            fieldKey={key}
            candidate={fields[key]}
            accepted={Boolean(accepted[key])}
            onToggle={(checked) => setAccepted((prev) => ({ ...prev, [key]: checked }))}
          />
        ))}
      </div>
      <div className="flex justify-end">
        <NeonButton onClick={() => onApply(accepted)} isLoading={isApplying} disabled={!fieldKeys.some((key) => accepted[key])}>
          {isApplying ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <CheckCircle2 className="mr-2 h-4 w-4" />}
          Apply Selected
        </NeonButton>
      </div>
    </div>
  );
}

export function DiscoveryPanelCard({ children }: { children: React.ReactNode }) {
  return <GlassCard>{children}</GlassCard>;
}
