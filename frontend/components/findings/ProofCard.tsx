'use client';

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { GlassCard } from '@/components/ui/GlassCard';
import { HolographicBadge } from '@/components/ui/HolographicBadge';
import { NeonButton } from '@/components/ui/NeonButton';
import { findingsApi } from '@/lib/api/findings';
import { FindingProof } from '@/types';

function proofStatusLabel(status?: string, level?: string) {
  // "validated" without an exploit replay only means the scanner captured matching evidence.
  if (status === 'validated') return level === 'exploit-confirmed' ? 'Validated' : 'Evidence captured';
  if (status === 'needs_analyst_review') return 'Needs Analyst Review';
  return 'Informational';
}

function proofStatusColor(status?: string) {
  if (status === 'validated') return '#34d399';
  if (status === 'needs_analyst_review') return '#fb923c';
  return '#687a94';
}

interface ProofCardProps {
  proof: FindingProof;
  scanId: string;
  findingIndex: number;
}

/**
 * Proof-of-concept evidence card: status/validation-level/evidence-type
 * badges, why-real / noise-control explanation, redacted request/response,
 * and (when WAF/rate-limit interference was detected on the probes) a
 * "Retry & Reclassify" action that re-runs the probe with backoff before
 * re-deriving proof.status.
 */
export function ProofCard({ proof, scanId, findingIndex }: ProofCardProps) {
  const queryClient = useQueryClient();
  const [lastAction, setLastAction] = useState<string | null>(null);

  const reclassifyMutation = useMutation({
    mutationFn: () => findingsApi.reclassify(scanId, findingIndex),
    onSuccess: () => {
      setLastAction('Reclassified — proof status refreshed.');
      queryClient.invalidateQueries({ queryKey: ['finding', scanId, findingIndex] });
    },
  });

  const wafFlagged = Boolean(proof.waf_signal?.waf_detected || proof.waf_signal?.rate_limited);

  return (
    <GlassCard>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-xl font-heading text-text-primary">Proof</h2>
        <div className="flex flex-wrap gap-2">
          <HolographicBadge
            label={proofStatusLabel(proof.status, proof.validation_level)}
            variant="custom"
            color={proofStatusColor(proof.status)}
          />
          <HolographicBadge
            label={proof.validation_level}
            variant="custom"
            color={proof.validation_level === 'exploit-confirmed' ? '#34d399' : '#60a5fa'}
          />
          <HolographicBadge label={proof.evidence_type.replace(/_/g, ' ')} variant="custom" color="#687a94" />
          {wafFlagged && (
            <HolographicBadge
              label={proof.waf_signal?.rate_limited ? 'Rate-Limited — Needs Review' : 'WAF Detected — Needs Review'}
              variant="custom"
              color="#fb923c"
            />
          )}
        </div>
      </div>

      {wafFlagged && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#fb923c]/30 bg-[#fb923c]/5 p-3">
          <p className="text-sm text-text-secondary">
            {proof.waf_signal?.waf_vendor
              ? `A WAF (${proof.waf_signal.waf_vendor}) or rate-limiter appears to have interfered with the probes behind this finding.`
              : 'Rate-limiting appears to have interfered with the probes behind this finding.'}{' '}
            Retrying may produce a more reliable result.
          </p>
          <NeonButton
            size="sm"
            variant="secondary"
            isLoading={reclassifyMutation.isPending}
            onClick={() => reclassifyMutation.mutate()}
          >
            Retry & Reclassify
          </NeonButton>
        </div>
      )}
      {lastAction && <p className="mb-4 text-xs text-text-secondary">{lastAction}</p>}
      {reclassifyMutation.isError && (
        <p className="mb-4 text-xs text-red-400">Reclassification failed. Please try again.</p>
      )}

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="rounded-lg border border-veil/10 bg-veil/5 p-3">
          <p className="text-xs uppercase text-text-secondary">Why It Was Reported</p>
          <p className="mt-2 text-sm text-text-primary">{proof.why_this_is_real}</p>
        </div>
        <div className="rounded-lg border border-veil/10 bg-veil/5 p-3">
          <p className="text-xs uppercase text-text-secondary">Noise Control</p>
          <p className="mt-2 text-sm text-text-primary">{proof.why_this_is_not_noise}</p>
        </div>
      </div>

      {(proof.false_positive_reason || (proof.retest_history?.length ?? 0) > 0) && (
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
          {proof.false_positive_reason && (
            <div className="rounded-lg border border-veil/10 bg-veil/5 p-3">
              <p className="text-xs uppercase text-text-secondary">False-Positive Reason</p>
              <p className="mt-2 text-sm text-text-primary">{proof.false_positive_reason}</p>
            </div>
          )}
          {(proof.retest_history?.length ?? 0) > 0 && (
            <div className="rounded-lg border border-veil/10 bg-veil/5 p-3">
              <p className="text-xs uppercase text-text-secondary">Retest History</p>
              <pre className="mt-2 max-h-40 overflow-auto font-code text-xs text-text-secondary whitespace-pre-wrap break-all">
                {JSON.stringify(proof.retest_history, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}

      <details className="mt-4">
        <summary className="cursor-pointer text-xs text-text-secondary">Redacted request and response (raw)</summary>
      <div className="mt-3 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div>
          <div className="mb-2 text-xs uppercase text-text-secondary">Redacted Request</div>
          <pre className="max-h-72 overflow-auto rounded-lg bg-veil/5 p-4 font-code text-xs text-text-secondary whitespace-pre-wrap break-all">
            {JSON.stringify(proof.redacted_request, null, 2)}
          </pre>
        </div>
        <div>
          <div className="mb-2 text-xs uppercase text-text-secondary">Redacted Response</div>
          <pre className="max-h-72 overflow-auto rounded-lg bg-veil/5 p-4 font-code text-xs text-text-secondary whitespace-pre-wrap break-all">
            {JSON.stringify(proof.redacted_response, null, 2)}
          </pre>
        </div>
      </div>
      </details>
    </GlassCard>
  );
}
