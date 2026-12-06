'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Network, Zap } from 'lucide-react';
import { Panel } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { saasThreatModelsApi } from '@/lib/api/saas-threat-models';
import { ssdlcApi, type SSDLCWorkspace } from '@/lib/api/ssdlc';
import { apiErrorMessage, timeAgo } from './helpers';

/**
 * Design-phase threat modeling driven by the linked SaaS intake: generate a
 * STRIDE/PASTA/MITRE model, review it, then attest the design controls with a
 * reference to the exact model. Attestation stays a deliberate human action.
 */
export function ThreatModelPanel({ ws, onChanged }: { ws: SSDLCWorkspace; onChanged: () => void }) {
  const qc = useQueryClient();
  const intakeId = ws.intake_id;
  const [reviewed, setReviewed] = useState(false);

  const models = useQuery({
    queryKey: ['saas-threat-models', intakeId],
    queryFn: () => saasThreatModelsApi.list({ intake_id: intakeId, limit: 5 }),
    enabled: !!intakeId,
  });
  const model = models.data?.[0];

  const generate = useMutation({
    mutationFn: () => saasThreatModelsApi.generate({ intake_id: intakeId!, name: `${ws.name} threat model`, status: 'draft' }),
    onSuccess: () => {
      setReviewed(false);
      qc.invalidateQueries({ queryKey: ['saas-threat-models', intakeId] });
    },
  });

  const attest = useMutation({
    mutationFn: async () => {
      const threats = model?.stride_threats?.length ?? 0;
      const risks = model?.risk_register?.length ?? 0;
      await ssdlcApi.evidence(ws.id, {
        phase_id: 'design',
        control_id: 'threat_model',
        evidence_type: 'review-record',
        reference: `threat-model:${model!.id}`,
        notes: `STRIDE/PASTA model v${model!.version ?? 1} reviewed: ${threats} threats, ${risks} risks.`,
      });
      await ssdlcApi.evidence(ws.id, {
        phase_id: 'design',
        control_id: 'risk_register',
        evidence_type: 'review-record',
        reference: `threat-model:${model!.id}`,
        notes: `Risk register of ${risks} item(s) reviewed from the threat model.`,
      });
    },
    onSuccess: () => {
      setReviewed(false);
      onChanged();
    },
  });

  const topRisks = [...(model?.risk_register ?? [])].sort((a, b) => b.score - a.score).slice(0, 3);
  const designDone = ws.phases.find((p) => p.id === 'design')?.controls.some((c) => c.id === 'threat_model' && c.status === 'passed');

  return (
    <Panel title="Threat model" icon={Network} subtitle="Generated from the linked SaaS intake; STRIDE, PASTA and MITRE ATT&CK">
      {!intakeId ? (
        <p className="text-sm text-text-secondary">
          This workspace is not linked to a SaaS intake. Link one when creating a workspace, or build the intake in{' '}
          <Link href="/saas-intake" className="text-primary underline">SaaS Intake</Link>, to generate a threat model automatically.
        </p>
      ) : (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <NeonButton size="sm" variant="secondary" isLoading={generate.isPending} onClick={() => generate.mutate()}>
              <Zap className="mr-1 h-3.5 w-3.5" />{model ? 'Regenerate' : 'Generate threat model'}
            </NeonButton>
            {model && <Link href={`/saas-threat-models/${model.id}`} className="text-sm text-primary underline">Open full workspace</Link>}
            {designDone && <span className="text-sm text-green-700 dark:text-green-300">Design controls attested</span>}
          </div>
          {generate.isError && <p className="text-sm text-red-700 dark:text-red-300">{apiErrorMessage(generate.error, 'Generation failed. Is the intake complete?')}</p>}
          {models.isLoading && <p className="text-sm text-text-secondary">Loading…</p>}

          {model && (
            <>
              <p className="text-sm text-text-secondary">
                <b className="text-text-primary">{model.name}</b> · v{model.version ?? 1} · {model.stride_threats?.length ?? 0} threats · {model.risk_register?.length ?? 0} risks · {model.abuse_cases?.length ?? 0} abuse cases · updated {timeAgo(model.updated_at)}
              </p>
              {topRisks.length > 0 && (
                <ul className="space-y-1">
                  {topRisks.map((r) => (
                    <li key={r.risk_id} className="flex items-center justify-between gap-3 rounded bg-veil/5 px-3 py-1.5 text-sm">
                      <span className="truncate text-text-primary" title={r.title}>{r.title}</span>
                      <span className="shrink-0 text-xs text-text-secondary">{r.severity} · score {r.score}</span>
                    </li>
                  ))}
                </ul>
              )}
              <label className="flex items-start gap-2 text-sm text-text-secondary">
                <input type="checkbox" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} className="mt-1" />
                I reviewed this model and accept it as the design-phase threat model and risk register for this release.
              </label>
              <NeonButton size="sm" disabled={!reviewed} isLoading={attest.isPending} onClick={() => attest.mutate()}>Attest design controls</NeonButton>
              {attest.isError && <p className="text-sm text-red-700 dark:text-red-300">{apiErrorMessage(attest.error, 'Could not record the attestation.')}</p>}
            </>
          )}
        </div>
      )}
    </Panel>
  );
}
