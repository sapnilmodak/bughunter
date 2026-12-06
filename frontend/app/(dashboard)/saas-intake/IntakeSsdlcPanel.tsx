'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Lock, LockOpen, ShieldCheck } from 'lucide-react';
import { Panel, Pill } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import type { SaaSIntake } from '@/lib/api/saas-intake';
import { ssdlcApi } from '@/lib/api/ssdlc';

/** Connects an intake to Secure SDLC release workspaces, and shows whether authorized testing is unlocked. */
export function IntakeSsdlcPanel({ intake }: { intake: SaaSIntake | null }) {
  const router = useRouter();
  const qc = useQueryClient();

  const workspaces = useQuery({ queryKey: ['ssdlc'], queryFn: ssdlcApi.list, enabled: !!intake, retry: false });
  const linked = (workspaces.data ?? []).filter((w) => w.intake_id === intake?.id);
  const ready = !!intake?.readiness?.ready_for_authenticated_recon;

  const create = useMutation({
    mutationFn: () => ssdlcApi.create({ name: `${intake!.name} release assurance`, intake_id: intake!.id }),
    onSuccess: (w) => {
      qc.invalidateQueries({ queryKey: ['ssdlc'] });
      router.push(`/ssdlc?workspace=${w.id}`);
    },
  });

  return (
    <Panel title="Secure SDLC" icon={ShieldCheck} subtitle="Release assurance workspaces scoped by this intake">
      {!intake ? (
        <p className="text-sm text-text-muted">Save this intake to link release assurance workspaces and authorize testing.</p>
      ) : (
        <div className="space-y-3">
          <div className="flex items-center gap-2 text-sm">
            {ready ? <LockOpen className="h-4 w-4 text-green-400" aria-hidden /> : <Lock className="h-4 w-4 text-amber-300" aria-hidden />}
            <span className={ready ? 'text-green-300' : 'text-amber-300'}>
              {ready ? 'Authenticated testing is unlocked for linked workspaces' : 'Authenticated testing is locked until readiness checks pass'}
            </span>
          </div>

          {linked.length > 0 ? (
            <ul className="space-y-2">
              {linked.map((w) => (
                <li key={w.id}>
                  <Link href={`/ssdlc?workspace=${w.id}`} className="flex items-center justify-between gap-3 rounded-lg border border-glass-border bg-glass-surface px-3 py-2 hover:border-neon-cyan/60">
                    <span className="min-w-0">
                      <span className="block truncate text-sm font-medium text-text-primary">{w.name}</span>
                      <span className="text-xs text-text-muted">{w.release_name || 'No release'} · {w.risk_summary.coverage_percent}% controls</span>
                    </span>
                    <Pill tone={w.risk_summary.release_blocked ? 'warn' : 'live'}>{w.risk_summary.release_blocked ? 'Blocked' : 'Eligible'}</Pill>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            !workspaces.isLoading && <p className="text-sm text-text-muted">No release workspace is linked to this intake yet.</p>
          )}

          <NeonButton size="sm" variant="secondary" isLoading={create.isPending} onClick={() => create.mutate()}>
            Create release workspace from intake
          </NeonButton>
          {create.isError && <p className="text-sm text-error">Could not create the workspace. Check permissions.</p>}
        </div>
      )}
    </Panel>
  );
}
