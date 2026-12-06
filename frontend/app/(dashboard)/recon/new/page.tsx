'use client';

import { ConsoleHeader, StepRibbon } from '@/components/console';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Radar, ShieldCheck, ShieldPlus } from 'lucide-react';
import { reconApi } from '@/lib/api/recon';
import { authorizedTargetsApi } from '@/lib/api/exploitdb';
import { Callout, Card } from '@/components/features/analysis-kit';
import { useUIStore } from '@/lib/store/uiStore';
import { useAuthStore } from '@/lib/store/authStore';

function normalizeTarget(value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) return '';
  try {
    if (trimmed.includes('://')) {
      return new URL(trimmed).hostname.replace(/^\*\./, '');
    }
  } catch {
    // Keep the conservative fallback below for partial/invalid URLs.
  }
  return trimmed.split('/')[0].split(':')[0].replace(/^\*\./, '');
}

export default function ReconNewPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const addToast = useUIStore((state) => state.addToast);
  const role = useAuthStore((state) => state.user?.role);
  const canStartRecon = role === 'admin' || role === 'operator';
  const canManageTargets = role === 'admin';

  const [target, setTarget] = useState('');
  const [engagementName, setEngagementName] = useState('Recon engagement');
  const [deepScan, setDeepScan] = useState(false);
  const [isStarting, setIsStarting] = useState(false);
  const normalizedTarget = normalizeTarget(target);

  const authorizedTargetsQuery = useQuery({
    queryKey: ['authorized-targets', 'recon'],
    queryFn: () => authorizedTargetsApi.list(true),
    staleTime: 30_000,
  });

  const isTargetAuthorized = Boolean(
    normalizedTarget &&
      authorizedTargetsQuery.data?.some((item) => {
        const raw = item.target.trim().toLowerCase();
        const allowed = normalizeTarget(raw);
        if (!allowed) return false;
        return (
          allowed === normalizedTarget ||
          raw === `*.${normalizedTarget}` ||
          (raw.startsWith('*.') && normalizedTarget.endsWith(`.${allowed}`))
        );
      })
  );

  const addTargetMutation = useMutation({
    mutationFn: () =>
      authorizedTargetsApi.create({
        target: normalizedTarget,
        engagement_name: engagementName.trim() || 'Recon engagement',
        notes: 'Added from Recon start screen',
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['authorized-targets'] });
      addToast('Target added to authorized scope', 'success');
    },
    onError: (error: any) => {
      addToast(error?.message || 'Failed to add authorized target', 'error');
    },
  });

  const blockedReason = !canStartRecon
    ? 'Your role cannot start recon scans. Ask an admin or operator to run recon.'
    : normalizedTarget && !authorizedTargetsQuery.isLoading && !isTargetAuthorized
      ? 'Target is not in Authorized Targets yet.'
      : '';

  const handleStart = async () => {
    const trimmed = target.trim();
    if (!trimmed) return;
    if (!canStartRecon) {
      addToast('Permission denied: recon:create required', 'error');
      return;
    }
    if (!isTargetAuthorized) {
      addToast('Add this target to Authorized Targets before starting recon', 'error');
      return;
    }

    setIsStarting(true);
    try {
      const result = await reconApi.start(normalizedTarget || trimmed, {
        deep_scan: deepScan,
        max_web_scans: 25,
      });
      addToast(deepScan ? 'Deep recon scan started' : 'Recon scan started', 'success');
      router.push(`/recon/${result.scan_id}`);
    } catch (error: any) {
      const message = error?.message || 'Recon failed';
      if (message.toLowerCase().includes('permission denied')) {
        addToast('Permission denied: recon:create required for your account', 'error');
      } else if (message.toLowerCase().includes('not an authorized target')) {
        addToast('Target is not authorized. Add it to Authorized Targets first.', 'error');
      } else {
        addToast(message, 'error');
      }
      setIsStarting(false);
    }
  };

  return (
    <div className="console-stack an-form-narrow">
      <ConsoleHeader
        crumbs={['Operations', 'Recon', 'New']}
        title="Recon"
        icon={Radar}
        subtitle="Subdomain, IP, port, API-endpoint, and directory discovery for a target already approved in your authorized engagement scope."
      />
      <StepRibbon
        title="Recon"
        steps={[
          { label: 'Name a target', hint: 'A domain you are authorised to test' },
          { label: 'Discover', hint: 'Subdomains, ports, endpoints and passive intel' },
          { label: 'Chain', hint: 'Findings feed web scans and the attack graph' },
        ]}
      />

      <Callout icon={ShieldCheck}>
        <b>Authorization required</b>
        <div style={{ marginTop: 4 }}>
          The target must already be an active row in Authorized Targets. Recursive subdomain enumeration, port scanning, API-endpoint discovery, and directory brute-force all run only after that check passes.
        </div>
      </Callout>

      <Card title="Scan target" icon={Radar} sub="A single domain or host. URLs are reduced to their hostname.">
        <div className="an-form">
          <label className="tz-field" htmlFor="recon-target">
            <span>Target domain</span>
            <input
              id="recon-target"
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && target.trim() && canStartRecon && isTargetAuthorized && !isStarting) handleStart();
              }}
              placeholder="example.com"
              disabled={isStarting}
              aria-describedby="recon-target-help"
              autoComplete="off"
              spellCheck={false}
            />
            <p id="recon-target-help" className="an-hint" style={{ marginTop: 6, color: blockedReason ? 'var(--amber)' : undefined }} role={blockedReason ? 'status' : undefined}>
              {blockedReason ||
                (normalizedTarget && normalizedTarget !== target.trim() ? (
                  <>Will scan normalized host: <span className="an-mono">{normalizedTarget}</span></>
                ) : (
                  'Example: example.com. Wildcard authorizations such as *.example.com also match its subdomains.'
                ))}
            </p>
          </label>

          {normalizedTarget && !authorizedTargetsQuery.isLoading && !isTargetAuthorized && (
            <Callout tone="amber" icon={ShieldPlus}>
              <b>Authorize this target first</b>
              <div style={{ marginTop: 4 }}>
                Recon is blocked until <span className="an-mono">{normalizedTarget}</span> is an active authorized target.
              </div>
              {canManageTargets ? (
                <div className="an-row" style={{ marginTop: 10 }}>
                  <input
                    value={engagementName}
                    onChange={(e) => setEngagementName(e.target.value)}
                    placeholder="Engagement name"
                    aria-label="Engagement name"
                    className="grow"
                    style={{ height: 34, minWidth: 180 }}
                    disabled={addTargetMutation.isPending}
                  />
                  <button type="button" className="tz-btn" style={{ height: 34 }} onClick={() => addTargetMutation.mutate()} disabled={!normalizedTarget || addTargetMutation.isPending}>
                    {addTargetMutation.isPending ? 'Adding...' : 'Add Authorized Target'}
                  </button>
                </div>
              ) : (
                <div className="an-row" style={{ marginTop: 10 }}>
                  <span className="tz-muted">Only admins can add authorized targets.</span>
                  <button type="button" className="tz-btn" onClick={() => router.push('/authorized-targets')}>
                    Open Authorized Targets
                  </button>
                </div>
              )}
            </Callout>
          )}

          {authorizedTargetsQuery.isError && (
            <Callout tone="red">
              Could not load authorized targets: {(authorizedTargetsQuery.error as any)?.message || 'Unknown error'}
            </Callout>
          )}

          <label className="an-check">
            <input type="checkbox" checked={deepScan} onChange={(event) => setDeepScan(event.target.checked)} disabled={isStarting} />
            <span>Run deep chained web scans on discovered subdomains, endpoints, and directories</span>
          </label>

          <div className="an-row">
            <button type="button" className="tz-btn" data-tone="primary" style={{ height: 36, flex: 1 }} onClick={handleStart} disabled={!target.trim() || isStarting || !canStartRecon || !isTargetAuthorized}>
              <Radar /> {isStarting ? 'Starting...' : deepScan ? 'Start Deep Recon' : 'Start Recon'}
            </button>
            <button type="button" className="tz-btn" style={{ height: 36 }} onClick={() => router.back()} disabled={isStarting}>
              Cancel
            </button>
          </div>
        </div>
      </Card>
    </div>
  );
}
