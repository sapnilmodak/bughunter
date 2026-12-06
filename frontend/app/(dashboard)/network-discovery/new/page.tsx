'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Network, ShieldCheck, ShieldPlus } from 'lucide-react';
import { networkDiscoveryApi } from '@/lib/api/network-discovery';
import { authorizedTargetsApi } from '@/lib/api/exploitdb';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { Callout, Card } from '@/components/features/analysis-kit';
import { useUIStore } from '@/lib/store/uiStore';
import { useAuthStore } from '@/lib/store/authStore';
import { RecentDiscoveryScans } from './RecentDiscoveryScans';

function ipToInt(ip: string): number | null {
  const parts = ip.trim().split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function parseCidr(value: string): { base: number; prefix: number } | null {
  const trimmed = value.trim();
  const [ipPart, prefixPart] = trimmed.includes('/') ? trimmed.split('/') : [trimmed, '32'];
  const base = ipToInt(ipPart);
  const prefix = Number(prefixPart);
  if (base === null || Number.isNaN(prefix) || prefix < 0 || prefix > 32) return null;
  return { base, prefix };
}

/** Client-side hint only - the backend's IP/CIDR containment check is authoritative. */
function networkContains(outer: string, inner: string): boolean {
  const o = parseCidr(outer);
  const i = parseCidr(inner);
  if (!o || !i || i.prefix < o.prefix) return false;
  const mask = o.prefix === 0 ? 0 : (~0 << (32 - o.prefix)) >>> 0;
  return (o.base & mask) === (i.base & mask);
}

export default function NetworkDiscoveryNewPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const addToast = useUIStore((state) => state.addToast);
  const role = useAuthStore((state) => state.user?.role);
  const canStart = role === 'admin' || role === 'operator';
  const canManageTargets = role === 'admin';

  const [target, setTarget] = useState('');
  const [engagementName, setEngagementName] = useState('Network discovery engagement');
  const [isStarting, setIsStarting] = useState(false);
  const trimmedTarget = target.trim();
  const targetIsValidCidr = parseCidr(trimmedTarget) !== null;

  const authorizedTargetsQuery = useQuery({
    queryKey: ['authorized-targets', 'network-discovery'],
    queryFn: () => authorizedTargetsApi.list(true),
    staleTime: 30_000,
  });

  const isTargetAuthorized = Boolean(
    targetIsValidCidr &&
      authorizedTargetsQuery.data?.some((item) => networkContains(item.target, trimmedTarget))
  );

  const addTargetMutation = useMutation({
    mutationFn: () =>
      authorizedTargetsApi.create({
        target: trimmedTarget,
        engagement_name: engagementName.trim() || 'Network discovery engagement',
        notes: 'Added from Network Discovery start screen',
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['authorized-targets'] });
      addToast('Network range added to authorized scope', 'success');
    },
    onError: (error: any) => {
      addToast(error?.message || 'Failed to add authorized target', 'error');
    },
  });

  const blockedReason = !canStart
    ? 'Your role cannot start network discovery scans. Ask an admin or operator to run one.'
    : trimmedTarget && !targetIsValidCidr
      ? 'Enter a valid IP (10.0.1.5) or CIDR range (10.0.1.0/24).'
      : trimmedTarget && !authorizedTargetsQuery.isLoading && !isTargetAuthorized
        ? 'This range is not contained in an Authorized Target yet.'
        : '';

  const handleStart = async () => {
    if (!trimmedTarget || !targetIsValidCidr) return;
    if (!canStart) {
      addToast('Permission denied: network_discovery:create required', 'error');
      return;
    }
    if (!isTargetAuthorized) {
      addToast('Add this range to Authorized Targets before starting a scan', 'error');
      return;
    }

    setIsStarting(true);
    try {
      const result = await networkDiscoveryApi.start(trimmedTarget);
      addToast('Network discovery scan started', 'success');
      router.push(`/network-discovery/${result.scan_id}`);
    } catch (error: any) {
      const message = error?.message || 'Network discovery failed';
      if (message.toLowerCase().includes('permission denied')) {
        addToast('Permission denied: network_discovery:create required for your account', 'error');
      } else if (message.toLowerCase().includes('disabled')) {
        addToast('Network discovery is disabled on this instance (NETWORK_SCAN_EXECUTION_ENABLED)', 'error');
      } else if (message.toLowerCase().includes('not fully contained')) {
        addToast('Range is not authorized. Add it to Authorized Targets first.', 'error');
      } else {
        addToast(message, 'error');
      }
      setIsStarting(false);
    }
  };

  const invalid = Boolean(trimmedTarget && !targetIsValidCidr);

  return (
    <div className="console-stack an-form-narrow">
      <ConsoleHeader
        crumbs={['Operations', 'Network Discovery', 'New']}
        title="Network Discovery"
        icon={Network}
        subtitle="Host discovery, TCP/UDP port scanning, banner grabbing, and TTL-based OS guessing for a CIDR/IP range already approved in your authorized engagement scope."
      />
      <StepRibbon
        title="Network discovery"
        steps={[
          { label: 'Name a target', hint: 'Host, range or CIDR you are authorised to scan' },
          { label: 'Sweep', hint: 'Host discovery then port and service probes' },
          { label: 'Inspect', hint: 'Live hosts, open ports and banners' },
        ]}
      />

      <Callout icon={ShieldCheck}>
        <b>Authorization required</b>
        <div style={{ marginTop: 4 }}>
          The requested range must fall entirely inside an active IP/CIDR row in Authorized Targets, and network discovery must be enabled on this instance (<span className="an-mono">NETWORK_SCAN_EXECUTION_ENABLED</span>, off by default). Host sweeps, port scans, and banner grabs all run only after both checks pass.
        </div>
      </Callout>

      <Card title="Scan target" icon={Network} sub="One IP or one CIDR range per scan.">
        <div className="an-form">
          <label className="tz-field" htmlFor="network-discovery-target">
            <span>IP or CIDR range</span>
            <input
              id="network-discovery-target"
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && targetIsValidCidr && isTargetAuthorized && canStart && !isStarting) handleStart();
              }}
              placeholder="10.0.1.0/24"
              className="tz-mono"
              disabled={isStarting}
              aria-invalid={invalid || undefined}
              aria-describedby="network-discovery-target-help"
              autoComplete="off"
              spellCheck={false}
            />
            <p id="network-discovery-target-help" className="an-hint" style={{ marginTop: 6, color: blockedReason ? 'var(--amber)' : undefined }} role={blockedReason ? 'status' : undefined}>
              {blockedReason || 'Example: 10.0.1.5 or 10.0.1.0/24. Must sit inside an authorized range.'}
            </p>
          </label>

          {trimmedTarget && targetIsValidCidr && !authorizedTargetsQuery.isLoading && !isTargetAuthorized && (
            <Callout tone="amber" icon={ShieldPlus}>
              <b>Authorize this range first</b>
              <div style={{ marginTop: 4 }}>
                Network discovery is blocked until <span className="an-mono">{trimmedTarget}</span> is contained in an active authorized IP/CIDR entry.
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
                  <button type="button" className="tz-btn" style={{ height: 34 }} onClick={() => addTargetMutation.mutate()} disabled={!trimmedTarget || addTargetMutation.isPending}>
                    {addTargetMutation.isPending ? 'Adding...' : 'Add Authorized Range'}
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

          <div className="an-row">
            <button
              type="button"
              className="tz-btn"
              data-tone="primary"
              style={{ height: 36, flex: 1 }}
              onClick={handleStart}
              disabled={!targetIsValidCidr || isStarting || !canStart || !isTargetAuthorized}
            >
              <Network /> {isStarting ? 'Starting...' : 'Start Network Discovery'}
            </button>
            <button type="button" className="tz-btn" style={{ height: 36 }} onClick={() => router.back()} disabled={isStarting}>
              Cancel
            </button>
          </div>
        </div>
      </Card>

      <RecentDiscoveryScans />
    </div>
  );
}
