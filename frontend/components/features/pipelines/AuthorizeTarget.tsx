'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Loader2, ShieldCheck } from 'lucide-react';
import { authorizedTargetsApi } from '@/lib/api/exploitdb';
import { scanPipelinesApi } from '@/lib/api/scan-pipelines';
import { TARGET_TYPES, targetToAuthorize } from '@/lib/pipelines/authorize';
import { useI18n } from '@/lib/pipelines/i18n';
import { useAuthStore } from '@/lib/store/authStore';
import { message } from './StageNode';

/**
 * Adds a target to the authorized list from where it blocked the user. Only administrators may do
 * it (the server enforces that); it needs an engagement name and an explicit confirmation, expires,
 * and is written to the audit log by the server.
 */
export function AuthorizeTarget({ target, onAuthorized }: { target: string; onAuthorized?: () => void }) {
  const queryClient = useQueryClient();
  const { t } = useI18n();
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin');
  const [open, setOpen] = useState(false);
  const [engagement, setEngagement] = useState('');
  const [days, setDays] = useState(30);
  const [confirmed, setConfirmed] = useState(false);
  const entry = targetToAuthorize(target);

  const add = useMutation({
    mutationFn: () => authorizedTargetsApi.create({
      target: entry,
      engagement_name: engagement.trim(),
      expires_at: Math.floor(Date.now() / 1000) + days * 86400,
      notes: 'Added from Scan Pipelines',
    }),
    onSuccess: () => {
      setOpen(false);
      queryClient.invalidateQueries({ queryKey: ['pipeline-preflight'] });
      onAuthorized?.();
    },
  });

  if (!isAdmin) {
    return <p className="pw-help">{t('Only an administrator can authorize {target}.', { target: entry })} <Link href="/authorized-targets" className="pw-link">{t('Authorized targets')}</Link></p>;
  }
  if (add.isSuccess) return <p className="pw-auth-ok" role="status"><Check aria-hidden /> {t('{target} is now authorized.', { target: entry })}</p>;
  if (!open) {
    return <button type="button" className="pw-btn" onClick={() => setOpen(true)}><ShieldCheck aria-hidden /> {t('Authorize this target')}</button>;
  }
  const ready = Boolean(engagement.trim()) && confirmed && days >= 1 && days <= 365;
  return (
    // A form of its own: Enter inside it must not trigger the editor shortcuts.
    <form className="pw-auth" aria-label="Authorize target" onKeyDown={(e) => e.stopPropagation()} onSubmit={(e) => { e.preventDefault(); if (ready) add.mutate(); }}>
      <p><strong>{t('Authorize {target}', { target: entry })}</strong></p>
      <label className="pw-field">
        <span>{t('Engagement or reason *')}</span>
        <input aria-label="Engagement or reason" className="pw-control" value={engagement} maxLength={200} placeholder="e.g. Release testing for our own app" onChange={(e) => setEngagement(e.target.value)} />
      </label>
      <label className="pw-field">
        <span>{t('Valid for (days)')}</span>
        <input className="pw-control" type="number" min={1} max={365} value={days} onChange={(e) => setDays(Math.trunc(Number(e.target.value)))} />
      </label>
      <label className="pw-field" data-inline="true">
        <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
        {t('I own this system or have written permission to test it.')}
      </label>
      {add.isError && <p role="alert" style={{ color: 'var(--red)' }}>{message(add.error)}</p>}
      <div className="flex gap-2">
        <button type="submit" className="pw-btn" data-tone="primary" disabled={!ready || add.isPending}>
          {add.isPending ? <Loader2 className="animate-spin" aria-hidden /> : <ShieldCheck aria-hidden />} {t('Authorize')}
        </button>
        <button type="button" className="pw-btn" onClick={() => setOpen(false)}>{t('Cancel')}</button>
      </div>
    </form>
  );
}

/** Under a node's target field: is this target allowed right now, and if not, what to do. */
export function TargetStatus({ type, params }: { type: string; params: Record<string, unknown> }) {
  const { t } = useI18n();
  const target = String(params.target ?? '').trim();
  const [settled, setSettled] = useState(target);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(target), 600);
    return () => window.clearTimeout(timer);
  }, [target]);
  const enabled = TARGET_TYPES.includes(type) && settled.length > 0 && settled === target;
  const check = useQuery({
    queryKey: ['pipeline-preflight', 'node', type, settled, params.campaign_id ?? '', params.profile ?? ''],
    queryFn: () => scanPipelinesApi.preflight({ nodes: [{ id: 'check', type, position: { x: 0, y: 0 }, params }], edges: [] }),
    enabled,
    retry: false,
  });
  if (!TARGET_TYPES.includes(type) || !target) return null;
  if (!enabled || check.isFetching) return <p className="pw-help">{t('Checking permission…')}</p>;
  if (check.isError) return <p role="alert" className="pw-help">{message(check.error)}</p>;
  if (check.data?.ok) return <p className="pw-auth-ok" role="status"><Check aria-hidden /> {t('Authorized and ready to run.')}</p>;
  const problem = check.data?.problem ?? '';
  return (
    <div className="space-y-2">
      <p role="alert" className="text-xs" style={{ color: 'var(--amber)' }}>{problem}</p>
      {/authorized/i.test(problem) && <AuthorizeTarget key={settled} target={settled} onAuthorized={() => void check.refetch()} />}
    </div>
  );
}
