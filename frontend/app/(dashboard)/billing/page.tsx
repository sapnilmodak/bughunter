'use client';

import { useEffect, useState } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, CreditCard, ExternalLink, RefreshCw, ShieldCheck, Sparkles, XCircle } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { Card, EmptyBlock, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { billingApi, type CheckoutResponse, type WorkspaceLimits } from '@/lib/api/billing';
import { workspacesApi } from '@/lib/api/workspaces';
import { Field } from '../_ops/ops';
import { PlanAdmin } from '@/components/features/billing/PlanAdmin';
import { useAuthStore } from '@/lib/store/authStore';

function errorText(err: unknown): string {
  const e = err as any;
  const detail = e?.response?.data?.detail ?? e?.detail ?? e?.message;
  if (typeof detail === 'string') return detail;
  if (detail) {
    try {
      return JSON.stringify(detail);
    } catch {
      /* fall through */
    }
  }
  return 'Request failed.';
}

function limitText(quota: WorkspaceLimits['quota'], key: 'max_scans' | 'max_users'): string {
  if (!quota) return 'not set';
  return quota[key] === null ? 'unlimited' : String(quota[key]);
}

export default function BillingPage() {
  const isAdmin = useAuthStore((s) => s.user?.role) === 'admin';
  const [workspaceId, setWorkspaceId] = useState('');
  const [priceId, setPriceId] = useState('');
  const [returned, setReturned] = useState<'success' | 'cancel' | null>(null);

  useEffect(() => {
    const v = new URLSearchParams(window.location.search).get('checkout');
    if (v === 'success' || v === 'cancel') setReturned(v);
  }, []);

  const status = useQuery({ queryKey: ['billing-status'], queryFn: () => billingApi.getStatus() });
  const workspaces = useQuery({ queryKey: ['workspaces'], queryFn: () => workspacesApi.list() });
  const workspaceList = Array.isArray(workspaces.data?.workspaces) ? workspaces.data!.workspaces : [];

  useEffect(() => {
    if (!workspaceId && workspaceList.length > 0) setWorkspaceId(workspaceList[0].workspace_id);
  }, [workspaceId, workspaceList]);

  const checkout = useMutation<CheckoutResponse>({
    mutationFn: () => {
      const origin = window.location.origin;
      return billingApi.createCheckout({
        workspace_id: workspaceId,
        ...(priceId.trim() ? { price_id: priceId.trim() } : {}),
        success_url: `${origin}/billing?checkout=success`,
        cancel_url: `${origin}/billing?checkout=cancel`,
      });
    },
    onSuccess: (res) => {
      if (res.checkout_url) window.location.assign(res.checkout_url);
    },
  });

  const limits = useQuery({
    queryKey: ['billing-limits', workspaceId],
    queryFn: () => billingApi.getLimits(workspaceId),
    enabled: !!workspaceId,
  });

  const configured = status.data?.stripe_configured === true;
  const noUrl = checkout.isSuccess && !checkout.data?.checkout_url;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Billing']}
        title="Billing"
        icon={CreditCard}
        subtitle="Subscription checkout for a workspace. A subscription is recorded as active only after Stripe confirms payment."
      />

      {returned === 'success' && (
        <div className="tz-card" role="status" style={{ padding: '12px 16px', display: 'flex', gap: 10, alignItems: 'center' }}>
          <CheckCircle2 style={{ width: 18, height: 18, color: 'var(--green)', flex: 'none' }} />
          <span style={{ fontSize: 13 }}>
            Checkout completed. The subscription is recorded as active once Stripe confirms payment, which can take a minute (longer for bank-debit methods).
          </span>
        </div>
      )}
      {returned === 'cancel' && (
        <div className="tz-card" role="status" style={{ padding: '12px 16px', display: 'flex', gap: 10, alignItems: 'center' }}>
          <XCircle style={{ width: 18, height: 18, color: 'var(--amber)', flex: 'none' }} />
          <span style={{ fontSize: 13 }}>Checkout was cancelled. No payment was taken.</span>
        </div>
      )}

      <div className="tz-strip" aria-label="Billing summary">
        <StripCell label="Payment provider" sub="Stripe Checkout">
          {status.isLoading ? '-' : status.isError ? 'Unknown' : 'Stripe'}
        </StripCell>
        <StripCell label="Status" sub={configured ? 'Server-side keys present' : 'STRIPE_SECRET_KEY not set'}>
          {status.isLoading ? '-' : status.isError ? 'Error' : configured ? <span style={{ color: 'var(--green)' }}>Configured</span> : <span style={{ color: 'var(--amber)' }}>Not configured</span>}
        </StripCell>
        <StripCell label="Workspaces" sub="Subscribing needs owner or admin">
          {workspaces.isLoading ? '-' : workspaceList.length}
        </StripCell>
      </div>

      <Card
        title="Current limits"
        icon={ShieldCheck}
        sub={
          limits.data && !limits.data.enforcement_enabled
            ? 'Plan limits are not enforced on this server.'
            : 'What this workspace may run. Platform administrators are exempt.'
        }
      >
        <div style={{ display: 'grid', gap: 16 }}>
          <Field label="Workspace">
            <select
              value={workspaceId}
              onChange={(e) => setWorkspaceId(e.target.value)}
              disabled={workspaces.isLoading || workspaceList.length === 0}
            >
              {workspaceList.length === 0 && <option value="">{workspaces.isLoading ? 'Loading workspaces...' : 'No workspaces available'}</option>}
              {workspaceList.map((w) => (
                <option key={w.workspace_id} value={w.workspace_id}>
                  {w.name}
                </option>
              ))}
            </select>
          </Field>
          {limits.isError ? (
            <div role="alert" style={{ fontSize: 13, color: 'var(--red)' }}>{errorText(limits.error)}</div>
          ) : !limits.data ? (
            <div style={{ fontSize: 13, color: 'rgb(var(--c-muted))' }}>{limits.isFetching ? 'Loading limits...' : 'Select a workspace.'}</div>
          ) : (
            <>
              <div className="tz-strip" aria-label="Workspace quota">
                <StripCell label="Scans" sub="Used / limit">
                  {limits.data.usage.scans} / {limitText(limits.data.quota, 'max_scans')}
                </StripCell>
                <StripCell label="Members" sub="Used / limit">
                  {limits.data.usage.users} / {limitText(limits.data.quota, 'max_users')}
                </StripCell>
                <StripCell label="Subscription" sub="Recorded status">
                  {limits.data.subscription_status ?? 'None'}
                </StripCell>
              </div>
              <ul style={{ margin: 0, padding: 0, listStyle: 'none', display: 'grid', gap: 8, fontSize: 13 }}>
                {limits.data.module_packs.map((p) => (
                  <li key={p.pack} style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                    {p.included ? (
                      <CheckCircle2 aria-label="Included" style={{ width: 16, height: 16, color: 'var(--green)', flex: 'none' }} />
                    ) : (
                      <XCircle aria-label="Not included" style={{ width: 16, height: 16, color: 'var(--amber)', flex: 'none' }} />
                    )}
                    <strong>{p.pack}</strong>
                    <span style={{ color: 'rgb(var(--c-muted))' }}>{p.modules.join(', ')}</span>
                    {p.granted_by_admin && <Tag tone="accent">Granted by admin</Tag>}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </Card>

      {isAdmin && <PlanAdmin workspaces={workspaceList} initialWorkspaceId={workspaceId} />}

      {status.isError ? (
        <section className="tz-card">
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to read billing status" text={errorText(status.error)}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void status.refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        </section>
      ) : !status.isLoading && !configured ? (
        <section className="tz-card">
          <EmptyBlock
            icon={CreditCard}
            title="Billing is not configured"
            text="This deployment has no Stripe credentials, so subscriptions cannot be purchased here. An administrator needs to set STRIPE_SECRET_KEY, STRIPE_PRICE_ID and STRIPE_WEBHOOK_SECRET on the API server."
          />
        </section>
      ) : (
        <div className="tz-layout">
          <div className="tz-stack">
            <Card title="Upgrade a workspace" icon={Sparkles} sub="You will be redirected to Stripe to complete payment.">
              <div style={{ display: 'grid', gap: 16, maxWidth: 520 }}>
                <Field label="Workspace" hint="The subscription is attached to this workspace. You must be its owner or admin.">
                  <select
                    value={workspaceId}
                    onChange={(e) => setWorkspaceId(e.target.value)}
                    disabled={workspaces.isLoading || workspaceList.length === 0}
                  >
                    {workspaceList.length === 0 && <option value="">{workspaces.isLoading ? 'Loading workspaces...' : 'No workspaces available'}</option>}
                    {workspaceList.map((w) => (
                      <option key={w.workspace_id} value={w.workspace_id}>
                        {w.name}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Stripe price ID (optional)" hint="Leave blank to use the server's default plan. Only prices configured on the server are accepted.">
                  <input value={priceId} onChange={(e) => setPriceId(e.target.value)} placeholder="price_..." spellCheck={false} />
                </Field>

                {checkout.isError && (
                  <div role="alert" style={{ fontSize: 13, color: 'var(--red)' }}>
                    {errorText(checkout.error)}
                  </div>
                )}
                {noUrl && (
                  <div role="alert" style={{ fontSize: 13, color: 'var(--amber)' }}>
                    Stripe did not return a checkout link. Try again.
                  </div>
                )}

                <div>
                  <button
                    type="button"
                    className="tz-btn"
                    data-tone="primary"
                    disabled={!workspaceId || checkout.isPending || status.isLoading}
                    onClick={() => checkout.mutate()}
                  >
                    <ExternalLink /> {checkout.isPending ? 'Contacting Stripe...' : checkout.isSuccess && checkout.data?.checkout_url ? 'Redirecting...' : 'Continue to checkout'}
                  </button>
                </div>
              </div>
            </Card>
          </div>

          <div className="tz-stack">
            <Card title="How billing works" icon={ShieldCheck}>
              <ul style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 8, fontSize: 13, color: 'rgb(var(--c-muted))', lineHeight: 1.5 }}>
                <li>Checkout creates a pending session only. Nothing is marked paid from this page.</li>
                <li>Stripe&apos;s signed webhooks record payment, cancellation and payment failure.</li>
                <li>
                  {status.data?.enforcement_enabled
                    ? 'Module packs and quotas are enforced when work is started.'
                    : 'Plan limits and module packs are not enforced on this server: a subscription does not currently unlock or restrict any feature.'}
                </li>
                <li>Card details are entered on Stripe and never reach this application.</li>
              </ul>
              <div style={{ marginTop: 12 }}>
                <Tag tone="accent">Subscription</Tag>
              </div>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
