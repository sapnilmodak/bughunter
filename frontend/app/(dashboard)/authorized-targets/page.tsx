'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { ShieldCheck, Plus, Trash2, Radar, Lock, CheckCircle2, XCircle, Clock, History, BadgeCheck, Pencil } from 'lucide-react';
import { useRouter } from 'next/navigation';
import { authorizedTargetsApi } from '@/lib/api/exploitdb';
import { reconApi } from '@/lib/api/recon';
import { AuthorizedTarget, AuthorizedTargetRegister, TargetEnvironment } from '@/types';
import { useAuthStore } from '@/lib/store/authStore';
import { confirmAuthorizedUse } from '@/lib/authorizedConfirm';
import { formatDate } from '@/lib/utils/formatters';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import {
  Avatar, Banner, Btn, Cell, ConfirmDialog, Dot, Drawer, ErrorBlock, Field, FilterChips, LoadingBlock, Rel,
  RowMenu, SearchBox, Strip, TableFoot, usePending,
} from '@/components/admin/AdminKit';

const registerSchema = z.object({
  target: z.string().min(1, 'Target is required'),
  engagement_name: z.string().min(1, 'Engagement name is required'),
  name: z.string().optional(),
  asset_owner: z.string().optional(),
  environment: z.string().optional(),
  authorization_reference: z.string().optional(),
  approved_scope: z.string().optional(),
  ownership_verified: z.boolean().optional(),
  ownership_reference: z.string().optional(),
  notes: z.string().optional(),
});

type RegisterForm = z.infer<typeof registerSchema>;

type StatusKey = 'active' | 'pending' | 'expired' | 'revoked' | 'rejected';

function targetStatus(t: AuthorizedTarget): { key: StatusKey; label: string; tone: 'green' | 'amber' | 'red' | 'blue' } {
  if (t.revoked) return { key: 'revoked', label: 'Revoked', tone: 'red' };
  if (t.approval_status === 'rejected') return { key: 'rejected', label: 'Rejected', tone: 'red' };
  if (t.approval_status === 'pending') return { key: 'pending', label: 'Pending approval', tone: 'amber' };
  if (t.expires_at && t.expires_at * 1000 < Date.now()) return { key: 'expired', label: 'Expired', tone: 'amber' };
  return { key: 'active', label: 'Active', tone: 'green' };
}

function targetToReconHost(target: string): string {
  const trimmed = target.trim().replace(/^\*\./, '');
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      return new URL(trimmed).hostname;
    }
  } catch {
    // Fall back to host-like parsing below.
  }
  return trimmed.split('/')[0].split(':')[0];
}

export default function AuthorizedTargetsPage() {
  const router = useRouter();
  const role = useAuthStore((s) => s.user?.role);
  // Security governance: only ADMIN and CISO may create/approve/revoke scope.
  const isGov = role === 'admin' || role === 'ciso';

  const [showRegister, setShowRegister] = useState(false);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | StatusKey>('all');
  const [selectedCats, setSelectedCats] = useState<string[]>([]);
  const [auditTarget, setAuditTarget] = useState<AuthorizedTarget | null>(null);
  const revoke = usePending<AuthorizedTarget>();
  const reject = usePending<AuthorizedTarget>();
  const [rejectReason, setRejectReason] = useState('');
  const queryClient = useQueryClient();

  const { data: targets, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['authorized-targets', 'all'],
    queryFn: () => authorizedTargetsApi.list(false),
  });

  const { data: vocab } = useQuery({
    queryKey: ['authorized-targets', 'vocabulary'],
    queryFn: () => authorizedTargetsApi.vocabulary(),
    staleTime: 5 * 60 * 1000,
  });

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['authorized-targets'] });

  const registerMutation = useMutation({
    mutationFn: (data: AuthorizedTargetRegister) => authorizedTargetsApi.register(data),
    onSuccess: () => { invalidate(); closeRegister(); },
  });

  const approveMutation = useMutation({
    mutationFn: (targetId: string) => authorizedTargetsApi.approve(targetId),
    onSuccess: () => invalidate(),
  });

  const rejectMutation = useMutation({
    mutationFn: ({ targetId, reason }: { targetId: string; reason: string }) => authorizedTargetsApi.reject(targetId, reason),
    onSuccess: () => invalidate(),
  });

  const revokeMutation = useMutation({
    mutationFn: (targetId: string) => authorizedTargetsApi.revoke(targetId),
    onSuccess: () => invalidate(),
  });

  const ownershipMutation = useMutation({
    mutationFn: ({ targetId, verified }: { targetId: string; verified: boolean }) => authorizedTargetsApi.setOwnership(targetId, verified),
    onSuccess: () => invalidate(),
  });

  const startScanMutation = useMutation({
    mutationFn: async (target: AuthorizedTarget) => {
      const scanTarget = targetToReconHost(target.target);
      return reconApi.start(scanTarget, { deep_scan: true, max_web_scans: 25 });
    },
    onSuccess: (scan) => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      router.push(`/recon/${scan.scan_id}`);
    },
  });

  const auditQuery = useQuery({
    queryKey: ['authorized-targets', 'audit', auditTarget?.target_id],
    queryFn: () => authorizedTargetsApi.audit(auditTarget!.target_id),
    enabled: Boolean(auditTarget),
  });

  const { register, handleSubmit, formState: { errors }, reset } = useForm<RegisterForm>({
    resolver: zodResolver(registerSchema),
    defaultValues: { target: '', engagement_name: '', ownership_verified: false },
  });

  const onRegister = (data: RegisterForm) => {
    registerMutation.mutate({
      target: data.target,
      engagement_name: data.engagement_name,
      name: data.name || undefined,
      asset_owner: data.asset_owner || undefined,
      environment: (data.environment || undefined) as TargetEnvironment | undefined,
      authorization_reference: data.authorization_reference || undefined,
      approved_scope: data.approved_scope || undefined,
      ownership_verified: Boolean(data.ownership_verified),
      ownership_reference: data.ownership_reference || undefined,
      approved_categories: selectedCats.length ? selectedCats : undefined,
      notes: data.notes || undefined,
    });
  };

  const closeRegister = () => {
    setShowRegister(false);
    reset();
    setSelectedCats([]);
  };

  const toggleCat = (c: string) =>
    setSelectedCats((prev) => (prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]));

  const rows = targets ?? [];
  const stats = useMemo(() => {
    const by = (k: StatusKey) => rows.filter((t) => targetStatus(t).key === k).length;
    return { active: by('active'), pending: by('pending'), expired: by('expired'), revoked: by('revoked'), rejected: by('rejected') };
  }, [rows]);
  const pending = useMemo(() => rows.filter((t) => targetStatus(t).key === 'pending'), [rows]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter(
      (t) =>
        (filter === 'all' || targetStatus(t).key === filter) &&
        (!q || t.target.toLowerCase().includes(q) || (t.engagement_name || '').toLowerCase().includes(q) || (t.added_by || '').toLowerCase().includes(q)),
    );
  }, [rows, query, filter]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Security Governance', 'Authorized Targets']}
        title="Authorized Targets"
        icon={ShieldCheck}
        subtitle="The engagement scope registry gating all active assessment. A target authorizes nothing until an Admin/CISO approves it."
        actions={
          isGov ? (
            <Btn tone="primary" icon={Plus} onClick={() => setShowRegister(true)}>
              Register Target
            </Btn>
          ) : undefined
        }
      />

      {!isGov && (
        <Banner icon={Lock}>Read-only view. Registering, approving, or revoking authorized targets requires the Admin or CISO role.</Banner>
      )}
      {startScanMutation.isError && (
        <Banner tone="red">{(startScanMutation.error as any)?.message || 'Failed to start deep recon scan'}</Banner>
      )}

      {isGov && pending.length > 0 && (
        <div className="adm-panel">
          <div className="tz-toolbar"><strong style={{ display: 'flex', alignItems: 'center', gap: 8 }}><Clock size={16} /> Pending approval ({pending.length})</strong></div>
          <div className="adm-tablewrap">
            <table className="tz-table" style={{ ['--min-w' as string]: '720px' }}>
              <thead><tr><th>Target</th><th>Environment</th><th>Owner</th><th>Requested by</th><th className="tz-col-act" /></tr></thead>
              <tbody>
                {pending.map((t) => (
                  <tr key={t.target_id}>
                    <td><code className="tz-mono">{t.target}</code></td>
                    <td>{t.environment ? <Dot tone="blue">{t.environment}</Dot> : <span className="tz-muted">—</span>}</td>
                    <td>{t.asset_owner || <span className="tz-muted">—</span>}{t.ownership_verified ? <BadgeCheck size={14} style={{ marginLeft: 6, color: 'var(--green,#34d399)' }} /> : null}</td>
                    <td><div className="adm-ident"><Avatar name={t.added_by} /><span>{t.added_by}</span></div></td>
                    <td className="tz-col-act">
                      <RowMenu
                        label={`Approve or reject ${t.target}`}
                        items={[
                          { label: 'Approve', icon: CheckCircle2, disabled: approveMutation.isPending, onClick: () => { if (confirmAuthorizedUse(`Approve ${t.target} for active assessment.`)) approveMutation.mutate(t.target_id); } },
                          { label: 'Reject', icon: XCircle, tone: 'danger', onClick: () => { setRejectReason(''); reject.ask(t); } },
                          { label: 'View audit history', icon: History, onClick: () => setAuditTarget(t) },
                        ]}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {isLoading ? (
        <LoadingBlock cells={5} rows={5} cols={7} />
      ) : isError ? (
        <ErrorBlock title="Could not load authorized targets" error={error} onRetry={() => refetch()} />
      ) : rows.length === 0 ? (
        <div className="adm-panel">
          <EmptyBlock icon={ShieldCheck} title="No authorized targets" text="Register a target and its engagement; an Admin/CISO must approve it before any assessment can run.">
            {isGov && <Btn tone="primary" icon={Plus} onClick={() => setShowRegister(true)}>Register Target</Btn>}
          </EmptyBlock>
        </div>
      ) : (
        <>
          <Strip>
            <Cell label="Targets">{rows.length}</Cell>
            <Cell label="Active" sub="Approved & in-window">{stats.active}</Cell>
            <Cell label="Pending" sub="Awaiting approval">{stats.pending}</Cell>
            <Cell label="Expired">{stats.expired}</Cell>
            <Cell label="Revoked / Rejected">{stats.revoked + stats.rejected}</Cell>
          </Strip>

          <div className="adm-panel">
            <div className="tz-toolbar">
              <SearchBox value={query} onChange={setQuery} placeholder="Search target, engagement or owner" />
              <FilterChips<'all' | StatusKey>
                label="Status"
                value={filter}
                onChange={setFilter}
                options={[
                  { key: 'all', label: 'All', count: rows.length },
                  { key: 'active', label: 'Active', count: stats.active },
                  { key: 'pending', label: 'Pending', count: stats.pending },
                  { key: 'expired', label: 'Expired', count: stats.expired },
                  { key: 'revoked', label: 'Revoked', count: stats.revoked },
                  { key: 'rejected', label: 'Rejected', count: stats.rejected },
                ]}
              />
            </div>
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '980px' }}>
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Engagement</th>
                    <th>Env</th>
                    <th>Owner</th>
                    <th>Categories</th>
                    <th>Expires</th>
                    <th>Status</th>
                    {isGov && <th className="tz-col-act" aria-label="Actions" />}
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((t) => {
                    const status = targetStatus(t);
                    const canScan = status.key === 'active';
                    return (
                      <tr key={t.target_id}>
                        <td><code className="tz-mono adm-cell-trunc" style={{ ['--mw' as string]: '260px' }} title={t.target}>{t.target}</code></td>
                        <td><span className="adm-cell-trunc" style={{ ['--mw' as string]: '200px' }} title={t.engagement_name}>{t.name || t.engagement_name}</span></td>
                        <td>{t.environment ? <Dot tone="blue">{t.environment}</Dot> : <span className="tz-muted">—</span>}</td>
                        <td>
                          {t.asset_owner ? (
                            <span title={t.ownership_verified ? 'Ownership verified' : 'Ownership not verified'}>
                              {t.asset_owner}{t.ownership_verified ? <BadgeCheck size={14} style={{ marginLeft: 6, color: 'var(--green,#34d399)' }} /> : null}
                            </span>
                          ) : <span className="tz-muted">—</span>}
                        </td>
                        <td>
                          {t.approved_categories && t.approved_categories.length ? (
                            <span className="adm-cell-trunc" style={{ ['--mw' as string]: '160px' }} title={t.approved_categories.join(', ')}>{t.approved_categories.join(', ')}</span>
                          ) : <span className="tz-muted">all</span>}
                        </td>
                        <td>
                          {t.expires_at ? (
                            <span className="tz-time" title={formatDate(t.expires_at * 1000)}><Rel value={t.expires_at} /></span>
                          ) : <span className="tz-muted">Never</span>}
                        </td>
                        <td><Dot tone={status.tone}>{status.label}</Dot></td>
                        {isGov && (
                          <td className="tz-col-act">
                            <RowMenu
                              label={`Actions for ${t.target}`}
                              items={[
                                ...(status.key === 'pending' ? [
                                  { label: 'Approve', icon: CheckCircle2, onClick: () => { if (confirmAuthorizedUse(`Approve ${t.target} for active assessment.`)) approveMutation.mutate(t.target_id); } },
                                  { label: 'Reject', icon: XCircle, tone: 'danger' as const, onClick: () => { setRejectReason(''); reject.ask(t); } },
                                ] : []),
                                { label: 'Start deep recon', icon: Radar, disabled: !canScan || startScanMutation.isPending, onClick: () => { if (confirmAuthorizedUse('Launch a recon scan against this authorized target.')) startScanMutation.mutate(t); } },
                                { label: t.ownership_verified ? 'Mark ownership unverified' : 'Mark ownership verified', icon: BadgeCheck, onClick: () => ownershipMutation.mutate({ targetId: t.target_id, verified: !t.ownership_verified }) },
                                { label: 'View audit history', icon: History, onClick: () => setAuditTarget(t) },
                                { label: 'Revoke authorization', icon: Trash2, tone: 'danger', disabled: t.revoked, onClick: () => revoke.ask(t) },
                              ]}
                            />
                          </td>
                        )}
                      </tr>
                    );
                  })}
                  {filtered.length === 0 && (
                    <tr><td colSpan={isGov ? 8 : 7}><EmptyBlock icon={ShieldCheck} title="No matching targets" text="Adjust the search or filter." /></td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <TableFoot shown={filtered.length} total={rows.length} noun="targets" />
          </div>
        </>
      )}

      {isGov && (
        <Drawer
          open={showRegister}
          onClose={closeRegister}
          width={560}
          title="Register Authorized Target"
          subtitle="Creates a scope record in Pending state. An Admin/CISO must approve it before any assessment runs."
          footer={
            <>
              <Btn onClick={closeRegister}>Cancel</Btn>
              <Btn type="submit" form="register-form" tone="primary" loading={registerMutation.isPending}>
                {registerMutation.isPending ? 'Registering...' : 'Register (Pending)'}
              </Btn>
            </>
          }
        >
          <form id="register-form" onSubmit={handleSubmit(onRegister)}>
            {registerMutation.isError && <Banner tone="red">{(registerMutation.error as any)?.response?.data?.detail || 'Failed to register target'}</Banner>}
            <Field label="Target scope" error={errors.target?.message} required>
              <input {...register('target')} placeholder="example.com, *.example.com or 10.0.0.0/24" autoComplete="off" />
            </Field>
            <Field label="Engagement name" error={errors.engagement_name?.message} required>
              <input {...register('engagement_name')} placeholder="Q3 pentest — Acme Corp" autoComplete="off" />
            </Field>
            <Field label="Display name (optional)">
              <input {...register('name')} placeholder="Acme public web" autoComplete="off" />
            </Field>
            <Field label="Asset owner (optional)">
              <input {...register('asset_owner')} placeholder="Team or person responsible for the asset" autoComplete="off" />
            </Field>
            <Field label="Environment">
              <select {...register('environment')} defaultValue="">
                <option value="">Unspecified</option>
                {(vocab?.environments ?? []).map((e) => <option key={e} value={e}>{e}</option>)}
              </select>
            </Field>
            <Field label="Permitted assessment categories">
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {(vocab?.assessment_categories ?? []).map((c) => (
                  <label key={c} style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 12.5, cursor: 'pointer' }}>
                    <input type="checkbox" checked={selectedCats.includes(c)} onChange={() => toggleCat(c)} style={{ width: 14, height: 14, accentColor: 'var(--accent)' }} />
                    {c}
                  </label>
                ))}
              </div>
              <span className="tz-muted" style={{ fontSize: 11.5 }}>Leave empty to permit all categories.</span>
            </Field>
            <Field label="Authorization reference (optional)">
              <input {...register('authorization_reference')} placeholder="SOW/contract/ticket id" autoComplete="off" />
            </Field>
            <Field label="Approved testing scope (optional, free text)">
              <textarea {...register('approved_scope')} rows={2} placeholder="e.g. production web tier only; no DoS; business hours" />
            </Field>
            <label className="adm-inline-switch" style={{ cursor: 'pointer' }}>
              <div>
                <strong>Ownership verified</strong>
                <span>Asset ownership has been independently verified</span>
              </div>
              <input type="checkbox" {...register('ownership_verified')} style={{ width: 16, height: 16, accentColor: 'var(--accent)' }} />
            </label>
            <Field label="Ownership evidence reference (optional)">
              <input {...register('ownership_reference')} placeholder="DNS TXT token, signed authorization, etc." autoComplete="off" />
            </Field>
            <Field label="Notes (optional)">
              <textarea {...register('notes')} rows={2} placeholder="Scope details, contact..." />
            </Field>
          </form>
        </Drawer>
      )}

      <Drawer open={Boolean(auditTarget)} onClose={() => setAuditTarget(null)} width={480} title="Authorization history" subtitle={auditTarget?.target}>
        {auditQuery.isLoading ? (
          <LoadingBlock rows={4} />
        ) : (auditQuery.data ?? []).length === 0 ? (
          <EmptyBlock icon={History} title="No history" text="No governance events recorded for this target yet." />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {(auditQuery.data ?? []).map((e) => (
              <div key={e.id} className="adm-panel" style={{ padding: 10 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                  <strong style={{ textTransform: 'capitalize' }}>{e.event}</strong>
                  <span className="tz-time"><Rel value={e.at} /></span>
                </div>
                <div className="tz-muted" style={{ fontSize: 12 }}>by {e.actor}</div>
                {e.detail && Object.keys(e.detail).length > 0 && (
                  <pre className="tz-mono" style={{ fontSize: 11, marginTop: 6, whiteSpace: 'pre-wrap' }}>{JSON.stringify(e.detail, null, 2)}</pre>
                )}
              </div>
            ))}
          </div>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(revoke.pending)}
        title="Revoke authorization"
        confirmLabel="Revoke"
        busy={revokeMutation.isPending}
        onCancel={revoke.clear}
        onConfirm={() => { if (revoke.pending) revokeMutation.mutate(revoke.pending.target_id, { onSettled: revoke.clear }); }}
      >
        Revoke authorization for <b>{revoke.pending?.target}</b>? All assessment against it will be blocked.
      </ConfirmDialog>

      <ConfirmDialog
        open={Boolean(reject.pending)}
        title="Reject target scope"
        confirmLabel="Reject"
        busy={rejectMutation.isPending}
        onCancel={reject.clear}
        onConfirm={() => { if (reject.pending) rejectMutation.mutate({ targetId: reject.pending.target_id, reason: rejectReason }, { onSettled: reject.clear }); }}
      >
        <p>Reject <b>{reject.pending?.target}</b>? It will not authorize any assessment.</p>
        <Field label="Reason (optional)">
          <input value={rejectReason} onChange={(e) => setRejectReason(e.target.value)} placeholder="Why is this scope rejected?" autoComplete="off" />
        </Field>
      </ConfirmDialog>
    </div>
  );
}
