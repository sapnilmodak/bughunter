'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { CAMPAIGN_PERMISSIONS as P, campaignsApi } from '@/lib/api/campaigns';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Empty, ErrorBox, usePermissions } from '@/components/features/platform-audit/shared';
import { KeyRound } from 'lucide-react';
import { ConsoleHeader, Panel, Pill } from '@/components/console';
import { Need, STATUS_TONE, btn, btnDanger, errMsg, fmt, inputCls } from './common';

export function IdentityPolicyApp() {
  const perm = usePermissions(); const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const admin = perm.has(P.idpAdmin);
  const { data: caps } = useQuery({ queryKey: ['cg', 'idp-caps'], queryFn: () => campaignsApi.idpCapabilities(), retry: false });
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['cg', 'idp-policy'], queryFn: () => campaignsApi.idpPolicy(), enabled: admin, retry: false });
  const [pol, setPol] = useState({ require_mfa: false, amr: '', acr: '', groups_claim: 'groups', allow_admin_mapping: false });
  useEffect(() => { if (data) setPol({ require_mfa: data.policy.require_mfa, amr: data.policy.mfa_amr.join(' '), acr: data.policy.mfa_acr.join(' '), groups_claim: data.policy.groups_claim, allow_admin_mapping: data.policy.allow_admin_mapping }); }, [data]);
  const [m, setM] = useState({ idp_group: '', platform_role: 'viewer', workspace_id: '', workspace_role: 'analyst' });
  const [rv, setRv] = useState({ user_id: '', reason: '' });
  const inv = () => qc.invalidateQueries({ queryKey: ['cg', 'idp-policy'] });
  const bad = (e: unknown) => toast(errMsg(e), 'error');
  const split = (s: string) => s.split(/[\s,]+/).filter(Boolean);
  const save = useMutation({ mutationFn: () => campaignsApi.setIdpPolicy({ require_mfa: pol.require_mfa, mfa_amr: split(pol.amr), mfa_acr: split(pol.acr), groups_claim: pol.groups_claim, allow_admin_mapping: pol.allow_admin_mapping }), onSuccess: () => { toast('Identity policy saved', 'success'); inv(); }, onError: bad });
  const map = useMutation({ mutationFn: () => campaignsApi.setGroupMap({ idp_group: m.idp_group, platform_role: m.platform_role, workspace_id: m.workspace_id || undefined, workspace_role: m.workspace_id ? m.workspace_role : undefined }), onSuccess: () => { toast('Group mapping saved', 'success'); setM({ ...m, idp_group: '' }); inv(); }, onError: bad });
  const del = useMutation({ mutationFn: (g: string) => campaignsApi.deleteGroupMap(g), onSuccess: () => { toast('Mapping removed', 'success'); inv(); }, onError: bad });
  const revoke = useMutation({ mutationFn: () => campaignsApi.revokeSessions(rv.user_id, rv.reason), onSuccess: (r) => { toast(`Sessions revoked for ${r.user_id} (${r.refresh_tokens_deleted} refresh tokens removed; access tokens rejected on next request)`, 'success'); setRv({ user_id: '', reason: '' }); }, onError: bad });
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Governance', 'Identity policy']}
        title="Identity Integration"
        icon={KeyRound}
        subtitle="Single sign-on uses OpenID Connect or SAML 2.0. This page adds the rules applied at login: MFA must have been performed by your identity provider (the platform checks what the provider asserts), provider groups map to platform and workspace roles, and administrators can revoke a user's sessions immediately."
        pills={<Pill tone={caps?.oidc.configured ? 'live' : 'warn'} dot>{caps?.oidc.configured ? 'OIDC configured' : 'OIDC not configured'}</Pill>}
      />
      <Panel title="Capabilities" subtitle="What this deployment really supports">
        {!caps ? <LoadingSpinner /> : (
          <ul className="space-y-1 text-sm">
            <li><Badge tone={caps.oidc.configured ? STATUS_TONE.passed : STATUS_TONE.stale}>OIDC / SSO</Badge> {caps.oidc.supported ? caps.oidc.note : 'unavailable'}</li>
            <li><Badge tone={caps.saml.configured ? STATUS_TONE.passed : STATUS_TONE.stale}>SAML</Badge> {caps.saml.note}{caps.saml.single_logout ? ' (with single logout)' : ''}. Tested with: {caps.saml.tested_with}.</li>
            <li><Badge tone={STATUS_TONE.passed}>MFA</Badge> {caps.mfa.mode}</li>
            <li><Badge tone={STATUS_TONE.passed}>Group mapping</Badge> <Badge tone={STATUS_TONE.passed}>Session revocation</Badge></li>
          </ul>
        )}
      </Panel>
      {!admin ? <Panel><Need perm={P.idpAdmin} /></Panel> : isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : (
        <>
          <Panel title="Login policy">
            <div className="space-y-2 text-sm">
              <label className="flex items-center gap-2"><input type="checkbox" checked={pol.require_mfa} onChange={(e) => setPol({ ...pol, require_mfa: e.target.checked })} />Require MFA (reject logins whose id_token has no accepted amr/acr)</label>
              <label className="block text-xs text-text-secondary">Accepted amr values (RFC 8176)<input aria-label="Accepted amr values" value={pol.amr} onChange={(e) => setPol({ ...pol, amr: e.target.value })} className={`${inputCls} mt-1 w-full`} /></label>
              <label className="block text-xs text-text-secondary">Accepted acr values (provider specific, optional)<input aria-label="Accepted acr values" value={pol.acr} onChange={(e) => setPol({ ...pol, acr: e.target.value })} className={`${inputCls} mt-1 w-full`} /></label>
              <label className="block text-xs text-text-secondary">Claim that carries the user's groups<input aria-label="Groups claim" value={pol.groups_claim} onChange={(e) => setPol({ ...pol, groups_claim: e.target.value })} className={`${inputCls} mt-1 w-full max-w-xs`} /></label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={pol.allow_admin_mapping} onChange={(e) => setPol({ ...pol, allow_admin_mapping: e.target.checked })} />Allow an IdP group to be mapped to platform admin (off by default; admin should be granted deliberately)</label>
              <button type="button" className={btn} disabled={save.isPending} onClick={() => save.mutate()}>Save policy</button>
              {data.policy.updated_by && <span className="ml-2 text-xs text-text-secondary">last changed by {data.policy.updated_by} {fmt(data.policy.updated_at)}</span>}
            </div>
          </Panel>
          <Panel title="Group to role mapping" subtitle="Applied at each login to accounts created by the IdP. Groups you do not map grant nothing; a local password account that shares a username is never changed. Removing a group at the IdP removes the workspace access it granted at the next login.">
            {!data.group_maps.length ? <Empty>No mappings yet.</Empty> : <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>IdP group</th><th>Platform role</th><th>Workspace</th><th>Changed</th><th /></tr></thead>
              <tbody>{data.group_maps.map((g) => <tr key={g.idp_group}><td className="font-mono text-xs">{g.idp_group}</td><td><Badge>{g.platform_role}</Badge></td><td>{g.workspace_id ? `${g.workspace_id} (${g.workspace_role})` : '-'}</td><td className="text-xs">{g.updated_by} {fmt(g.updated_at)}</td><td><button type="button" className="text-red-300 underline" onClick={() => del.mutate(g.idp_group)}>Remove</button></td></tr>)}</tbody></table>}
            <div className="mt-3 flex flex-wrap items-center gap-2 text-sm"><input aria-label="IdP group" placeholder="IdP group name" value={m.idp_group} onChange={(e) => setM({ ...m, idp_group: e.target.value })} className={`${inputCls} w-64`} />
              <select aria-label="Platform role" value={m.platform_role} onChange={(e) => setM({ ...m, platform_role: e.target.value })} className={inputCls}>{['viewer', 'auditor', 'operator', 'admin'].map((r) => <option key={r}>{r}</option>)}</select>
              <input aria-label="Workspace id" placeholder="workspace id (optional)" value={m.workspace_id} onChange={(e) => setM({ ...m, workspace_id: e.target.value })} className={`${inputCls} w-52`} />
              <select aria-label="Workspace role" value={m.workspace_role} onChange={(e) => setM({ ...m, workspace_role: e.target.value })} className={inputCls}>{['analyst', 'viewer', 'member', 'operator', 'auditor', 'admin', 'owner'].map((r) => <option key={r}>{r}</option>)}</select>
              <button type="button" className={btn} disabled={!m.idp_group || map.isPending} onClick={() => map.mutate()}>Save mapping</button></div>
          </Panel>
          <Panel title="Revoke a user's sessions" tone="red" subtitle="Deletes their refresh tokens and sessions and rejects every access token issued up to now on its next request. They can sign in again afterwards.">
            <div className="flex flex-wrap items-center gap-2 text-sm"><input aria-label="User id" placeholder="user id" value={rv.user_id} onChange={(e) => setRv({ ...rv, user_id: e.target.value })} className={`${inputCls} w-64`} /><input aria-label="Reason" placeholder="reason" value={rv.reason} onChange={(e) => setRv({ ...rv, reason: e.target.value })} className={`${inputCls} w-80`} />
              <button type="button" className={btnDanger} disabled={!rv.user_id || !rv.reason.trim() || revoke.isPending} onClick={() => revoke.mutate()}>Revoke sessions</button></div>
          </Panel>
        </>
      )}
    </div>
  );
}
