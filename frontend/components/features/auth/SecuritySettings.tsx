'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Banner, Btn, ErrorBlock, LoadingBlock, SettingGroup, SettingRow, Switch, SecretReveal } from '@/components/admin/AdminKit';
import { MfaEnrollment, mfaApi, scimApi } from '@/lib/api/auth';
import { useAuthStore } from '@/lib/store/authStore';

const message = (err: unknown) => (err as { message?: string } | null)?.message || 'Request failed';

/** Self-service two-step sign-in (local accounts). */
function MfaSection() {
  const queryClient = useQueryClient();
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const status = useQuery({ queryKey: ['mfa-status'], queryFn: () => mfaApi.status() });

  const action = useMutation({
    mutationFn: async (kind: 'setup' | 'enable' | 'disable' | 'codes') => {
      if (kind === 'setup') setEnrollment(await mfaApi.setup(password));
      if (kind === 'enable') {
        setRecoveryCodes((await mfaApi.enable(code.trim())).recovery_codes);
        setEnrollment(null);
      }
      if (kind === 'disable') await mfaApi.disable(password, code.trim());
      if (kind === 'codes') setRecoveryCodes((await mfaApi.newRecoveryCodes(code.trim())).recovery_codes);
      if (kind !== 'setup') setPassword('');
      setCode('');
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['mfa-status'] }),
  });

  if (status.isLoading) return <LoadingBlock cells={0} rows={3} cols={2} />;
  if (status.isError || !status.data) {
    return <ErrorBlock title="Could not load two-step sign-in" error={message(status.error)} onRetry={() => status.refetch()} />;
  }
  const { enabled, required, recovery_codes_remaining } = status.data;

  return (
    <SettingGroup
      title="Two-step sign-in"
      description="A code from an authenticator app in addition to your password. Applies to password sign-in; SSO accounts use the identity provider's MFA."
    >
      {action.isError && <Banner tone="red">{message(action.error)}</Banner>}
      {recoveryCodes && (
        <SecretReveal
          title="Recovery codes"
          note="Each works once. They are not shown again."
          lines={recoveryCodes}
          onDismiss={() => setRecoveryCodes(null)}
        />
      )}
      <SettingRow
        label={enabled ? 'Enabled' : 'Not enabled'}
        help={
          enabled
            ? `${recovery_codes_remaining} recovery codes left.${required ? ' Required for your role.' : ''}`
            : required
              ? 'Required for your role: you will be asked to set it up at your next sign-in.'
              : 'Optional for your role.'
        }
      >
        <input type="password" aria-label="Current password" placeholder="Current password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        {!enabled && !enrollment && (
          <Btn tone="primary" disabled={!password} loading={action.isPending} onClick={() => action.mutate('setup')}>Set up</Btn>
        )}
      </SettingRow>
      {enrollment && (
        <SettingRow
          label="Add to your authenticator"
          help={
            <span style={{ wordBreak: 'break-all' }}>
              Setup key: <code style={{ userSelect: 'all' }}>{enrollment.secret}</code> · <a href={enrollment.otpauth_uri}>Open in app</a>
            </span>
          }
        >
          <input aria-label="Authenticator code" placeholder="6-digit code" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          <Btn tone="primary" disabled={code.trim().length < 6} loading={action.isPending} onClick={() => action.mutate('enable')}>Enable</Btn>
        </SettingRow>
      )}
      {enabled && (
        <SettingRow label="Manage" help="Enter a current code. Turning it off also needs your password.">
          <input aria-label="Authenticator code" placeholder="Code" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          <Btn disabled={code.trim().length < 6} loading={action.isPending} onClick={() => action.mutate('codes')}>New recovery codes</Btn>
          {!required && (
            <Btn tone="danger" disabled={!password || code.trim().length < 6} loading={action.isPending} onClick={() => action.mutate('disable')}>Turn off</Btn>
          )}
        </SettingRow>
      )}
    </SettingGroup>
  );
}

/** Administrators: which roles must use two-step sign-in, and SCIM provisioning tokens. */
function IdentityAdminSection() {
  const queryClient = useQueryClient();
  const [name, setName] = useState('');
  const [newToken, setNewToken] = useState<string | null>(null);
  const policy = useQuery({ queryKey: ['mfa-policy'], queryFn: () => mfaApi.policy() });
  const tokens = useQuery({ queryKey: ['scim-tokens'], queryFn: () => scimApi.tokens() });

  const savePolicy = useMutation({
    mutationFn: (roles: string[]) => mfaApi.setPolicy(roles),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['mfa-policy'] }),
  });
  const create = useMutation({
    mutationFn: async () => {
      setNewToken((await scimApi.createToken(name.trim())).token);
      setName('');
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['scim-tokens'] }),
  });
  const revoke = useMutation({
    mutationFn: (tokenId: string) => scimApi.revokeToken(tokenId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['scim-tokens'] }),
  });

  const failure = savePolicy.error || create.error || revoke.error || policy.error || tokens.error;
  const required = policy.data?.required_roles ?? [];

  return (
    <>
      {failure ? <Banner tone="red">{message(failure)}</Banner> : null}
      <SettingGroup title="Required two-step sign-in" description="Users with a selected role must set it up at their next password sign-in.">
        {(policy.data?.available_roles ?? []).map((role) => (
          <SettingRow key={role} label={role}>
            <Switch
              label={`Require two-step sign-in for ${role}`}
              checked={required.includes(role)}
              disabled={savePolicy.isPending}
              onChange={(on) => savePolicy.mutate(on ? [...required, role] : required.filter((r) => r !== role))}
            />
          </SettingRow>
        ))}
      </SettingGroup>
      <SettingGroup
        title="SCIM provisioning"
        description={`Token for your identity provider. Base URL: this API's address followed by ${tokens.data?.base_path ?? '/api/v1/scim/v2'}. Groups map to roles through the identity group mappings.`}
      >
        {newToken && (
          <SecretReveal title="New SCIM token" secret={newToken} note="Copy it now; it is not shown again." onDismiss={() => setNewToken(null)} />
        )}
        <SettingRow label="New token" help="Give it a name that identifies the identity provider.">
          <input aria-label="Token name" placeholder="e.g. Okta" value={name} onChange={(e) => setName(e.target.value)} />
          <Btn tone="primary" disabled={!name.trim()} loading={create.isPending} onClick={() => create.mutate()}>Create</Btn>
        </SettingRow>
        {(tokens.data?.tokens ?? []).map((token) => (
          <SettingRow
            key={token.token_id}
            label={token.name}
            help={token.revoked_at ? 'Revoked' : token.last_used_at ? `Last used ${new Date(token.last_used_at * 1000).toLocaleString()}` : 'Never used'}
          >
            {!token.revoked_at && (
              <Btn tone="danger" loading={revoke.isPending} onClick={() => revoke.mutate(token.token_id)}>Revoke</Btn>
            )}
          </SettingRow>
        ))}
      </SettingGroup>
    </>
  );
}

export function SecuritySettings() {
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin');
  return (
    <>
      <MfaSection />
      {isAdmin && <IdentityAdminSection />}
    </>
  );
}
