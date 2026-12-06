'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Share2, UserPlus, Users } from 'lucide-react';
import { workspacesApi, type SharedItem } from '@/lib/api/workspaces';
import { usersApi } from '@/lib/api/users';
import { useUIStore } from '@/lib/store/uiStore';
import { useAuthStore } from '@/lib/store/authStore';
import { errorText, isPlatformAdmin } from '@/lib/admin/areaLogic';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Btn, ConfirmDialog, ErrorBlock, Field, LoadingBlock, Rel, Tag } from '@/components/admin/AdminKit';

const ROLES = ['viewer', 'member', 'admin', 'owner'];
const ITEM_TYPES = ['scan', 'finding', 'binary_analysis'];

export function WorkspaceMembers({ workspaceId }: { workspaceId: string }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const me = useAuthStore((s) => s.user);
  const [userId, setUserId] = useState('');
  const [role, setRole] = useState('member');
  const [confirm, setConfirm] = useState(false);

  const members = useQuery({
    queryKey: ['workspaces', workspaceId, 'members'],
    queryFn: () => workspacesApi.getMembers(workspaceId),
    retry: false,
  });
  // Suggestions only; the user list needs users:read, so most members type the ID.
  const users = useQuery({ queryKey: ['users'], queryFn: () => usersApi.list(), enabled: isPlatformAdmin(me), retry: false });

  const myRole = members.data?.find((m) => m.user_id === me?.user_id)?.role;
  const canManage = isPlatformAdmin(me) || myRole === 'owner' || myRole === 'admin';
  const canTouchOwner = isPlatformAdmin(me) || myRole === 'owner';
  const existing = members.data?.find((m) => m.user_id === userId.trim());

  const invite = useMutation({
    mutationFn: () => workspacesApi.invite(workspaceId, { user_id: userId.trim(), role }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['workspaces', workspaceId, 'members'] });
      addToast(existing ? 'Member role updated' : 'Member added', 'success');
      setUserId('');
      setConfirm(false);
    },
    onError: (e) => {
      addToast(errorText(e, 'Could not add the member'), 'error');
      setConfirm(false);
    },
  });

  if (members.isLoading) return <LoadingBlock cells={0} rows={3} cols={3} />;
  if (members.isError) return <ErrorBlock title="Could not load members" error={errorText(members.error)} onRetry={() => members.refetch()} />;

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      {members.data?.length ? (
        <div className="adm-tablewrap">
          <table className="tz-table" style={{ ['--min-w' as string]: '420px' }}>
            <thead><tr><th>User</th><th>Role</th><th>Joined</th></tr></thead>
            <tbody>
              {members.data.map((m) => (
                <tr key={m.user_id} className="tz-row" onClick={() => { setUserId(m.user_id); setRole(m.role); }}>
                  <td>
                    <span className="tz-cell-title">{m.username || m.user_id}</span>
                    <span className="tz-cell-sub tz-mono">{m.user_id}</span>
                  </td>
                  <td><Tag tone={m.role === 'owner' ? 'accent' : undefined}>{m.role}</Tag></td>
                  <td><Rel value={m.joined_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyBlock icon={Users} title="No members listed" text="This workspace has no membership rows." />
      )}

      {canManage ? (
        <form onSubmit={(e) => { e.preventDefault(); if (userId.trim()) setConfirm(true); }}>
          <Field label="User ID" hint="Add a member, or pick a row above to change their role." required>
            <input list="ws-user-ids" value={userId} onChange={(e) => setUserId(e.target.value)} autoComplete="off" spellCheck={false} />
          </Field>
          <datalist id="ws-user-ids">
            {users.data?.map((u) => <option key={u.user_id} value={u.user_id}>{u.username}</option>)}
          </datalist>
          <Field label="Role" hint={canTouchOwner ? 'Owners manage the owner role. Deleting a workspace also needs the scans:delete permission.': 'Only an owner or platform admin can grant or change the owner role.'}>
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              {ROLES.map((r) => <option key={r} value={r} disabled={r === 'owner' && !canTouchOwner}>{r}</option>)}
            </select>
          </Field>
          <Btn type="submit" tone="primary" icon={UserPlus} disabled={!userId.trim()}>
            {existing ? 'Change role' : 'Add member'}
          </Btn>
        </form>
      ) : (
        <p className="tz-muted" style={{ fontSize: 12.5 }}>Only a workspace owner or admin can add members or change roles.</p>
      )}

      <ConfirmDialog
        open={confirm}
        tone="primary"
        title={existing ? 'Change member role' : 'Add member'}
        confirmLabel={existing ? 'Change role' : 'Add member'}
        busy={invite.isPending}
        onCancel={() => setConfirm(false)}
        onConfirm={() => invite.mutate()}
      >
        Give <b>{userId.trim()}</b> the <b>{role}</b> role in this workspace?
        {existing ? ` Their current role is ${existing.role}.` : ' They will see the workspace data that role allows.'}
      </ConfirmDialog>
    </div>
  );
}

/** Shared items addressed to the caller or to everyone; optionally limited to one workspace, with a share form. */
export function SharedItems({ workspaceId }: { workspaceId?: string }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [type, setType] = useState('scan');
  const [reference, setReference] = useState('');
  const [withUser, setWithUser] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [withdraw, setWithdraw] = useState<SharedItem | null>(null);

  const items = useQuery({
    queryKey: ['workspaces', 'shared-items', workspaceId ?? 'all'],
    queryFn: () => workspacesApi.getSharedItems(workspaceId),
    retry: false,
  });

  const unshare = useMutation({
    mutationFn: (itemId: string) => workspacesApi.unshareItem(itemId),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['workspaces', 'shared-items'] });
      addToast(res.message || 'Share withdrawn', 'success');
      setWithdraw(null);
    },
    onError: (e) => {
      addToast(errorText(e, 'Could not withdraw the share'), 'error');
      setWithdraw(null);
    },
  });

  const share = useMutation({
    mutationFn: () =>
      workspacesApi.shareItem({
        item_type: type,
        item_reference: reference.trim(),
        workspace_id: workspaceId,
        shared_with_user_id: withUser.trim() || undefined,
      }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['workspaces', 'shared-items'] });
      addToast(res.message || 'Item shared', 'success');
      setReference('');
      setConfirm(false);
    },
    onError: (e) => {
      addToast(errorText(e, 'Could not share the item'), 'error');
      setConfirm(false);
    },
  });

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      {items.isLoading ? (
        <LoadingBlock cells={0} rows={3} cols={3} />
      ) : items.isError ? (
        <ErrorBlock title="Could not load shared items" error={errorText(items.error)} onRetry={() => items.refetch()} />
      ) : items.data?.length ? (
        <div className="adm-tablewrap">
          <table className="tz-table" style={{ ['--min-w' as string]: '440px' }}>
            <thead><tr><th>Type</th><th>Reference</th><th>Shared by</th><th>When</th><th aria-label="Actions" /></tr></thead>
            <tbody>
              {items.data.map((i) => (
                <tr key={i.item_id}>
                  <td><Tag>{i.item_type}</Tag></td>
                  <td className="tz-mono" style={{ overflowWrap: 'anywhere' }}>{i.item_reference}</td>
                  <td className="tz-mono">{i.shared_by}</td>
                  <td><Rel value={i.shared_at} /></td>
                  <td>{i.can_revoke && <Btn type="button" onClick={() => setWithdraw(i)}>Withdraw</Btn>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyBlock icon={Share2} title="Nothing shared with you" text="Items shared with you or with everyone, and items you shared, appear here." />
      )}

      {workspaceId && (
        <form onSubmit={(e) => { e.preventDefault(); if (reference.trim()) setConfirm(true); }}>
          <Field label="Item type">
            <select value={type} onChange={(e) => setType(e.target.value)}>
              {ITEM_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </Field>
          <Field label="Item ID" required hint="The ID of the scan, finding or analysis. The server records the reference as typed.">
            <input value={reference} onChange={(e) => setReference(e.target.value)} autoComplete="off" spellCheck={false} />
          </Field>
          <Field label="Share with user ID" hint="Leave blank to share with every member of this workspace. Sharing needs the owner or admin role.">
            <input value={withUser} onChange={(e) => setWithUser(e.target.value)} autoComplete="off" spellCheck={false} />
          </Field>
          <Btn type="submit" tone="primary" icon={Share2} disabled={!reference.trim()}>Share item</Btn>
        </form>
      )}

      <ConfirmDialog
        open={confirm}
        tone="primary"
        title="Share item"
        confirmLabel="Share"
        busy={share.isPending}
        onCancel={() => setConfirm(false)}
        onConfirm={() => share.mutate()}
      >
        Share {type} <b>{reference.trim()}</b> with {withUser.trim() ? <b>{withUser.trim()}</b> : <b>all members of this workspace</b>}?
        You can withdraw the share afterwards.
      </ConfirmDialog>

      <ConfirmDialog
        open={withdraw !== null}
        title="Withdraw share"
        confirmLabel="Withdraw"
        busy={unshare.isPending}
        onCancel={() => setWithdraw(null)}
        onConfirm={() => withdraw && unshare.mutate(withdraw.item_id)}
      >
        Stop sharing {withdraw?.item_type} <b>{withdraw?.item_reference}</b>?
      </ConfirmDialog>
    </div>
  );
}
