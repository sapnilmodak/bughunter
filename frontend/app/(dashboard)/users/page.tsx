'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { usersApi, User, UserCreate } from '@/lib/api/users';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Users, Plus, Trash2, Edit, Eye, UserPlus, ShieldCheck } from 'lucide-react';
import { RecordDrawer, when } from '@/components/features/records/RecordDrawer';
import { errorText } from '@/lib/admin/areaLogic';
import { useUIStore } from '@/lib/store/uiStore';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import {
  Avatar, Btn, Cell, ConfirmDialog, Dot, Drawer, ErrorBlock, Field, FilterChips, LoadingBlock, Rel, RowMenu,
  SearchBox, Strip, SwitchRow, TableFoot, Tag, usePending,
} from '@/components/admin/AdminKit';

// Mirrors siorf/api/auth/rbac.py Role; any other role string grants no permissions.
const ROLES = ['viewer', 'auditor', 'operator', 'admin'] as const;

const userSchema = z.object({
  user_id: z.string().trim().min(1, 'User ID is required'),
  username: z.string().min(1, 'Username is required'),
  role: z.enum(ROLES),
  active: z.boolean().default(true),
});

type UserForm = z.infer<typeof userSchema>;

const ROLE_TONE: Record<string, 'red' | 'blue' | 'accent' | undefined> = { admin: 'accent', operator: 'blue' };
type RoleFilter = 'all' | (typeof ROLES)[number];

export default function UsersPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [query, setQuery] = useState('');
  const [roleFilter, setRoleFilter] = useState<RoleFilter>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'inactive'>('all');
  const del = usePending<User>();
  const queryClient = useQueryClient();
  const [viewing, setViewing] = useState<string | null>(null);
  const addToast = useUIStore((s) => s.addToast);

  const { data: users, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['users'],
    queryFn: () => usersApi.list(),
  });

  const createMutation = useMutation({
    mutationFn: (data: UserCreate) => usersApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
      closeDrawer();
      addToast('User created', 'success');
    },
    onError: (e) => addToast(errorText(e, 'Could not create the user'), 'error'),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<UserCreate> }) =>
      usersApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
      closeDrawer();
      addToast('User updated', 'success');
    },
    onError: (e) => addToast(errorText(e, 'Could not update the user'), 'error'),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => usersApi.delete(id),
    onError: (e) => addToast(errorText(e, 'Could not delete the user'), 'error'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
    },
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    watch,
    setValue,
    reset,
  } = useForm<z.input<typeof userSchema>, unknown, UserForm>({
    resolver: zodResolver(userSchema),
    defaultValues: {
      user_id: '',
      username: '',
      role: 'viewer',
      active: true,
    },
  });

  const onSubmit = (data: UserForm) => {
    if (editingUser) {
      const { user_id: _fixed, ...changes } = data;
      updateMutation.mutate({ id: editingUser.user_id, data: changes });
    } else {
      createMutation.mutate(data);
    }
  };

  function closeDrawer() {
    setShowCreateModal(false);
    setEditingUser(null);
    reset();
  }

  const startEdit = (user: User) => {
    setEditingUser(user);
    setValue('user_id', user.user_id);
    setValue('username', user.username);
    setValue('role', user.role as any);
    setValue('active', user.active);
    setShowCreateModal(true);
  };

  const rows = users ?? [];
  const counts = useMemo(
    () => ({
      total: rows.length,
      active: rows.filter((u) => u.active).length,
      admins: rows.filter((u) => u.role === 'admin').length,
      byRole: (r: string) => rows.filter((u) => u.role === r).length,
    }),
    [rows],
  );
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter(
      (u) =>
        (roleFilter === 'all' || u.role === roleFilter) &&
        (statusFilter === 'all' || (statusFilter === 'active') === Boolean(u.active)) &&
        (!q || u.username.toLowerCase().includes(q) || u.user_id.toLowerCase().includes(q)),
    );
  }, [rows, query, roleFilter, statusFilter]);

  const active = watch('active');

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Users']}
        title="Users"
        icon={Users}
        subtitle={`User Management · ${users?.length || 0} users`}
        actions={
          <Btn tone="primary" icon={Plus} onClick={() => setShowCreateModal(true)}>
            Add User
          </Btn>
        }
      />

      {isLoading ? (
        <LoadingBlock cells={4} rows={6} cols={5} />
      ) : isError ? (
        <ErrorBlock title="Could not load users" error={errorText(error)} onRetry={() => refetch()} />
      ) : rows.length === 0 ? (
        <div className="adm-panel">
          <EmptyBlock icon={Users} title="No users" text="Add users to manage access and permissions.">
            <Btn tone="primary" icon={Plus} onClick={() => setShowCreateModal(true)}>
              Add Your First User
            </Btn>
          </EmptyBlock>
        </div>
      ) : (
        <>
          <Strip>
            <Cell label="Total users">{counts.total}</Cell>
            <Cell label="Active" sub={`${counts.total - counts.active} inactive`}>{counts.active}</Cell>
            <Cell label="Admins" sub="Full platform access">{counts.admins}</Cell>
            <Cell label="Operators" sub={`${counts.byRole('auditor')} auditors, ${counts.byRole('viewer')} viewers`}>
              {counts.byRole('operator')}
            </Cell>
          </Strip>

          <div className="adm-panel">
            <div className="tz-toolbar">
              <SearchBox value={query} onChange={setQuery} placeholder="Search by username or ID" />
              <FilterChips<RoleFilter>
                label="Role"
                value={roleFilter}
                onChange={setRoleFilter}
                options={[
                  { key: 'all', label: 'All roles' },
                  { key: 'admin', label: 'Admin', count: counts.byRole('admin') },
                  { key: 'operator', label: 'Operator', count: counts.byRole('operator') },
                  { key: 'auditor', label: 'Auditor', count: counts.byRole('auditor') },
                  { key: 'viewer', label: 'Viewer', count: counts.byRole('viewer') },
                ]}
              />
              <span className="tz-spacer" />
              <select className="adm-sel" aria-label="Status filter" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as any)}>
                <option value="all">Any status</option>
                <option value="active">Active</option>
                <option value="inactive">Inactive</option>
              </select>
            </div>
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '720px' }}>
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th className="tz-col-act" aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((user) => (
                    <tr key={user.user_id} className="tz-row" onClick={() => setViewing(user.user_id)}>
                      <td>
                        <div className="adm-ident">
                          <Avatar name={user.username} />
                          <div>
                            <span className="tz-cell-title" style={{ maxWidth: 320 }} title={user.username}>{user.username}</span>
                            <span className="tz-cell-sub tz-mono" style={{ maxWidth: 320 }} title={user.user_id}>{user.user_id}</span>
                          </div>
                        </div>
                      </td>
                      <td>
                        <Tag tone={ROLE_TONE[user.role] as any}>
                          {user.role === 'admin' && <ShieldCheck style={{ width: 11, height: 11, marginRight: 4 }} aria-hidden />}
                          {user.role}
                        </Tag>
                      </td>
                      <td>
                        <Dot tone={user.active ? 'green' : 'neutral'}>{user.active ? 'Active' : 'Inactive'}</Dot>
                      </td>
                      <td>
                        <Rel value={user.created_at} never="N/A" />
                      </td>
                      <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
                        <RowMenu
                          label={`Actions for ${user.username}`}
                          items={[
                            { label: 'View details', icon: Eye, onClick: () => setViewing(user.user_id) },
                            { label: 'Edit user', icon: Edit, onClick: () => startEdit(user) },
                            { label: 'Delete user', icon: Trash2, tone: 'danger', onClick: () => del.ask(user) },
                          ]}
                        />
                      </td>
                    </tr>
                  ))}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <EmptyBlock icon={Users} title="No matching users" text="Adjust the search or filters." />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <TableFoot shown={filtered.length} total={rows.length} noun="users" />
          </div>
        </>
      )}

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title={editingUser ? 'Edit User' : 'Add User'}
        subtitle={editingUser ? editingUser.user_id : 'Create an account and assign a role.'}
        footer={
          <>
            <Btn onClick={closeDrawer}>Cancel</Btn>
            <Btn type="submit" form="user-form" tone="primary" icon={editingUser ? Edit : UserPlus} loading={createMutation.isPending || updateMutation.isPending}>
              {editingUser ? 'Update' : 'Create'} User
            </Btn>
          </>
        }
      >
        <form id="user-form" onSubmit={handleSubmit(onSubmit)}>
          <Field label="User ID" error={errors.user_id?.message} hint="Permanent identifier." required>
            <input {...register('user_id')} type="text" readOnly={Boolean(editingUser)} autoComplete="off" spellCheck={false} />
          </Field>
          <Field label="Username" error={errors.username?.message} required>
            <input {...register('username')} type="text" placeholder="username" autoComplete="off" />
          </Field>
          <Field label="Role" error={errors.role?.message} hint="Admins have every permission. Operators run scans. Auditors read, including audit logs. Viewers have limited read access.">
            <select {...register('role')}>
              {ROLES.map((r) => <option key={r} value={r}>{r.charAt(0).toUpperCase() + r.slice(1)}</option>)}
            </select>
          </Field>
          <SwitchRow title="Active" help="Enable this user" checked={Boolean(active)} onChange={(v) => setValue('active', v)} />
        </form>
      </Drawer>

      <RecordDrawer
        id={viewing}
        queryKey="users"
        fetcher={() => usersApi.get(viewing!)}
        title="User"
        onClose={() => setViewing(null)}
        rows={(user) => [
          { label: 'User ID', value: user.user_id, mono: true },
          { label: 'Username', value: user.username },
          { label: 'Role', value: user.role },
          { label: 'Status', value: user.active ? 'Active' : 'Inactive' },
          { label: 'Created', value: user.created_at ? when(user.created_at) : 'Not recorded' },
          { label: 'Updated', value: user.updated_at ? when(user.updated_at) : 'Not recorded' },
        ]}
        actions={(user) => <Btn icon={Edit} onClick={() => { setViewing(null); startEdit(user); }}>Edit</Btn>}
      >
        {(user) => (
          <>
            <div className="tz-label">Metadata</div>
            <pre className="tz-mono" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{JSON.stringify(user.metadata ?? {}, null, 2)}</pre>
          </>
        )}
      </RecordDrawer>

      <ConfirmDialog
        open={Boolean(del.pending)}
        title="Delete user"
        confirmLabel="Delete user"
        busy={deleteMutation.isPending}
        onCancel={del.clear}
        onConfirm={() => {
          if (del.pending) deleteMutation.mutate(del.pending.user_id, { onSettled: del.clear });
        }}
      >
        Delete user <b>{del.pending?.username}</b>? Their access ends immediately. This cannot be undone.
      </ConfirmDialog>
    </div>
  );
}
