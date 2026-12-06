'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { workspacesApi, Workspace, WorkspaceCreate, WORKSPACE_PURPOSE_GROUPS, workspacePurposeLabel, workspacePurposeHint } from '@/lib/api/workspaces';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Users, Plus, Eye, Layers, Trash2 } from 'lucide-react';
import { formatDate } from '@/lib/utils/formatters';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { useUIStore } from '@/lib/store/uiStore';
import {
  Avatar, Btn, Cell, ConfirmDialog, Drawer, ErrorBlock, Field, FilterChips, LoadingBlock, Panel, Rel, RowMenu, SearchBox, Strip, TableFoot,
} from '@/components/admin/AdminKit';
import { SharedItems, WorkspaceMembers } from '@/components/features/workspaces/WorkspaceCollab';
import { errorText } from '@/lib/admin/areaLogic';

type DetailTab = 'details' | 'members' | 'shared';

const workspaceSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  description: z.string().optional(),
  purpose: z.string().optional(),
});

type WorkspaceForm = z.infer<typeof workspaceSchema>;

export default function WorkspacesPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [selectedWorkspace, setSelectedWorkspace] = useState<Workspace | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Workspace | null>(null);
  const [query, setQuery] = useState('');
  const [tab, setTab] = useState<DetailTab>('details');
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);

  const { data: workspacesData, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['workspaces'],
    queryFn: () => workspacesApi.list(),
  });

  const workspaces = workspacesData?.workspaces || [];

  const createMutation = useMutation({
    mutationFn: (data: WorkspaceCreate) => workspacesApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['workspaces'] });
      setShowCreateModal(false);
      reset();
    },
    onError: (err) => addToast(errorText(err, 'Could not create workspace'), 'error'),
  });

  const deleteMutation = useMutation({
    mutationFn: (workspaceId: string) => workspacesApi.remove(workspaceId),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['workspaces'] });
      addToast(res.message || 'Workspace deleted', 'success');
      setDeleteTarget(null);
      if (selectedWorkspace?.workspace_id === res.workspace_id) setSelectedWorkspace(null);
    },
    onError: (err) => {
      addToast(errorText(err, 'Could not delete workspace'), 'error');
      setDeleteTarget(null);
    },
  });

  const {
    register,
    handleSubmit,
    watch,
    formState: { errors },
    reset,
  } = useForm<WorkspaceForm>({
    resolver: zodResolver(workspaceSchema),
    defaultValues: {
      name: '',
      description: '',
      purpose: '',
    },
  });

  const onSubmit = (data: WorkspaceForm) => {
    createMutation.mutate({ ...data, purpose: data.purpose || undefined });
  };

  const closeDrawer = () => {
    setShowCreateModal(false);
    reset();
  };

  const stats = useMemo(() => {
    const times = workspaces.map((w) => w.created_at).filter(Boolean);
    return {
      newest: times.length ? Math.max(...times) : 0,
      oldest: times.length ? Math.min(...times) : 0,
      described: workspaces.filter((w) => w.description).length,
    };
  }, [workspaces]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? workspaces.filter((w) => w.name.toLowerCase().includes(q) || (w.description || '').toLowerCase().includes(q)) : workspaces;
  }, [workspaces, query]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Workspaces']}
        title="Workspaces"
        icon={Users}
        subtitle="Manage workspaces and team collaboration"
        actions={
          <Btn
            tone="primary"
            icon={Plus}
            onClick={() => {
              reset();
              setShowCreateModal(true);
            }}
          >
            Create Workspace
          </Btn>
        }
      />

      {isLoading ? (
        <LoadingBlock cells={4} rows={5} cols={4} />
      ) : isError ? (
        <ErrorBlock title="Could not load workspaces" error={errorText(error)} onRetry={() => refetch()} />
      ) : workspaces.length === 0 ? (
        <div className="adm-panel">
          <EmptyBlock icon={Layers} title="No workspaces yet" text="Workspaces group scans, findings and people for a team or engagement.">
            <Btn tone="primary" icon={Plus} onClick={() => setShowCreateModal(true)}>
              Create Workspace
            </Btn>
          </EmptyBlock>
        </div>
      ) : (
        <>
          <Strip>
            <Cell label="Workspaces">{workspaces.length}</Cell>
            <Cell label="With description" sub={`${workspaces.length - stats.described} without`}>{stats.described}</Cell>
            <Cell label="Newest"><Rel value={stats.newest} /></Cell>
            <Cell label="Oldest"><Rel value={stats.oldest} /></Cell>
          </Strip>

          <div className="adm-panel">
            <div className="tz-toolbar">
              <SearchBox value={query} onChange={setQuery} placeholder="Search workspaces" />
            </div>
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '640px' }}>
                <thead>
                  <tr>
                    <th>Workspace</th>
                    <th>Purpose</th>
                    <th>Description</th>
                    <th>Created</th>
                    <th className="tz-col-act" aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((workspace) => (
                    <tr key={workspace.workspace_id} className="tz-row" onClick={() => setSelectedWorkspace(workspace)}>
                      <td>
                        <div className="adm-ident">
                          <Avatar name={workspace.name} square />
                          <div>
                            <span className="tz-cell-title" style={{ maxWidth: 300 }} title={workspace.name}>{workspace.name}</span>
                            <span className="tz-cell-sub tz-mono" title={workspace.workspace_id}>{workspace.workspace_id}</span>
                          </div>
                        </div>
                      </td>
                      <td>
                        {workspacePurposeLabel(workspace.purpose) || <span className="tz-muted">Not set</span>}
                      </td>
                      <td>
                        <span className="adm-cell-trunc" style={{ ['--mw' as string]: '420px' }} title={workspace.description || ''}>
                          {workspace.description || <span className="tz-muted">No description</span>}
                        </span>
                      </td>
                      <td><Rel value={workspace.created_at} /></td>
                      <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
                        <RowMenu
                          label={`Actions for ${workspace.name}`}
                          items={[
                            { label: 'View details', icon: Eye, onClick: () => setSelectedWorkspace(workspace) },
                            { label: 'Delete workspace', icon: Trash2, tone: 'danger', onClick: () => setDeleteTarget(workspace) },
                          ]}
                        />
                      </td>
                    </tr>
                  ))}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <EmptyBlock icon={Layers} title="No matching workspaces" text="Adjust the search." />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <TableFoot shown={filtered.length} total={workspaces.length} noun="workspaces" />
          </div>
        </>
      )}

      <Panel title="Shared with you" sub="Items shared with you or with everyone, across your workspaces.">
        <SharedItems />
      </Panel>

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title="Create Workspace"
        subtitle="A shared space for a team or engagement."
        footer={
          <>
            <Btn onClick={closeDrawer}>Cancel</Btn>
            <Btn type="submit" form="workspace-form" tone="primary" loading={createMutation.isPending}>
              {createMutation.isPending ? 'Creating...' : 'Create'}
            </Btn>
          </>
        }
      >
        <form id="workspace-form" onSubmit={handleSubmit(onSubmit)}>
          <Field label="Name" error={errors.name?.message} required>
            <input {...register('name')} placeholder="Workspace Name" autoComplete="off" />
          </Field>
          <Field label="Purpose" hint="What this workspace is for. Optional, but makes it easier to tell workspaces apart later.">
            <select {...register('purpose')} defaultValue="">
              <option value="">Not set</option>
              {WORKSPACE_PURPOSE_GROUPS.map((g) => (
                <optgroup key={g.group} label={g.group}>
                  {g.options.map((o) => (
                    <option key={o.value} value={o.value}>{o.label}</option>
                  ))}
                </optgroup>
              ))}
            </select>
          </Field>
          {workspacePurposeHint(watch('purpose')) && (
            <p className="tz-muted" style={{ marginTop: -8, marginBottom: 12, fontSize: 12 }}>
              How you&apos;d start this: {workspacePurposeHint(watch('purpose'))}
            </p>
          )}
          <Field label="Description" hint="Optional. Shown in the workspace list.">
            <textarea {...register('description')} placeholder="Workspace description" rows={3} />
          </Field>
        </form>
      </Drawer>

      <Drawer
        open={Boolean(selectedWorkspace)}
        onClose={() => setSelectedWorkspace(null)}
        title={selectedWorkspace?.name || 'Workspace'}
        subtitle={selectedWorkspace?.workspace_id}
        width={620}
        footer={
          <>
            <Btn tone="danger" icon={Trash2} onClick={() => selectedWorkspace && setDeleteTarget(selectedWorkspace)}>
              Delete
            </Btn>
            <Btn onClick={() => setSelectedWorkspace(null)}>Close</Btn>
          </>
        }
      >
        {selectedWorkspace && (
          <div style={{ marginBottom: 16 }}>
            <FilterChips<DetailTab>
              label="Workspace section"
              value={tab}
              onChange={setTab}
              options={[
                { key: 'details', label: 'Details' },
                { key: 'members', label: 'Members' },
                { key: 'shared', label: 'Shared items' },
              ]}
            />
          </div>
        )}
        {selectedWorkspace && tab === 'members' && <WorkspaceMembers key={selectedWorkspace.workspace_id} workspaceId={selectedWorkspace.workspace_id} />}
        {selectedWorkspace && tab === 'shared' && <SharedItems key={selectedWorkspace.workspace_id} workspaceId={selectedWorkspace.workspace_id} />}
        {selectedWorkspace && tab === 'details' && (
          <dl className="tz-kv" style={{ gridTemplateColumns: '120px minmax(0, 1fr)' }}>
            <dt>Name</dt>
            <dd>{selectedWorkspace.name}</dd>
            <dt>Purpose</dt>
            <dd>
              {workspacePurposeLabel(selectedWorkspace.purpose) || <span className="tz-muted">Not set</span>}
              {workspacePurposeHint(selectedWorkspace.purpose) && (
                <div className="tz-muted" style={{ fontSize: 12, marginTop: 2 }}>{workspacePurposeHint(selectedWorkspace.purpose)}</div>
              )}
            </dd>
            <dt>Description</dt>
            <dd>{selectedWorkspace.description || <span className="tz-muted">No description</span>}</dd>
            <dt>Workspace ID</dt>
            <dd className="tz-mono">{selectedWorkspace.workspace_id}</dd>
            <dt>Created</dt>
            <dd>{formatDate(selectedWorkspace.created_at * 1000)}</dd>
          </dl>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={`Delete workspace "${deleteTarget?.name ?? ''}"?`}
        confirmLabel={deleteMutation.isPending ? 'Deleting…' : 'Delete workspace'}
        tone="danger"
        busy={deleteMutation.isPending}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.workspace_id)}
      >
        <p>
          This removes the workspace and its membership. Scans, findings and other data are never deleted — if this
          workspace owns any Intelligence Core data sources, that ownership is released so another workspace can pick
          them up.
        </p>
        <p className="tz-muted" style={{ marginTop: 8 }}>
          Deleting needs the scans:delete permission (platform admins by default) as well as being the workspace owner or a platform admin. It cannot be undone.
        </p>
      </ConfirmDialog>
    </div>
  );
}
