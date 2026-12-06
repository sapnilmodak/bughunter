'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, ExternalLink, Ticket } from 'lucide-react';
import { integrationsApi, type JiraCreateIssueResponse } from '@/lib/api/integrations';
import { workspacesApi } from '@/lib/api/workspaces';
import { SeverityChip, Tag } from '@/components/features/scans/TriageKit';
import { Drawer, Field } from '@/app/(dashboard)/_ops/ops';

const ISSUE_TYPES = ['Bug', 'Task', 'Story', 'Vulnerability'];

interface Props {
  scanId: string;
  findingIndex: number;
  finding: Record<string, any>;
}

function errorInfo(err: unknown): { text: string; notConfigured: boolean } {
  const e = err as any;
  const detail = e?.response?.data?.detail ?? e?.detail ?? e?.message;
  const text = typeof detail === 'string' ? detail : 'Could not create the Jira issue.';
  // apiClient rejects with the server message only, so match the backend's 404 text.
  return { text, notConfigured: /integration not found or disabled/i.test(text) };
}

/** Compact, JSON-safe subset of the finding for the Jira ticket body (the backend formats these keys). */
function ticketFinding(f: Record<string, any>): Record<string, unknown> {
  const out: Record<string, unknown> = {
    vulnerability: f.vulnerability || f.type || f.title || 'Security finding',
    endpoint: f.endpoint || 'n/a',
    severity: String(f.severity || 'medium').toLowerCase(),
    confidence: typeof f.confidence === 'number' ? f.confidence : 0,
  };
  if (f.method) out.method = String(f.method);
  if (f.parameter) out.parameter = String(f.parameter);
  if (f.payload) out.payload = String(f.payload).slice(0, 1500);
  if (f.evidence) {
    const ev = typeof f.evidence === 'string' ? f.evidence : JSON.stringify(f.evidence);
    out.evidence = ev.slice(0, 3000);
  }
  return out;
}

export function CreateJiraIssue({ scanId, findingIndex, finding }: Props) {
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [issueType, setIssueType] = useState('Bug');
  const [created, setCreated] = useState<JiraCreateIssueResponse | null>(null);

  // Integrations belong to a workspace; the API refuses requests without one.
  const [pickedWorkspace, setPickedWorkspace] = useState('');
  const workspacesQuery = useQuery({ queryKey: ['workspaces'], queryFn: () => workspacesApi.list(), enabled: open, retry: false });
  const workspaces = workspacesQuery.data?.workspaces ?? [];
  const workspaceId = pickedWorkspace || workspaces[0]?.workspace_id || '';

  const links = useQuery({
    queryKey: ['integration-links', workspaceId, 'jira', scanId, findingIndex],
    queryFn: () => integrationsApi.listLinks(workspaceId, { provider: 'jira' }),
    enabled: open && Boolean(workspaceId),
    retry: false,
  });
  const existing = (links.data ?? []).filter((l) => l.scan_id === scanId && Number(l.finding_index) === findingIndex);

  const mutation = useMutation({
    mutationFn: () =>
      integrationsApi.createJiraIssue(workspaceId, {
        scan_id: scanId,
        finding_index: findingIndex,
        issue_data: { finding: ticketFinding(finding), issue_type: issueType },
      }),
    onSuccess: (res) => {
      setCreated(res);
      queryClient.invalidateQueries({ queryKey: ['integration-links'] });
    },
  });

  const close = () => {
    setOpen(false);
  };
  const openDrawer = () => {
    mutation.reset();
    setCreated(null);
    setOpen(true);
  };
  const err = mutation.isError ? errorInfo(mutation.error) : null;

  return (
    <>
      <button type="button" className="tz-btn" onClick={openDrawer}>
        <Ticket /> Create Jira issue
      </button>
      <Drawer
        open={open}
        onClose={close}
        title="Create Jira issue"
        sub="Files this finding as a ticket in your connected Jira project."
        width={460}
        footer={
          created ? (
            <button type="button" className="tz-btn" data-tone="primary" onClick={close}>
              Done
            </button>
          ) : (
            <>
              <button type="button" className="tz-btn" onClick={close}>
                Cancel
              </button>
              <button type="button" className="tz-btn" data-tone="primary" disabled={mutation.isPending || !workspaceId} onClick={() => mutation.mutate()}>
                <Ticket /> {mutation.isPending ? 'Creating...' : 'Create issue'}
              </button>
            </>
          )
        }
      >
        {created ? (
          <div style={{ display: 'grid', gap: 12 }}>
            <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
              <CheckCircle2 style={{ width: 20, height: 20, color: 'var(--green)', flex: 'none' }} />
              <b style={{ fontSize: 14 }}>Issue {created.issue_key} created</b>
            </div>
            {created.issue_url && (
              <a href={created.issue_url} target="_blank" rel="noopener noreferrer" className="tz-btn" style={{ justifySelf: 'start' }}>
                <ExternalLink /> Open in Jira
              </a>
            )}
            <p className="tz-muted" style={{ margin: 0, fontSize: 12.5 }}>
              The link between this finding and the ticket is recorded, so status changes can sync back.
            </p>
          </div>
        ) : (
          <div style={{ display: 'grid', gap: 16 }}>
            <div className="tz-card" style={{ padding: 12, display: 'grid', gap: 6 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <SeverityChip severity={finding.severity} />
                <b style={{ fontSize: 13.5, minWidth: 0, overflowWrap: 'anywhere' }}>{finding.vulnerability || finding.type || 'Finding'}</b>
              </div>
              {finding.endpoint && <span className="tz-mono tz-muted" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>{finding.endpoint}</span>}
            </div>

            {existing.length > 0 && (
              <div role="status" style={{ fontSize: 12.5, display: 'grid', gap: 6 }}>
                <span className="tz-muted">Already linked to Jira. Creating again opens a second ticket.</span>
                <span className="tz-group" style={{ flexWrap: 'wrap' }}>
                  {existing.map((l) =>
                    l.external_url ? (
                      <a key={l.link_id} href={l.external_url} target="_blank" rel="noopener noreferrer">
                        <Tag tone="accent">{l.external_id}</Tag>
                      </a>
                    ) : (
                      <Tag key={l.link_id} tone="accent">{l.external_id}</Tag>
                    )
                  )}
                </span>
              </div>
            )}

            <Field label="Workspace" hint={workspacesQuery.isSuccess && !workspaces.length ? 'You are not a member of any workspace, so no Jira integration is available.' : 'Uses the Jira integration of this workspace.'}>
              <select value={workspaceId} onChange={(e) => { setPickedWorkspace(e.target.value); mutation.reset(); }}>
                {workspaces.map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
              </select>
            </Field>

            <Field label="Issue type" hint="Must exist in the configured Jira project.">
              <input list="jira-issue-types" value={issueType} onChange={(e) => setIssueType(e.target.value)} />
              <datalist id="jira-issue-types">
                {ISSUE_TYPES.map((t) => (
                  <option key={t} value={t} />
                ))}
              </datalist>
            </Field>

            {err && (
              <div role="alert" style={{ fontSize: 13, color: 'var(--red)', display: 'grid', gap: 6 }}>
                <span>{err.notConfigured ? 'No enabled Jira integration was found.' : err.text}</span>
                {err.notConfigured && (
                  <Link href="/integrations" style={{ color: 'var(--accent)' }}>
                    Set up Jira in Integrations
                  </Link>
                )}
              </div>
            )}
          </div>
        )}
      </Drawer>
    </>
  );
}
