'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { FileClock, Kanban, Plug, Send } from 'lucide-react';
import { Integration, integrationsApi } from '@/lib/api/integrations';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText } from '@/lib/admin/areaLogic';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import {
  Banner, Btn, ConfirmDialog, Drawer, ErrorBlock, Field, LoadingBlock, Panel, Rel, SearchBox, Tag,
} from '@/components/admin/AdminKit';

export function IntegrationLogs({ workspaceId, integration, onClose }: { workspaceId: string; integration: Integration | null; onClose: () => void }) {
  const q = useQuery({
    queryKey: ['integrations', workspaceId, integration?.integration_id, 'logs'],
    queryFn: () => integrationsApi.logs(workspaceId, integration!.integration_id),
    enabled: Boolean(integration),
    retry: false,
  });
  return (
    <Drawer
      open={Boolean(integration)}
      onClose={onClose}
      width={620}
      title={`Logs: ${integration?.name ?? ''}`}
      subtitle={integration?.integration_id}
      footer={
        <>
          <Btn onClick={() => q.refetch()} loading={q.isFetching}>Refresh</Btn>
          <Btn onClick={onClose}>Close</Btn>
        </>
      }
    >
      {q.isLoading ? (
        <LoadingBlock cells={0} rows={4} cols={3} />
      ) : q.isError ? (
        <ErrorBlock title="Could not load logs" error={errorText(q.error)} onRetry={() => q.refetch()} />
      ) : !q.data?.length ? (
        <EmptyBlock icon={FileClock} title="No log entries returned" text="Connection tests are recorded here. The server also returns an empty list if it cannot read the log table." />
      ) : (
        <div className="adm-tablewrap">
          <table className="tz-table" style={{ ['--min-w' as string]: '440px' }}>
            <thead><tr><th>Time</th><th>Level</th><th>Message</th></tr></thead>
            <tbody>
              {q.data.map((log) => (
                <tr key={log.log_id}>
                  <td><Rel value={log.created_at} /></td>
                  <td><Tag tone={log.level === 'info' ? 'green' : 'amber'}>{log.level}</Tag></td>
                  <td style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{log.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Drawer>
  );
}

export function JiraIssues({ workspaceId }: { workspaceId: string }) {
  const q = useQuery({
    queryKey: ['integrations', workspaceId, 'jira-issues'],
    queryFn: () => integrationsApi.jiraIssues(workspaceId),
    retry: false,
  });
  return (
    <Panel
      title={<><Kanban aria-hidden /> Jira issues</>}
      flush
      sub="Issues created from this workspace, from the local record (status is the value stored at creation or last sync)."
      aside={<Btn onClick={() => q.refetch()} loading={q.isFetching}>Refresh</Btn>}
    >
      {q.isLoading ? (
        <LoadingBlock cells={0} rows={3} cols={4} />
      ) : q.isError ? (
        <ErrorBlock title="Could not load Jira issues" error={errorText(q.error)} onRetry={() => q.refetch()} />
      ) : !q.data?.length ? (
        <EmptyBlock icon={Kanban} title="No Jira issues returned" text="Create an issue from a finding to record it here." />
      ) : (
        <div className="adm-tablewrap">
          <table className="tz-table" style={{ ['--min-w' as string]: '520px' }}>
            <thead><tr><th>Key</th><th>Summary</th><th>Status</th><th>Created</th></tr></thead>
            <tbody>
              {q.data.map((i) => (
                <tr key={i.issue_key}>
                  <td className="tz-mono">{i.issue_key}</td>
                  <td style={{ overflowWrap: 'anywhere' }}>{i.summary || <span className="tz-muted">No summary</span>}</td>
                  <td>{i.status ? <Tag>{i.status}</Tag> : <span className="tz-muted">Unknown</span>}</td>
                  <td><Rel value={i.created_at} never="Unknown" /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function SlackSend({ workspaceId, hasSlack }: { workspaceId: string; hasSlack: boolean }) {
  const addToast = useUIStore((s) => s.addToast);
  const [message, setMessage] = useState('');
  const [channel, setChannel] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [failure, setFailure] = useState('');
  const send = useMutation({
    mutationFn: () => integrationsApi.sendSlack(workspaceId, { message: message.trim(), channel: channel.trim() || undefined }),
    onSuccess: (res) => {
      setConfirm(false);
      setMessage('');
      addToast(res.message, 'success');
    },
    onError: (e) => {
      setConfirm(false);
      setFailure(errorText(e, 'Slack send failed'));
    },
  });
  return (
    <Panel title={<><Send aria-hidden /> Send Slack message</>} sub="Posts through the first enabled Slack integration in this workspace. Needs settings:update.">
      {!hasSlack && <Banner tone="amber">No enabled Slack integration is listed for this workspace, so sending is disabled.</Banner>}
      {failure && <Banner tone="red" onDismiss={() => setFailure('')}>{failure}</Banner>}
      <form onSubmit={(e) => { e.preventDefault(); if (message.trim()) { setFailure(''); setConfirm(true); } }}>
        <Field label="Channel" hint="Blank uses the integration's configured channel.">
          <input value={channel} onChange={(e) => setChannel(e.target.value)} placeholder="#security" autoComplete="off" />
        </Field>
        <Field label="Message" required>
          <textarea rows={3} value={message} onChange={(e) => setMessage(e.target.value)} />
        </Field>
        <Btn type="submit" tone="primary" icon={Send} disabled={!hasSlack || !message.trim()}>Review and send</Btn>
      </form>
      <ConfirmDialog
        open={confirm}
        tone="primary"
        title="Send to Slack"
        confirmLabel="Send message"
        busy={send.isPending}
        onCancel={() => setConfirm(false)}
        onConfirm={() => send.mutate()}
      >
        <p>This message leaves the platform and is posted to {channel.trim() ? <b>{channel.trim()}</b> : 'the configured channel'}:</p>
        <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{message.trim()}</pre>
      </ConfirmDialog>
    </Panel>
  );
}

export function ConnectorCatalog({ onPick }: { onPick: (type: string) => void }) {
  const [search, setSearch] = useState('');
  const q = useQuery({ queryKey: ['integrations', 'catalog'], queryFn: () => integrationsApi.catalog(), retry: false });
  const rows = (q.data ?? []).filter((c) => !search.trim() || `${c.type} ${c.handler}`.includes(search.trim().toLowerCase()));
  return (
    <Panel
      title={<><Plug aria-hidden /> Connector catalog</>}
      flush
      sub={q.data ? `${q.data.length} connector types. The probe column names the handler the Test action runs; "generic" handlers only call the URL you configure.` : undefined}
      aside={<SearchBox value={search} onChange={setSearch} placeholder="Search connectors" />}
    >
      {q.isLoading ? (
        <LoadingBlock cells={0} rows={4} cols={3} />
      ) : q.isError ? (
        <ErrorBlock title="Could not load the connector catalog" error={errorText(q.error)} onRetry={() => q.refetch()} />
      ) : !rows.length ? (
        <EmptyBlock icon={Plug} title="No matching connectors" text="Adjust the search." />
      ) : (
        <div className="adm-tablewrap" style={{ maxHeight: 360, overflow: 'auto' }}>
          <table className="tz-table" style={{ ['--min-w' as string]: '420px' }}>
            <thead><tr><th>Type</th><th>Probe</th><th /></tr></thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.type}>
                  <td className="tz-mono">{c.type}</td>
                  <td><Tag>{c.handler}</Tag></td>
                  <td><Btn onClick={() => onPick(c.type)}>Connect</Btn></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}
