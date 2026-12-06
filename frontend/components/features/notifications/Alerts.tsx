'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bell, Mail, Plus, ShieldAlert } from 'lucide-react';
import { AlertRule, notificationsApi } from '@/lib/api/notifications';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText, parseJsonObject } from '@/lib/admin/areaLogic';
import { EmptyBlock, SeverityChip } from '@/components/features/scans/TriageKit';
import {
  Banner, Btn, ConfirmDialog, Drawer, ErrorBlock, Field, LoadingBlock, Panel, Rel, SwitchRow, Tag,
} from '@/components/admin/AdminKit';

export function AlertsPanel() {
  const [severity, setSeverity] = useState('');
  const q = useQuery({
    queryKey: ['alerts', severity],
    queryFn: () => notificationsApi.listAlerts({ limit: 100, severity: severity || undefined }),
    retry: false,
  });
  return (
    <Panel
      title="Alerts"
      flush
      sub="No server component raises alerts yet, so this list stays empty unless records are added directly."
      aside={
        <select className="adm-sel" aria-label="Severity filter" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">Any severity</option>
          {['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      }
    >
      {q.isLoading ? (
        <LoadingBlock cells={0} rows={4} cols={4} />
      ) : q.isError ? (
        <ErrorBlock title="Could not load alerts" error={errorText(q.error)} onRetry={() => q.refetch()} />
      ) : !q.data?.length ? (
        <EmptyBlock icon={Bell} title="No alerts returned" text="No alert records came back for your account." />
      ) : (
        <div className="adm-tablewrap">
          <table className="tz-table" style={{ ['--min-w' as string]: '560px' }}>
            <thead><tr><th>Severity</th><th>Type</th><th>Message</th><th>State</th><th>Raised</th></tr></thead>
            <tbody>
              {q.data.map((a) => (
                <tr key={a.alert_id}>
                  <td><SeverityChip severity={a.severity} /></td>
                  <td className="tz-mono">{a.type}</td>
                  <td style={{ overflowWrap: 'anywhere' }}>{a.message}</td>
                  <td><Tag tone={a.read ? undefined : 'amber'}>{a.read ? 'Read' : 'Unread'}</Tag></td>
                  <td><Rel value={a.created_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

const EMPTY_FORM = { name: '', condition: '{\n  "severity": "critical"\n}', action: '{\n  "notify": "in_app"\n}', enabled: true };

export function AlertRulesPanel() {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [open, setOpen] = useState(false);
  const [detail, setDetail] = useState<AlertRule | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [problem, setProblem] = useState('');
  const q = useQuery({ queryKey: ['alert-rules'], queryFn: () => notificationsApi.listAlertRules(), retry: false });
  const create = useMutation({
    mutationFn: notificationsApi.createAlertRule,
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['alert-rules'] });
      addToast(res.message || 'Alert rule created', 'success');
      setOpen(false);
      setForm(EMPTY_FORM);
    },
    onError: (e) => setProblem(errorText(e, 'Could not create the rule')),
  });

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const condition = parseJsonObject(form.condition);
    const action = parseJsonObject(form.action);
    if (!form.name.trim()) return setProblem('Name is required.');
    if ('error' in condition) return setProblem(`Condition: ${condition.error}`);
    if ('error' in action) return setProblem(`Action: ${action.error}`);
    setProblem('');
    create.mutate({ name: form.name.trim(), condition: condition.value, action: action.value, enabled: form.enabled });
  };

  return (
    <>
      <Banner tone="amber">
        Rules are stored but no server component evaluates them yet, so creating one does not raise alerts. Rules cannot be edited or deleted through the API.
      </Banner>
      <Panel
        title="Alert rules"
        flush
        aside={<Btn tone="primary" icon={Plus} onClick={() => { setProblem(''); setOpen(true); }}>New rule</Btn>}
      >
        {q.isLoading ? (
          <LoadingBlock cells={0} rows={3} cols={4} />
        ) : q.isError ? (
          <ErrorBlock title="Could not load alert rules" error={errorText(q.error)} onRetry={() => q.refetch()} />
        ) : !q.data?.length ? (
          <EmptyBlock icon={ShieldAlert} title="No alert rules returned" text="No rules came back for your account." />
        ) : (
          <div className="adm-tablewrap">
            <table className="tz-table" style={{ ['--min-w' as string]: '480px' }}>
              <thead><tr><th>Name</th><th>State</th><th>Created</th><th /></tr></thead>
              <tbody>
                {q.data.map((r) => (
                  <tr key={r.rule_id}>
                    <td><span className="tz-cell-title">{r.name || '(unnamed)'}</span><span className="tz-cell-sub tz-mono">{r.rule_id}</span></td>
                    <td><Tag tone={r.enabled ? 'green' : 'amber'}>{r.enabled ? 'Enabled' : 'Disabled'}</Tag></td>
                    <td><Rel value={r.created_at} /></td>
                    <td><Btn onClick={() => setDetail(r)}>View</Btn></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Drawer open={Boolean(detail)} onClose={() => setDetail(null)} title={detail?.name || 'Alert rule'} subtitle={detail?.rule_id}>
        {detail && (
          <>
            <div className="tz-label">Condition</div>
            <pre className="tz-mono" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{JSON.stringify(detail.condition, null, 2)}</pre>
            <div className="tz-label">Action</div>
            <pre className="tz-mono" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{JSON.stringify(detail.action, null, 2)}</pre>
          </>
        )}
      </Drawer>

      <Drawer
        open={open}
        onClose={() => setOpen(false)}
        title="New alert rule"
        footer={
          <>
            <Btn onClick={() => setOpen(false)}>Cancel</Btn>
            <Btn type="submit" form="alert-rule-form" tone="primary" loading={create.isPending}>Create rule</Btn>
          </>
        }
      >
        <form id="alert-rule-form" onSubmit={submit}>
          <Field label="Name" required>
            <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} autoComplete="off" />
          </Field>
          <Field label="Condition (JSON object)">
            <textarea className="font-code" rows={5} value={form.condition} onChange={(e) => setForm({ ...form, condition: e.target.value })} spellCheck={false} />
          </Field>
          <Field label="Action (JSON object)">
            <textarea className="font-code" rows={5} value={form.action} onChange={(e) => setForm({ ...form, action: e.target.value })} spellCheck={false} />
          </Field>
          <SwitchRow title="Enabled" checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })} />
          {problem && <Banner tone="red">{problem}</Banner>}
        </form>
      </Drawer>
    </>
  );
}

export function TestEmailButton() {
  const addToast = useUIStore((s) => s.addToast);
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState('');
  const [failure, setFailure] = useState('');
  const send = useMutation({
    mutationFn: () => notificationsApi.sendTest(email.trim()),
    onSuccess: (res) => {
      setOpen(false);
      addToast(`${res.message} (${res.email})`, 'success');
    },
    onError: (e) => setFailure(errorText(e, 'Test email failed')),
  });
  const valid = !email.trim() || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
  return (
    <>
      <Btn icon={Mail} onClick={() => { setFailure(''); setOpen(true); }}>Send test email</Btn>
      <ConfirmDialog
        open={open}
        tone="primary"
        title="Send test email"
        confirmLabel={send.isPending ? 'Sending...' : 'Send email'}
        busy={send.isPending}
        onCancel={() => setOpen(false)}
        onConfirm={() => {
          if (!valid) return setFailure('Enter a valid email address.');
          setFailure('');
          send.mutate();
        }}
      >
        <p>This sends a real email through the server&apos;s SMTP settings.</p>
        <Field label="Recipient" hint="Blank sends to your own address. Only an administrator can send to another one.">
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" />
        </Field>
        {failure && <Banner tone="red">{failure}</Banner>}
      </ConfirmDialog>
    </>
  );
}
