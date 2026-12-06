'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link2, Play, Smartphone } from 'lucide-react';
import { mobileApi } from '@/lib/api/mobile';
import { workbenchApi, type AdbResult } from '@/lib/api/workbench';
import { Card, CodeBlock, Field, Notice, SegTabs, Tag } from '@/components/features/scanner/ScannerKit';

type Mode = 'deeplink' | 'activity' | 'frida';

function AdbOutput({ result, error }: { result?: AdbResult; error?: unknown }) {
  if (error) return <Notice tone="red">{(error as { message?: string })?.message || 'Request failed.'}</Notice>;
  if (!result) return null;
  if (!result.ok) {
    return <Notice tone="amber">{result.error || `adb exited with code ${result.returncode ?? '?'}.`}{result.output ? ` ${result.output.trim().slice(0, 300)}` : ''}</Notice>;
  }
  return <CodeBlock title="adb output" code={(result.output || '').trim() || '(no output)'} badge={<Tag tone="green">ok</Tag>} maxHeight={200} />;
}

/**
 * Device-side checks for an Android package: deep-link launch, exported-activity launch and Frida attach probe.
 * Everything runs through server endpoints that are off unless the operator enables ADB / Frida for an authorized device.
 */
export function DeviceTesting({ packageName }: { packageName?: string }) {
  const [mode, setMode] = useState<Mode>('deeplink');
  const [uri, setUri] = useState('');
  const [pkg, setPkg] = useState(packageName ?? '');
  const [activity, setActivity] = useState('');
  const [extras, setExtras] = useState('');
  const [target, setTarget] = useState(packageName ?? '');
  const [deviceId, setDeviceId] = useState('');

  const link = useMutation({ mutationFn: () => workbenchApi.androidDeepLink(uri.trim()) });
  const intent = useMutation({
    mutationFn: () =>
      workbenchApi.androidIntent({
        package: pkg.trim(),
        activity: activity.trim(),
        extras: extras.split('\n').map((l) => l.trim()).filter(Boolean),
      }),
  });
  const status = useQuery({ queryKey: ['mobile-dynamic-status'], queryFn: () => mobileApi.dynamicStatus(), enabled: mode === 'frida', retry: 0, refetchOnWindowFocus: false });
  const devices = useQuery({
    queryKey: ['mobile-dynamic-devices'],
    queryFn: () => mobileApi.dynamicDevices(),
    enabled: mode === 'frida' && status.data?.available === true,
    retry: 0,
    refetchOnWindowFocus: false,
  });
  const attach = useMutation({
    mutationFn: () => mobileApi.dynamicAttach({ target: target.trim(), device_id: deviceId }),
  });

  const uriOk = /^[a-z][a-z0-9+.-]*:\/\/\S+$/i.test(uri.trim());

  return (
    <Card title="Device testing" icon={Smartphone} sub="Run checks on a connected, authorized device or emulator. Disabled on the server unless ADB or Frida is enabled.">
      <div style={{ display: 'grid', gap: 14 }}>
        <SegTabs
          label="Device test"
          value={mode}
          onChange={setMode}
          options={[
            { id: 'deeplink', label: 'Deep link', icon: Link2 },
            { id: 'activity', label: 'Exported activity' },
            { id: 'frida', label: 'Frida' },
          ]}
        />

        {mode === 'deeplink' && (
          <form
            className="sk-form"
            onSubmit={(e) => {
              e.preventDefault();
              if (uriOk) link.mutate();
            }}
          >
            <Field label="Deep link URI" hint="Launched with: am start -a android.intent.action.VIEW -d <uri>">
              <input type="text" className="tz-mono" value={uri} onChange={(e) => setUri(e.target.value)} placeholder="myapp://profile/42" aria-invalid={uri.trim() !== '' && !uriOk} spellCheck={false} />
            </Field>
            <div className="sk-actions">
              <button type="submit" className="tz-btn" data-tone="primary" disabled={!uriOk || link.isPending}>
                <Play /> {link.isPending ? 'Sending...' : 'Send to device'}
              </button>
            </div>
            <AdbOutput result={link.data} error={link.error} />
          </form>
        )}

        {mode === 'activity' && (
          <form
            className="sk-form"
            onSubmit={(e) => {
              e.preventDefault();
              if (pkg.trim() && activity.trim()) intent.mutate();
            }}
          >
            <div className="sk-two">
              <Field label="Package">
                <input type="text" className="tz-mono" value={pkg} onChange={(e) => setPkg(e.target.value)} placeholder="com.example.app" spellCheck={false} />
              </Field>
              <Field label="Activity" hint="Fully qualified, or starting with a dot.">
                <input type="text" className="tz-mono" value={activity} onChange={(e) => setActivity(e.target.value)} placeholder=".ui.DebugActivity" spellCheck={false} />
              </Field>
            </div>
            <Field label="Extra arguments (optional)" hint="Typed extras only (--es, --ez, --ei, --el, --ef, --eu, --esn), one token per line: --es, then the key, then the value">
              <textarea className="tz-mono" rows={3} value={extras} onChange={(e) => setExtras(e.target.value)} spellCheck={false} />
            </Field>
            <div className="sk-actions">
              <button type="submit" className="tz-btn" data-tone="primary" disabled={!pkg.trim() || !activity.trim() || intent.isPending}>
                <Play /> {intent.isPending ? 'Starting...' : 'Start activity'}
              </button>
            </div>
            <AdbOutput result={intent.data} error={intent.error} />
          </form>
        )}

        {mode === 'frida' && (
          <div className="sk-form">
            {status.isLoading ? (
              <span className="tz-skel" style={{ width: 240, height: 14 }} aria-hidden />
            ) : status.error ? (
              <Notice tone="red">{(status.error as { message?: string })?.message || 'Could not read Frida status.'}</Notice>
            ) : status.data ? (
              <>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <Tag tone={status.data.enabled ? 'green' : 'amber'}>{status.data.enabled ? 'enabled' : 'disabled'}</Tag>
                  <Tag tone={status.data.frida_installed ? 'green' : 'amber'}>{status.data.frida_installed ? 'frida installed' : 'frida missing'}</Tag>
                </div>
                <Notice tone={status.data.available ? 'green' : 'amber'}>{status.data.message}</Notice>
              </>
            ) : null}

            {status.data?.available && (
              <>
                <Field label="Device" hint={devices.isLoading ? 'Listing devices...' : (devices.error as { message?: string } | null)?.message || devices.data?.message}>
                  <select value={deviceId} onChange={(e) => setDeviceId(e.target.value)}>
                    <option value="">Select a USB or remote device</option>
                    {(devices.data?.devices ?? []).filter((d) => d.type !== 'local').map((d) => (
                      <option key={d.id ?? ''} value={d.id ?? ''}>{d.name || d.id} ({d.type})</option>
                    ))}
                  </select>
                </Field>
                <Field label="Process name or PID" hint="Probe only: attaches, confirms, then detaches. No hooks are injected.">
                  <input type="text" className="tz-mono" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="com.example.app" spellCheck={false} />
                </Field>
                <div className="sk-actions">
                  <button type="button" className="tz-btn" data-tone="primary" disabled={!target.trim() || !deviceId || attach.isPending} onClick={() => attach.mutate()}>
                    <Play /> {attach.isPending ? 'Attaching...' : 'Probe attach'}
                  </button>
                </div>
                {attach.error ? (
                  <Notice tone="red">{(attach.error as { message?: string })?.message || 'Attach failed.'}</Notice>
                ) : attach.data ? (
                  <Notice tone={attach.data.attached ? 'green' : 'amber'}>
                    {attach.data.attached ? `Attached to ${attach.data.target}${attach.data.pid != null ? ` (pid ${attach.data.pid})` : ''} and detached.` : attach.data.message}
                  </Notice>
                ) : null}
              </>
            )}
          </div>
        )}
      </div>
    </Card>
  );
}
