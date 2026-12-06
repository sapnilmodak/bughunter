'use client';

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { NeonButton } from '@/components/ui/NeonButton';
import { workbenchApi, type SecretProbeFromFindingResult, type SecretProbeResult } from '@/lib/api/workbench';
import { useAuthStore } from '@/lib/store/authStore';
import { CodeText, ConfirmAction, ErrorNote, errorText } from './ui';

type Mode = 'finding' | 'direct';

const INPUT = 'w-full rounded border border-veil/10 bg-shade/40 px-3 py-2 font-code text-sm text-text-primary';

function isHttpUrl(value: string): boolean {
  try {
    return ['http:', 'https:'].includes(new URL(value).protocol);
  } catch {
    return false;
  }
}

/**
 * Check whether a credential is accepted by an endpoint. The server restricts the
 * destination host (SIORF_SECRET_PROBE_HOSTS) and requires scans:create.
 */
export function SecretProbePanel({ scanId, findingIndex, hasFindings }: { scanId: string; findingIndex: number; hasFindings: boolean }) {
  const role = useAuthStore((s) => s.user?.role);
  const allowed = role === 'admin' || role === 'operator';
  const [mode, setMode] = useState<Mode>(hasFindings ? 'finding' : 'direct');
  const [url, setUrl] = useState('');
  const [secret, setSecret] = useState('');
  const [kind, setKind] = useState('');
  const [confirming, setConfirming] = useState(false);

  const mutation = useMutation({
    gcTime: 0,
    mutationFn: async (): Promise<{ target: string; findingIndex: number | null; result: SecretProbeResult | SecretProbeFromFindingResult }> => {
      const target = url.trim();
      if (mode === 'direct') {
        return {
          target,
          findingIndex: null,
          result: await workbenchApi.secretProbe({ probe_url: target, authorization_header: secret.trim() }),
        };
      }
      return {
        target,
        findingIndex,
        result: await workbenchApi.secretProbeFromFinding(scanId, findingIndex, {
          probe_url: target,
          secret_value: secret.trim(),
          credential_kind: kind || undefined,
        }),
      };
    },
    // The credential is not kept on screen after the request, whatever the outcome.
    onSettled: () => setSecret(''),
  });

  const data = mutation.data;
  const probe = data ? ('probe' in data.result ? data.result.probe : data.result) : undefined;
  const hints = data && 'probe' in data.result ? data.result.finding_hints : undefined;
  const ready =
    allowed &&
    isHttpUrl(url.trim()) &&
    url.trim().length >= 8 &&
    secret.trim().length >= 4 &&
    (mode === 'direct' || hasFindings);

  return (
    <GlassCard className="space-y-3">
      <h2 className="font-heading text-lg text-text-primary">Credential probe</h2>
      <p className="text-xs text-text-secondary">
        Sends one GET request with the credential to the URL you enter. The server only contacts allow-listed hosts
        (SIORF_SECRET_PROBE_HOSTS; localhost only when unset outside production) and does not follow redirects.
      </p>
      <div className="flex gap-2" role="tablist" aria-label="Probe mode">
        {(['finding', 'direct'] as const).map((m) => (
          <button
            key={m}
            type="button"
            role="tab"
            aria-selected={mode === m}
            disabled={m === 'finding' && !hasFindings}
            onClick={() => {
              setMode(m);
              setSecret('');
              mutation.reset();
            }}
            className={`rounded-lg border px-3 py-1.5 text-sm disabled:opacity-50 ${
              mode === m ? 'border-accent/40 bg-accent/20 text-accent' : 'border-transparent text-text-secondary'
            }`}
          >
            {m === 'finding' ? (hasFindings ? `From finding #${findingIndex}` : 'From finding') : 'Direct header'}
          </button>
        ))}
      </div>
      <label className="block text-xs text-text-secondary">
        Probe URL
        <input className={`mt-1 ${INPUT}`} value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://api.example.com/me" autoComplete="off" spellCheck={false} />
      </label>
      <label className="block text-xs text-text-secondary">
        {mode === 'direct' ? 'Authorization header value' : 'Secret value'}
        <input
          type="password"
          className={`mt-1 ${INPUT}`}
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          placeholder={mode === 'direct' ? 'Bearer ... or Basic ...' : 'The full secret you are authorized to test'}
          autoComplete="new-password"
          spellCheck={false}
        />
      </label>
      {mode === 'finding' ? (
        <label className="block text-xs text-text-secondary">
          Credential kind
          <select className={`mt-1 ${INPUT}`} value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">Detect from the finding</option>
            <option value="bearer">Bearer token</option>
            <option value="stripe_live">Stripe live key</option>
            <option value="stripe_test">Stripe test key</option>
            <option value="generic_api_key">Generic API key</option>
          </select>
        </label>
      ) : null}
      <NeonButton size="sm" disabled={!ready} isLoading={mutation.isPending} onClick={() => setConfirming(true)}>
        Review and probe
      </NeonButton>
      {!allowed ? <p className="text-xs text-warning">Your role cannot run credential probes (scans:create).</p> : null}
      {mutation.isError ? <ErrorNote>{errorText(mutation.error, 'Probe failed')}</ErrorNote> : null}

      {data && probe ? (
        <div className="space-y-2 rounded-lg border border-veil/10 p-3 text-sm">
          <p className="break-all text-xs text-text-muted">
            {data.target}
            {data.findingIndex !== null ? ` - finding #${data.findingIndex}` : ''}
          </p>
          {probe.error ? (
            <ErrorNote>Not probed or request failed: {probe.error}</ErrorNote>
          ) : (
            <p className={probe.valid ? 'font-medium text-error' : 'text-text-primary'}>
              {probe.valid ? 'Credential accepted (2xx response)' : 'No 2xx response'}
              {probe.status_code !== undefined ? ` - HTTP ${probe.status_code}` : ''}
            </p>
          )}
          {probe.credential_hint ? <p className="font-code text-xs text-text-secondary">Credential: {probe.credential_hint}</p> : null}
          {hints ? (
            <p className="text-xs text-text-secondary">
              Detected in finding: {hints.detected_kind || 'nothing recognised'}
              {hints.redacted_tail ? ` (${hints.redacted_tail})` : ''}
            </p>
          ) : null}
          {probe.body_snippet ? <CodeText label="Response body (first 800 bytes)">{probe.body_snippet}</CodeText> : null}
        </div>
      ) : null}

      <ConfirmAction
        open={confirming}
        title="Send credential to this endpoint?"
        acknowledge="I am authorized to use this credential against this endpoint."
        confirmLabel="Send probe"
        onCancel={() => setConfirming(false)}
        onConfirm={() => {
          setConfirming(false);
          mutation.mutate();
        }}
      >
        <p>
          A live request carrying the credential will be sent from the server to:
        </p>
        <p className="break-all font-code text-text-primary">{url.trim()}</p>
      </ConfirmAction>
    </GlassCard>
  );
}
