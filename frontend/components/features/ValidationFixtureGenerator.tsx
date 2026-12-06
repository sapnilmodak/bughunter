'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiClient } from '@/lib/api/client';
import { WorkspaceSelect, useWorkspace } from '@/components/features/campaigns/common';
import { usePermissions } from '@/components/features/platform-audit/shared';

interface GeneratedFixture {
  artifact: string;
  sha256: string;
  evidence_id: string;
  filename: string;
  media_type: string;
}

const kinds = [
  ['authentication', 'Authentication'],
  ['process', 'Process'],
  ['network', 'Network'],
  ['cloud_audit', 'Cloud audit'],
  ['marker', 'Marker'],
  ['api_input', 'API input'],
  ['protocol', 'Protocol record'],
  ['detection_positive', 'Positive detection fixture'],
  ['detection_negative', 'Negative detection fixture'],
] as const;

export function ValidationFixtureGenerator() {
  const { ws, setWs, list } = useWorkspace();
  const permissions = usePermissions();
  const queryClient = useQueryClient();
  const [page, setPage] = useState(0);
  const inventory = useQuery({
    queryKey: ['validation-fixtures', ws, page],
    enabled: Boolean(ws && permissions.has('evidence:read')),
    queryFn: () => apiClient.get<{
      items: { artifact_id: string; name: string; sha256: string; size_bytes: number }[];
      has_more: boolean;
    }>('/security-artifacts/validation-fixtures', { params: { workspace_id: ws, offset: page * 20 } }),
  });
  const [kind, setKind] = useState('authentication');
  const fixedOutcome = kind === 'detection_positive' ? 'match' : kind === 'detection_negative' ? 'no_match' : undefined;
  const generate = useMutation({
    mutationFn: ({ workspace, fields }: { workspace: string; fields: FormData }) =>
      apiClient.post<GeneratedFixture>('/security-artifacts/validation-fixtures/generate', {
        kind: fields.get('kind'),
        objective: fields.get('objective'),
        expected_detection: fields.get('expected_detection'),
        cve_id: String(fields.get('cve_id') ?? '').trim().toUpperCase() || undefined,
        attack_technique: String(fields.get('attack_technique') ?? '').trim().toUpperCase() || undefined,
        platform: fields.get('platform') || undefined,
        architecture: fields.get('architecture') || undefined,
        output_format: fields.get('output_format'),
      }, { params: { workspace_id: workspace } }),
    onSuccess: (_fixture, { workspace }) => {
      void queryClient.invalidateQueries({ queryKey: ['validation-fixtures', workspace] });
    },
  });
  const verify = useMutation({
    mutationFn: ({ workspace, id }: { workspace: string; id: string }) =>
      apiClient.post<{ status: 'ok' | 'FAILED' | 'deleted' }>(
        `/campaigns/evidence/${encodeURIComponent(id)}/verify`, undefined,
        { params: { workspace_id: workspace } },
      ),
  });

  const canWrite = permissions.has('evidence:write');
  const canRead = permissions.has('evidence:read');
  if (!canWrite && !canRead) return null;
  const fixture = generate.variables?.workspace === ws ? generate.data : undefined;
  const currentVerification = verify.variables?.workspace === ws && verify.variables?.id === fixture?.evidence_id;
  return (
    <section className="tz-card p-4" aria-label="Benign validation fixtures">
      <h2 className="font-semibold">Benign validation fixtures</h2>
      <WorkspaceSelect ws={ws} setWs={(value) => { setWs(value); setPage(0); }} list={list} />
      {canWrite && <form className="my-3 flex flex-wrap items-end gap-3" onSubmit={(event) => {
        event.preventDefault();
        if (ws && !generate.isPending) generate.mutate({ workspace: ws, fields: new FormData(event.currentTarget) });
      }}>
        <label className="grid">Type
          <select name="kind" value={kind} onChange={(event) => setKind(event.target.value)}
            className="rounded border bg-transparent p-1">
            {kinds.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <label className="grid">Test objective
          <input name="objective" required maxLength={300} className="rounded border bg-transparent p-1" />
        </label>
        <label className="grid">Expected detection
          <select key={kind} name="expected_detection" defaultValue={fixedOutcome ?? 'match'}
            className="rounded border bg-transparent p-1">
            {fixedOutcome !== 'no_match' && <option value="match">Match</option>}
            {fixedOutcome !== 'match' && <option value="no_match">No match</option>}
          </select>
        </label>
        <label className="grid">CVE ID (optional)
          <input name="cve_id" maxLength={32} className="rounded border bg-transparent p-1" />
        </label>
        <label className="grid">ATT&CK technique (optional)
          <input name="attack_technique" maxLength={9} placeholder="T0000" className="rounded border bg-transparent p-1" />
        </label>
        <label className="grid">Platform
          <select name="platform" className="rounded border bg-transparent p-1">
            <option value="">Unspecified</option>
            {['linux', 'windows', 'macos', 'android', 'ios', 'cloud'].map((value) => <option key={value}>{value}</option>)}
          </select>
        </label>
        <label className="grid">Architecture
          <select name="architecture" className="rounded border bg-transparent p-1">
            <option value="">Unspecified</option>
            {['x86', 'x86-64', 'arm', 'arm64', 'mips', 'powerpc'].map((value) => <option key={value}>{value}</option>)}
          </select>
        </label>
        <label className="grid">Output format
          <select name="output_format" className="rounded border bg-transparent p-1">
            <option value="json">JSON</option>
            <option value="jsonl">JSON Lines</option>
          </select>
        </label>
        <button type="submit" className="rounded border px-3 py-1" disabled={!ws || generate.isPending}>
          {generate.isPending ? 'Generating…' : 'Generate and save to evidence'}
        </button>
      </form>}
      {generate.isError && generate.variables.workspace === ws && <p role="alert">Unable to generate the fixture. Check the inputs and workspace access.</p>}
      {fixture && <div className="space-y-1 text-sm" role="status">
        <p>Evidence ID {fixture.evidence_id}</p>
        <p className="break-all">SHA-256 {fixture.sha256}</p>
        <a className="underline" download={fixture.filename}
          href={`data:${fixture.media_type};charset=utf-8,${encodeURIComponent(fixture.artifact)}`}>Download fixture</a>
        {permissions.has('evidence:read') && <button type="button" className="ml-3 rounded border px-2 py-1"
          disabled={verify.isPending}
          onClick={() => verify.mutate({ workspace: ws, id: fixture.evidence_id })}>
          {verify.isPending && currentVerification ? 'Verifying…' : 'Verify stored fixture'}
        </button>}
        {currentVerification && verify.isError && <p>Unable to verify evidence.</p>}
        {currentVerification && verify.data?.status === 'ok' && <p>Stored evidence integrity verified.</p>}
        {currentVerification && verify.data?.status === 'FAILED' && <p>Stored evidence failed integrity verification.</p>}
        {currentVerification && verify.data?.status === 'deleted' && <p>Stored evidence was deleted.</p>}
      </div>}
      {canRead && ws && <div className="mt-4 space-y-2 text-sm">
        <h3 className="font-semibold">Stored fixtures</h3>
        {inventory.isLoading && <p role="status">Loading fixtures…</p>}
        {inventory.isError && <p role="alert">Unable to load stored fixtures.</p>}
        {inventory.data?.items.length === 0 && <p>No stored fixtures on this page.</p>}
        <ul className="space-y-2">
          {inventory.data?.items.map((item) => <li key={item.artifact_id}>
            <div>{item.name} · {item.size_bytes} bytes</div>
            <div className="break-all">SHA-256 {item.sha256}</div>
            <div>Evidence ID {item.artifact_id}</div>
          </li>)}
        </ul>
        <div className="flex gap-3">
          <button type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
          <button type="button" disabled={!inventory.data?.has_more} onClick={() => setPage(page + 1)}>Next</button>
        </div>
      </div>}
    </section>
  );
}
