'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { apiClient } from '@/lib/api/client';
import { feedIntelApi } from '@/lib/api/feed-intel';
import { usePermissions } from '@/components/features/platform-audit/shared';

function advisoryLink(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

function AdvisoryRangeCheck({ cve }: { cve: string }) {
  const check = useMutation({
    mutationFn: (input: { product_cpe: string; version: string }) => apiClient.post<{
      status: 'candidate' | 'no_supported_match' | 'no_nvd_data';
      matches: { criteria: string; bounds: Record<string, string> }[];
    }>('/feed-intel/advisory-range-check', { cve_id: cve, ...input }),
  });
  return <details>
    <summary className="cursor-pointer font-semibold">Check an observed product version</summary>
    <form className="my-2 flex flex-wrap items-end gap-2" onSubmit={(event) => {
      event.preventDefault();
      const fields = new FormData(event.currentTarget);
      check.mutate({ product_cpe: String(fields.get('cpe')).trim(), version: String(fields.get('version')).trim() });
    }}>
      <label className="grid">Product CPE prefix
        <input name="cpe" required maxLength={180} placeholder="cpe:2.3:a:vendor:product"
          className="rounded border bg-transparent px-2 py-1" />
      </label>
      <label className="grid">Observed version
        <input name="version" required maxLength={103} placeholder="1.2.3"
          className="rounded border bg-transparent px-2 py-1" />
      </label>
      <button type="submit" disabled={check.isPending} className="rounded border px-2 py-1">Check NVD range</button>
    </form>
    {check.isError && <p role="alert">Range check failed. Enter a CPE product prefix and a dotted numeric version.</p>}
    {check.data && <div role="status">
      <p>{check.variables.product_cpe} · {check.variables.version}</p>
      {check.data.status === 'candidate' && <p>Candidate match in NVD. Review the full advisory and configuration to assess applicability.</p>}
      {check.data.status === 'no_supported_match' && <p>No supported numeric range matched. Applicability remains undetermined.</p>}
      {check.data.status === 'no_nvd_data' && <p>No eligible NVD range data in the local snapshot.</p>}
      <ul>{check.data.matches.map(({ criteria, bounds }, index) => <li key={`${criteria}:${index}`}>
        {criteria}{Object.entries(bounds).map(([field, value]) => <span key={field}> · {field.replaceAll('_', ' ')} {value}</span>)}
      </li>)}</ul>
    </div>}
  </details>;
}

export function AdvisoryLookup({ workspace = '' }: { workspace?: string }) {
  const permissions = usePermissions();
  const [input, setInput] = useState('');
  const [id, setId] = useState('');
  const [invalid, setInvalid] = useState(false);
  const [feedOpen, setFeedOpen] = useState(false);
  const [offset, setOffset] = useState(0);
  const [kevOnly, setKevOnly] = useState(false);
  const feed = useQuery({
    queryKey: ['feed-intel', 'advisories', offset, kevOnly],
    queryFn: () => feedIntelApi.advisories(offset, kevOnly),
    enabled: feedOpen,
    refetchInterval: 60_000,
    retry: false,
  });
  const lookup = useQuery({
    queryKey: ['feed-intel', 'advisory', id],
    queryFn: () => feedIntelApi.lookup([id]),
    enabled: Boolean(id),
    retry: false,
    gcTime: 0,
  });
  const observations = useQuery({
    queryKey: ['feed-intel', 'observations', workspace, id],
    queryFn: () => feedIntelApi.observations(id, workspace),
    enabled: Boolean(id && workspace && permissions.has('intelligence:read')),
    retry: false,
    gcTime: 0,
  });
  const detections = useQuery({
    queryKey: ['px', workspace, 'cve-detection-mappings', id],
    queryFn: () => apiClient.get<{
      items: { rule_id: string; name: string; format: string; lifecycle: string; current_version: number; mapped_version: number }[];
      has_more: boolean;
    }>('/purple-team/intelligence/detection-mappings', { params: { workspace_id: workspace, cve_id: id } }),
    enabled: Boolean(id && workspace && permissions.has('purple:read')),
    retry: false,
  });
  const publicReferences = useQuery({
    queryKey: ['feed-intel', 'public-references', id],
    queryFn: () => feedIntelApi.publicReferences(id),
    enabled: Boolean(id && permissions.has('exploitdb:read')),
    retry: false,
    gcTime: 0,
  });

  return (
    <section aria-label="CVE intelligence" className="mx-4 my-4 rounded-lg border p-4">
      <form className="flex flex-wrap items-center gap-2" onSubmit={(event) => {
        event.preventDefault();
        const candidate = input.trim().toUpperCase();
        const valid = /^CVE-\d{4}-\d{4,}$/.test(candidate);
        setInvalid(!valid);
        setId(valid ? candidate : '');
        if (valid && candidate === id) void lookup.refetch();
      }}>
        <label className="font-semibold">
          CVE intelligence
          <input className="ml-2 rounded border bg-transparent px-2 py-1" value={input}
            onChange={(event) => setInput(event.target.value)} placeholder="CVE-YYYY-NNNN"
            maxLength={32} aria-invalid={invalid} />
        </label>
        <button className="rounded border px-3 py-1" type="submit">Look up CVE</button>
      </form>
      <details className="mt-3" onToggle={(event) => setFeedOpen(event.currentTarget.open)}>
        <summary className="cursor-pointer font-semibold">Recent public advisories</summary>
        <label className="mt-2 flex items-center gap-2 text-sm">
          <input type="checkbox" checked={kevOnly} onChange={(event) => {
            setKevOnly(event.target.checked);
            setOffset(0);
          }} />
          CISA KEV only
        </label>
        {feed.isPending && <p role="status">Loading advisories…</p>}
        {feed.isError && <p role="status">Unable to load recent advisories.</p>}
        {feed.data?.snapshot_at && (
          <p className="text-sm">Snapshot updated {new Date(feed.data.snapshot_at * 1000).toLocaleString()}</p>
        )}
        {feed.data?.items.length === 0 && <p>No public advisories in this view.</p>}
        <ul className="my-2 space-y-1 text-sm">
          {feed.data?.items.map((advisory) => (
            <li key={advisory.id}>
              <button type="button" className="underline" onClick={() => {
                setInput(advisory.id);
                setInvalid(false);
                setId(advisory.id);
              }}>{advisory.id}</button>
              {' '}{advisory.title ?? [advisory.vendor_project, advisory.product].filter(Boolean).join(' ')}
              {advisory.kev && ' · CISA KEV'}
            </li>
          ))}
        </ul>
        <div className="flex gap-3 text-sm">
          <button type="button" disabled={offset === 0} onClick={() => setOffset(offset - 10)}>Previous</button>
          <button type="button" disabled={!feed.data || offset + 10 >= feed.data.total}
            onClick={() => setOffset(offset + 10)}>Next</button>
        </div>
      </details>
      <div aria-live="polite" className="mt-2 space-y-2 text-sm">
        {id && permissions.has('exploitdb:read') && <AdvisoryRangeCheck key={id} cve={id} />}
        {invalid && <p>Enter a valid CVE ID.</p>}
        {lookup.isFetching && <p>Loading advisory…</p>}
        {lookup.isError && <p>Advisory lookup failed. Check your access or try again.</p>}
        {lookup.data?.records.length === 0 && <p>No advisory found in the local feed for {id}.</p>}
        {lookup.data?.records.map((record) => {
          const description = record.description ?? record.summary ?? record.details;
          const references = Array.isArray(record.references) ? record.references.map(advisoryLink) : [];
          return (
            <article key={String(record.id)} className="space-y-2">
              <h2 className="font-semibold">{String(record.id)}</h2>
              {typeof record.severity === 'string' && <p>Severity {record.severity}</p>}
              {typeof record.cvss_score === 'number' && <p>CVSS {record.cvss_score}</p>}
              {record.kev === true && <p>Listed in CISA Known Exploited Vulnerabilities</p>}
              {Array.isArray(record.sources) && <p>Sources {record.sources.join(', ')}</p>}
              {typeof description === 'string' && <p>{description}</p>}
              <ul className="list-inside list-disc break-all">
                <li><a className="underline" href={`https://nvd.nist.gov/vuln/detail/${id}`}>NVD advisory and version details</a></li>
                {[...new Set(references)].slice(0, 10).map((url) => url && (
                  <li key={url}><a className="underline" href={url} target="_blank" rel="noopener noreferrer">{url}</a></li>
                ))}
              </ul>
            </article>
          );
        })}
        {publicReferences.isError && <p>Unable to load public Exploit-DB references.</p>}
        {publicReferences.data && <section aria-label="Public Exploit-DB references">
          <h3 className="font-semibold">Public Exploit-DB references</h3>
          {publicReferences.data.items.length === 0 && <p>No matching public references in the local index.</p>}
          <ul className="list-inside list-disc">
            {publicReferences.data.items.map((reference) => <li key={reference.edb_id}>
              EDB {reference.edb_id} · {[reference.title, reference.platform, reference.published_date].filter(Boolean).join(' · ')}
            </li>)}
          </ul>
          {publicReferences.data.has_more && <p>Showing the 20 most recent references.</p>}
        </section>}
        {observations.isError && <p>Unable to load recorded workspace findings.</p>}
        {detections.isError && <p>Unable to load detection mappings.</p>}
        {detections.data && <section aria-label="Mapped detection rules">
          <h3 className="font-semibold">Detection rules mapped to {id}</h3>
          {detections.data.items.length === 0 && <p>No rule mappings in this workspace.</p>}
          <ul className="list-inside list-disc">{detections.data.items.map((rule) => <li key={rule.rule_id}>
            {rule.name} · {rule.format} · {rule.lifecycle} · mapped at v{rule.mapped_version}
            {rule.current_version !== rule.mapped_version && ` · current v${rule.current_version}, review mapping`}
          </li>)}</ul>
          {detections.data.has_more && <p>Showing the 20 most recent mappings.</p>}
        </section>}
        {observations.data && <section aria-label="Recorded workspace findings">
          <h3 className="font-semibold">Recorded findings referencing {id}</h3>
          {observations.data.items.length === 0 && <p>No matching findings in this workspace.</p>}
          <ul className="list-inside list-disc">
            {observations.data.items.map((finding) => <li key={finding.finding_id}>
              {finding.display_name} · {finding.title} · {finding.severity} · {finding.verification_status}
            </li>)}
          </ul>
          {observations.data.has_more && <p>Showing the 20 most recent findings.</p>}
        </section>}
      </div>
    </section>
  );
}
