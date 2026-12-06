'use client';

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { feedIntelApi } from '@/lib/api/feed-intel';

function text(v: unknown): string {
  if (v == null) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

/** Look up CVE / GHSA IDs in the local feed store. */
export function FeedLookup() {
  const [raw, setRaw] = useState('');
  const ids = Array.from(new Set(raw.split(/[\s,;]+/).map((s) => s.trim().toUpperCase()).filter(Boolean))).slice(0, 50);
  const lookup = useMutation({ mutationFn: () => feedIntelApi.lookup(ids) });
  const records = lookup.data?.records ?? [];
  const found = new Set(records.map((r) => text(r.id ?? r.cve_id ?? r.cve).toUpperCase()));
  const missing = lookup.data ? ids.filter((i) => !found.has(i)) : [];

  return (
    <div className="mt-4 border-t border-veil/10 pt-4">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (ids.length) lookup.mutate();
        }}
        className="flex flex-col gap-2"
      >
        <label htmlFor="feed-lookup" className="text-xs font-medium text-text-secondary">Look up IDs in the local feed store</label>
        <div className="flex gap-2">
          <input id="feed-lookup" type="text" value={raw} onChange={(e) => setRaw(e.target.value)} placeholder="CVE-2024-3094, GHSA-xxxx-xxxx-xxxx" className="min-w-0 flex-1 font-code text-sm" spellCheck={false} />
          <button type="submit" className="tz-btn" data-tone="primary" disabled={!ids.length || lookup.isPending}>
            {lookup.isPending ? 'Looking up...' : 'Look up'}
          </button>
        </div>
      </form>

      {lookup.isError && <p role="alert" className="mt-2 text-xs" style={{ color: 'var(--red)' }}>{(lookup.error as { message?: string })?.message || 'Lookup failed.'}</p>}

      {lookup.data && (
        <div className="mt-3 flex flex-col gap-2">
          {records.length === 0 && <p className="text-xs text-text-secondary">None of these IDs are in the feed store. Sync feeds if it is empty.</p>}
          {records.map((r, i) => {
            const id = text(r.id ?? r.cve_id ?? r.cve) || `record-${i + 1}`;
            const summary = text(r.summary ?? r.description ?? r.title);
            const facts = ['severity', 'cvss', 'cvss_score', 'kev', 'known_exploited', 'epss', 'published', 'source']
              .filter((k) => r[k] !== undefined && r[k] !== null && r[k] !== '')
              .map((k) => [k, text(r[k])] as const);
            return (
              <details key={`${id}-${i}`} className="rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2">
                <summary className="cursor-pointer text-sm">
                  <span className="font-code text-text-primary">{id}</span>
                  {facts.slice(0, 3).map(([k, v]) => <span key={k} className="ml-3 text-xs text-text-secondary">{k.replace(/_/g, ' ')}: {v}</span>)}
                </summary>
                {summary && <p className="mt-2 text-xs text-text-secondary">{summary}</p>}
                <pre className="mt-2 max-h-56 overflow-auto font-code text-[11.5px]">{JSON.stringify(r, null, 2)}</pre>
              </details>
            );
          })}
          {missing.length > 0 && records.length > 0 && <p className="text-xs text-text-secondary">Not found: <span className="font-code">{missing.join(', ')}</span></p>}
        </div>
      )}
    </div>
  );
}
