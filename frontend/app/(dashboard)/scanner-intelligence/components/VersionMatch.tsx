'use client';

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { feedIntelApi } from '@/lib/api/feed-intel';

const MATCH_LABEL: Record<string, string> = {
  exact_version_in_range: 'Version inside an affected range',
  product_only: 'Product name mention only (weak)',
};

/** Check a product version against the affected-version data of specific CVEs in the local feed store. */
export function VersionMatch() {
  const [product, setProduct] = useState('');
  const [version, setVersion] = useState('');
  const [raw, setRaw] = useState('');
  const ids = Array.from(new Set(raw.split(/[\s,;]+/).map((s) => s.trim().toUpperCase()).filter(Boolean))).slice(0, 50);
  const match = useMutation({
    mutationFn: (input: { product: string; version: string; ids: string[] }) =>
      feedIntelApi.versionMatch(input.product, input.version, input.ids),
  });
  const ready = Boolean(product.trim() && version.trim() && ids.length);
  const matches = match.data?.matches ?? [];
  const asked = match.variables?.ids ?? [];
  const unmatched = asked.filter((id) => !matches.some((m) => String(m.cve_id).toUpperCase() === id));

  return (
    <div className="mt-4 border-t border-veil/10 pt-4">
      <form
        className="flex flex-col gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) match.mutate({ product: product.trim(), version: version.trim(), ids });
        }}
      >
        <span className="text-xs font-medium text-text-secondary">Match a product version against CVEs</span>
        <div className="flex flex-wrap gap-2">
          <input type="text" value={product} onChange={(e) => setProduct(e.target.value)} placeholder="Product, e.g. nginx" aria-label="Product" className="min-w-0 flex-1 text-sm" />
          <input type="text" value={version} onChange={(e) => setVersion(e.target.value)} placeholder="Version, e.g. 1.20.0" aria-label="Version" className="min-w-0 flex-1 font-code text-sm" />
        </div>
        <div className="flex gap-2">
          <input type="text" value={raw} onChange={(e) => setRaw(e.target.value)} placeholder="CVE IDs, comma separated" aria-label="CVE IDs" className="min-w-0 flex-1 font-code text-sm" spellCheck={false} />
          <button type="submit" className="tz-btn" data-tone="primary" disabled={!ready || match.isPending}>
            {match.isPending ? 'Matching...' : 'Match'}
          </button>
        </div>
      </form>

      {match.isError && (
        <p role="alert" className="mt-2 text-xs" style={{ color: 'var(--red)' }}>
          {(match.error as { message?: string })?.message || 'Version match failed.'}
        </p>
      )}

      {match.data && (
        <div className="mt-3 flex flex-col gap-2">
          <p className="text-xs text-text-secondary">
            {match.variables?.product} {match.variables?.version}: {matches.length} of {asked.length} CVE(s) matched.
          </p>
          {matches.map((m) => (
            <div key={`${m.cve_id}-${m.match_type}`} className="rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2 text-xs">
              <span className="font-code text-sm text-text-primary">{m.cve_id}</span>
              <span className="ml-3 text-text-secondary">{MATCH_LABEL[m.match_type] || m.match_type}</span>
              <span className="ml-3 text-text-muted">confidence boost +{m.confidence_boost}</span>
              {m.matched_range && (
                <p className="mt-1 break-all font-code text-[11px] text-text-secondary">
                  {Object.entries(m.matched_range)
                    .filter(([, v]) => v !== null && v !== undefined && !(Array.isArray(v) && v.length === 0))
                    .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${Array.isArray(v) ? v.slice(0, 20).join(', ') : String(v)}`)
                    .join(' | ')}
                </p>
              )}
            </div>
          ))}
          {unmatched.length > 0 && (
            <p className="text-xs text-text-secondary">
              No match (outside the ranges, no version data, or not in the feed store): <span className="font-code">{unmatched.join(', ')}</span>
            </p>
          )}
          <p className="text-[11px] text-text-muted">
            Ranges are compared by version number only; they are not filtered by product, so confirm the product against the advisory.
          </p>
        </div>
      )}
    </div>
  );
}
