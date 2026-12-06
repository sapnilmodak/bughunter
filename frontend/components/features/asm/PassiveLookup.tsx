'use client';

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Globe, Search } from 'lucide-react';
import { asmApi } from '@/lib/api/asm';
import { Callout, Card, EmptyBlock, Tag, errMsg } from '@/components/features/analysis-kit';

const SHOWN = 60;

function normalize(value: string): string {
  const v = value.trim().toLowerCase();
  if (!v) return '';
  try {
    if (v.includes('://')) return new URL(v).hostname.replace(/^\*\./, '');
  } catch {
    /* fall through */
  }
  return v.split('/')[0].split(':')[0].replace(/^\*\./, '');
}

/** Passive CT + RDAP + ASN enrichment for an authorized domain, without starting a recon scan. */
export function PassiveLookup({ defaultDomain }: { defaultDomain?: string }) {
  const [domain, setDomain] = useState(defaultDomain ?? '');
  const [ips, setIps] = useState('');
  const [dnsHistory, setDnsHistory] = useState(false);
  const [showAll, setShowAll] = useState(false);

  const target = normalize(domain);
  const ipList = ips.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean).slice(0, 10);
  const valid = target.includes('.');

  const lookup = useMutation({
    mutationFn: () => asmApi.passiveLookup({ domain: target, ips: ipList.length ? ipList : undefined, include_dns_history: dnsHistory || undefined }),
    onMutate: () => setShowAll(false),
  });
  const r = lookup.data;
  const hosts = r?.hostnames ?? [];

  return (
    <Card title="Passive lookup" icon={Globe} sub="Certificate transparency, RDAP and ASN data for an authorized domain. No scan is started and nothing touches the target.">
      <form
        className="an-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (valid && !lookup.isPending) lookup.mutate();
        }}
      >
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
          <label className="tz-field" style={{ marginBottom: 0 }}>
            <span>Domain</span>
            <input type="text" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" spellCheck={false} />
          </label>
          <label className="tz-field" style={{ marginBottom: 0 }}>
            <span>IP addresses for ASN lookup (optional, up to 10)</span>
            <input type="text" className="tz-mono" value={ips} onChange={(e) => setIps(e.target.value)} placeholder="203.0.113.10, 203.0.113.11" spellCheck={false} />
          </label>
        </div>
        <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 13 }}>
          <input type="checkbox" checked={dnsHistory} onChange={(e) => setDnsHistory(e.target.checked)} /> Include DNS history (needs a configured API key)
        </label>
        <div>
          <button type="submit" className="tz-btn" data-tone="primary" disabled={!valid || lookup.isPending}>
            <Search /> {lookup.isPending ? 'Looking up...' : 'Run lookup'}
          </button>
        </div>
      </form>

      {lookup.error ? (
        <div style={{ marginTop: 14 }}><Callout tone="red">{errMsg(lookup.error, 'Lookup failed. The domain must be listed under authorized targets.')}</Callout></div>
      ) : lookup.isPending ? (
        <div style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 8 }} aria-hidden>
          {Array.from({ length: 4 }).map((_, i) => <span key={i} className="tz-skel" style={{ width: `${45 + i * 12}%`, height: 10 }} />)}
        </div>
      ) : r ? (
        <div style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 16 }}>
          {r.errors.filter((e) => e.error !== 'unconfigured').length > 0 && (
            <Callout tone="amber">
              {r.errors.filter((e) => e.error !== 'unconfigured').map((e, i) => (
                <div key={i}><b>{e.source}</b>{e.query ? ` (${e.query})` : ''}: {e.error}</div>
              ))}
            </Callout>
          )}

          <div>
            <span className="tz-label">Hostnames in certificates ({hosts.length})</span>
            {hosts.length === 0 ? (
              <EmptyBlock icon={Globe} title="No hostnames found" text="Certificate transparency returned no names for this domain." />
            ) : (
              <>
                <div className="tz-group" style={{ flexWrap: 'wrap' }}>
                  {(showAll ? hosts : hosts.slice(0, SHOWN)).map((h) => <Tag key={h}>{h}</Tag>)}
                </div>
                {hosts.length > SHOWN && (
                  <button type="button" className="tz-btn" style={{ marginTop: 8 }} onClick={() => setShowAll((v) => !v)}>
                    {showAll ? 'Show fewer' : `Show all ${hosts.length}`}
                  </button>
                )}
              </>
            )}
          </div>

          <div>
            <span className="tz-label">Registration (RDAP)</span>
            {r.rdap.error ? (
              <p className="tz-muted" style={{ margin: 0, fontSize: 13 }}>Unavailable: {r.rdap.error}</p>
            ) : (
              <dl style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(190px, 1fr))', gap: 12, margin: 0, fontSize: 13 }}>
                {([['Registrar', r.rdap.registrar], ['Created', r.rdap.created], ['Updated', r.rdap.updated], ['Expires', r.rdap.expires]] as const).map(([k, v]) => (
                  <div key={k}><dt className="tz-muted" style={{ fontSize: 11.5 }}>{k}</dt><dd style={{ margin: 0 }}>{v || '-'}</dd></div>
                ))}
                <div style={{ gridColumn: '1 / -1' }}>
                  <dt className="tz-muted" style={{ fontSize: 11.5 }}>Nameservers</dt>
                  <dd className="tz-mono" style={{ margin: 0 }}>{(r.rdap.nameservers ?? []).join(', ') || '-'}</dd>
                </div>
              </dl>
            )}
          </div>

          {r.asn_ranges.length > 0 && (
            <div>
              <span className="tz-label">ASN and prefixes</span>
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead><tr><th>IP</th><th>ASN</th><th>Holder</th><th>Prefixes</th></tr></thead>
                  <tbody>
                    {r.asn_ranges.map((a, i) => (
                      <tr key={i} className="tz-row-static">
                        <td className="tz-mono">{a.query}</td>
                        <td className="tz-mono">{a.asn ? `AS${String(a.asn).replace(/^AS/i, '')}` : a.error || '-'}</td>
                        <td>{a.holder || '-'}</td>
                        <td className="tz-mono tz-muted" style={{ maxWidth: 320 }}><span className="tz-ellipsis" title={(a.prefixes ?? []).join(', ')}>{(a.prefixes ?? []).slice(0, 4).join(', ') || '-'}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : null}
    </Card>
  );
}
