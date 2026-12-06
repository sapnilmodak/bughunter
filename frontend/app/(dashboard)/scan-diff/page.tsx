'use client';

import { ConsoleHeader, StepRibbon } from '@/components/console';
import { useEffect, useMemo, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { scanDiffApi, ScanDiffResult, ScanDiffType } from '@/lib/api/scan-diff';
import { addEntry, loadHistory, storeHistory, toEntry, type DiffHistoryEntry } from './history';
import { GitCompare, History } from 'lucide-react';
import {
  Callout,
  Card,
  DetailTabs,
  EmptyBlock,
  RelTime,
  SearchBox,
  SeverityChip,
  StripCell,
  errMsg,
} from '@/components/features/analysis-kit';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

const SCAN_TYPES: { value: ScanDiffType; label: string }[] = [
  { value: 'sast', label: 'SAST' },
  { value: 'sca', label: 'SCA' },
  { value: 'secrets', label: 'Secrets' },
];

type Bucket = 'newly_introduced' | 'fixed' | 'persisted';

const BUCKETS: { id: Bucket; label: string; empty: string }[] = [
  { id: 'newly_introduced', label: 'Newly introduced', empty: 'Nothing new was introduced.' },
  { id: 'fixed', label: 'Fixed', empty: 'Nothing was fixed between these scans.' },
  { id: 'persisted', label: 'Persisted', empty: 'No findings persisted across both scans.' },
];

function findingLabel(scanType: ScanDiffType, finding: Record<string, unknown>): string {
  if (scanType === 'sca') {
    return `${finding.vulnerability_id ?? '?'} in ${finding.package ?? '?'}`;
  }
  return `${finding.rule_id ?? '?'} @ ${finding.file ?? '?'}:${finding.line ?? '?'}`;
}

function FindingTable({ scanType, findings, emptyLabel, filtered }: { scanType: ScanDiffType; findings: Record<string, unknown>[]; emptyLabel: string; filtered: boolean }) {
  if (findings.length === 0) {
    return <EmptyBlock icon={GitCompare} title={filtered ? 'No findings match this filter' : emptyLabel} />;
  }
  const isSca = scanType === 'sca';
  return (
    <div className="an-table-wrap">
      <table className="tz-table is-min-640">
        <thead>
          <tr>
            <th>{isSca ? 'Vulnerability' : 'Rule'}</th>
            <th>{isSca ? 'Package' : 'Location'}</th>
            <th>Severity</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f, i) => (
            <tr key={i} className="tz-row-static">
              <td style={{ maxWidth: 320 }}>
                <span className="tz-cell-title tz-mono tz-ellipsis" title={findingLabel(scanType, f)}>
                  {String((isSca ? f.vulnerability_id : f.rule_id) ?? '?')}
                </span>
              </td>
              <td style={{ maxWidth: 460 }}>
                <span className="tz-mono tz-ellipsis" title={isSca ? String(f.package ?? '?') : `${f.file ?? '?'}:${f.line ?? '?'}`}>
                  {isSca ? String(f.package ?? '?') : `${f.file ?? '?'}:${f.line ?? '?'}`}
                </span>
              </td>
              <td>{f.severity ? <SeverityChip severity={f.severity} /> : <span className="tz-muted">-</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function ScanDiffPage() {
  return (
    <TenantGate>
      <ScanDiffView />
    </TenantGate>
  );
}

function ScanDiffView() {
  const [scanType, setScanType] = useState<ScanDiffType>('sast');
  const [baselineScanId, setBaselineScanId] = useState('');
  const [currentScanId, setCurrentScanId] = useState('');
  const [bucket, setBucket] = useState<Bucket>('newly_introduced');
  const [query, setQuery] = useState('');

  const [openId, setOpenId] = useState('');
  const [result, setResult] = useState<ScanDiffResult | undefined>();
  const [history, setHistory] = useState<DiffHistoryEntry[]>([]);

  useEffect(() => setHistory(loadHistory()), []);

  const show = (next: ScanDiffResult) => {
    setResult(next);
    setBucket('newly_introduced');
    setQuery('');
    const entry = toEntry(next, Date.now());
    if (entry) {
      setHistory((list) => {
        const updated = addEntry(list, entry);
        storeHistory(updated);
        return updated;
      });
    }
  };

  const diffMutation = useMutation({
    mutationFn: () =>
      scanDiffApi.create({
        scan_type: scanType,
        baseline_scan_id: baselineScanId.trim(),
        current_scan_id: currentScanId.trim(),
      }),
    onMutate: () => {
      openMutation.reset();
      setResult(undefined);
    },
    onSuccess: show,
  });

  const openMutation = useMutation({
    mutationFn: (id: string) => scanDiffApi.get(id),
    onMutate: () => {
      diffMutation.reset();
      setResult(undefined);
    },
    onSuccess: show,
  });

  const busy = diffMutation.isPending || openMutation.isPending;
  const sameId = Boolean(baselineScanId.trim() && baselineScanId.trim() === currentScanId.trim());
  const q = query.trim().toLowerCase();
  const shown = useMemo(() => {
    const list = (result?.[bucket] || []) as Record<string, unknown>[];
    // Filtering is presentational only; the mutation payload and result are untouched.
    return q ? list.filter((f) => findingLabel(result?.scan_type || scanType, f).toLowerCase().includes(q)) : list;
  }, [result, bucket, q, scanType]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Scan Diff']}
        title="Scan Diff"
        icon={GitCompare}
        subtitle="Compare two scans of the same type to see exactly what a change introduced, fixed, or left unchanged."
      />
      <StepRibbon
        title="Scan diff"
        steps={[
          { label: 'Pick two scans', hint: 'Baseline and the newer scan' },
          { label: 'Compare', hint: 'New, fixed and unchanged findings' },
          { label: 'Decide', hint: 'Spot regressions before release' },
        ]}
      />

      <Card title="Compare scans" icon={GitCompare} sub="Both scans must already be stored and be of the same type.">
        <form
          className="an-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (baselineScanId.trim() && currentScanId.trim() && !diffMutation.isPending) diffMutation.mutate();
          }}
        >
          <div className="tz-grid2" style={{ gridTemplateColumns: 'minmax(0, 200px) minmax(0, 1fr) minmax(0, 1fr)' }}>
            <label className="tz-field">
              <span>Scan type</span>
              <select value={scanType} onChange={(e) => setScanType(e.target.value as ScanDiffType)}>
                {SCAN_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </select>
            </label>
            <label className="tz-field">
              <span>Baseline scan ID</span>
              <input value={baselineScanId} onChange={(e) => setBaselineScanId(e.target.value)} placeholder="scan_id of the earlier scan" className="tz-mono" autoComplete="off" spellCheck={false} />
            </label>
            <label className="tz-field">
              <span>Current scan ID</span>
              <input value={currentScanId} onChange={(e) => setCurrentScanId(e.target.value)} placeholder="scan_id of the newer scan" className="tz-mono" autoComplete="off" spellCheck={false} aria-invalid={sameId || undefined} />
            </label>
          </div>
          {sameId && <p className="an-hint" style={{ color: 'var(--amber)' }} role="status">Baseline and current are the same scan, so every finding will persist.</p>}
          <div className="an-row">
            <button type="submit" className="tz-btn" data-tone="primary" style={{ height: 36 }} disabled={!baselineScanId.trim() || !currentScanId.trim() || diffMutation.isPending}>
              <GitCompare /> {diffMutation.isPending ? 'Comparing...' : 'Compare'}
            </button>
          </div>
          {diffMutation.isError && (
            <Callout tone="red">{errMsg(diffMutation.error, 'Diff failed')}</Callout>
          )}
        </form>
      </Card>

      <Card title="Open a saved comparison" icon={History} sub="Every comparison is cached on the server under a diff ID.">
        <form
          className="an-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (openId.trim() && !busy) openMutation.mutate(openId.trim());
          }}
        >
          <div className="an-row">
            <input
              value={openId}
              onChange={(e) => setOpenId(e.target.value)}
              placeholder="diff_id"
              aria-label="Diff ID"
              className="tz-mono grow"
              style={{ height: 36, minWidth: 220 }}
              autoComplete="off"
              spellCheck={false}
            />
            <button type="submit" className="tz-btn" style={{ height: 36 }} disabled={!openId.trim() || busy}>
              {openMutation.isPending ? 'Opening...' : 'Open'}
            </button>
          </div>
          {openMutation.isError && <Callout tone="red">{errMsg(openMutation.error, 'Could not open that diff')}</Callout>}
        </form>
        {history.length === 0 ? (
          <p className="tz-muted" style={{ fontSize: 12, marginTop: 10 }}>No comparisons opened in this browser yet.</p>
        ) : (
          <>
            <div className="an-table-wrap" style={{ marginTop: 12 }}>
              <table className="tz-table is-min-640">
                <thead>
                  <tr>
                    <th>Diff ID</th>
                    <th>Type</th>
                    <th>Baseline vs current</th>
                    <th className="tz-num">New</th>
                    <th className="tz-num">Fixed</th>
                    <th>Opened</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((h) => (
                    <tr key={h.diff_id} className="tz-row-static">
                      <td>
                        <button
                          type="button"
                          className="tz-btn tz-mono"
                          disabled={busy}
                          title={h.diff_id}
                          onClick={() => openMutation.mutate(h.diff_id)}
                        >
                          {h.diff_id.slice(0, 8)}
                        </button>
                      </td>
                      <td>{h.scan_type.toUpperCase()}</td>
                      <td className="tz-mono" title={`${h.baseline_scan_id} vs ${h.current_scan_id}`}>
                        {h.baseline_scan_id.slice(0, 8)} vs {h.current_scan_id.slice(0, 8)}
                      </td>
                      <td className="tz-num">{h.newly}</td>
                      <td className="tz-num">{h.fixed}</td>
                      <td><RelTime value={h.seen_at} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="an-row" style={{ marginTop: 8 }}>
              <span className="tz-muted" style={{ fontSize: 12 }}>Stored in this browser only.</span>
              <button
                type="button"
                className="tz-btn"
                onClick={() => {
                  setHistory([]);
                  storeHistory([]);
                }}
              >
                Clear list
              </button>
            </div>
          </>
        )}
      </Card>

      {busy && (
        <section className="tz-card" aria-hidden>
          <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {Array.from({ length: 6 }).map((_, i) => (
              <span key={i} className="tz-skel" style={{ width: `${45 + ((i * 23) % 50)}%`, height: 10 }} />
            ))}
          </div>
        </section>
      )}

      {result && !busy && (
        <>
          {result.diff_id ? (
            <p className="tz-muted" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>
              Diff ID <span className="tz-mono">{result.diff_id}</span>
              {result.created_at ? <> - computed <RelTime value={result.created_at} seconds /></> : null}
            </p>
          ) : (
            <Callout tone="amber">The server could not cache this comparison, so it has no diff ID and cannot be re-opened later.</Callout>
          )}
          <div className="tz-strip" aria-label="Diff summary">
            <StripCell label="Newly introduced" sub="regressions">
              <span style={result.newly_introduced.length ? { color: 'var(--red)' } : undefined}>{result.newly_introduced.length}</span>
            </StripCell>
            <StripCell label="Fixed" sub="resolved">
              <span style={result.fixed.length ? { color: 'var(--green)' } : undefined}>{result.fixed.length}</span>
            </StripCell>
            <StripCell label="Persisted" sub="in both scans">{result.persisted.length}</StripCell>
            <StripCell label="Unmatched" sub="no identity key">
              <span style={result.summary.unmatched_baseline_count + result.summary.unmatched_current_count ? { color: 'var(--amber)' } : undefined}>
                {result.summary.unmatched_baseline_count + result.summary.unmatched_current_count}
              </span>
            </StripCell>
            <StripCell label="Type" small sub={`${result.baseline_scan_id.slice(0, 10)}... vs ${result.current_scan_id.slice(0, 10)}...`}>
              {String(result.scan_type).toUpperCase()}
            </StripCell>
          </div>

          <section className="tz-card">
            <DetailTabs
              ariaLabel="Diff buckets"
              value={bucket}
              onChange={(v) => {
                setBucket(v as Bucket);
                setQuery('');
              }}
              tabs={BUCKETS.map((b) => ({ id: b.id, label: b.label, count: result[b.id].length }))}
            />
            <div className="tz-toolbar">
              <SearchBox value={query} onChange={setQuery} placeholder="Filter findings..." ariaLabel="Filter findings" />
            </div>
            <FindingTable
              scanType={scanType}
              findings={shown}
              emptyLabel={BUCKETS.find((b) => b.id === bucket)!.empty}
              filtered={Boolean(q) && result[bucket].length > 0}
            />
          </section>
        </>
      )}

      {result && (result.summary.unmatched_baseline_count > 0 || result.summary.unmatched_current_count > 0) && (
        <Callout tone="amber">
          {result.summary.unmatched_baseline_count} baseline and {result.summary.unmatched_current_count} current finding(s) could not be matched to an identity key and are excluded from the buckets above rather than guessed at - review them directly in each scan&apos;s own results.
        </Callout>
      )}

      {!result && !busy && !diffMutation.isError && (
        <section className="tz-card">
          <EmptyBlock icon={GitCompare} title="No comparison yet" text="Enter a baseline and a current scan ID above to see what changed." />
        </section>
      )}
    </div>
  );
}
