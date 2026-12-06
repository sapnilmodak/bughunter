'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download } from 'lucide-react';
import { asmApi } from '@/lib/api/asm';
import { reconApi } from '@/lib/api/recon';
import { useAuthStore } from '@/lib/store/authStore';
import { Callout, Card, StatusDot, errMsg } from '@/components/features/analysis-kit';

/** Load a finished recon scan, review it, then merge it into the ASM inventory. */
export function ReconIngest({ onIngested }: { onIngested: (rootTarget: string) => void }) {
  const queryClient = useQueryClient();
  const role = useAuthStore((s) => s.user?.role);
  const allowed = role === 'admin' || role === 'operator';
  const [input, setInput] = useState('');
  const [scanId, setScanId] = useState('');
  const [confirming, setConfirming] = useState(false);

  const lookup = useQuery({
    queryKey: ['asm-recon-lookup', scanId],
    queryFn: () => reconApi.get(scanId),
    enabled: Boolean(scanId),
    retry: false,
    refetchInterval: (query) => (query.state.data?.status === 'running' ? 3000 : false),
  });

  const ingest = useMutation({
    mutationFn: (id: string) => asmApi.ingestRecon(id),
    onSuccess: (snapshot) => {
      setConfirming(false);
      ['asm-overview', 'asm-assets', 'asm-snapshots', 'asm-alerts'].forEach(
        (key) => void queryClient.invalidateQueries({ queryKey: [key] })
      );
      onIngested(snapshot.root_target);
    },
  });

  const scan = lookup.data;
  const ready = scan?.status === 'completed';
  const counts = scan?.results?.counts;

  return (
    <Card title="Ingest a recon scan" icon={Download} sub="Add the results of a completed recon run to this inventory without scanning again.">
      <form
        className="an-row"
        onSubmit={(e) => {
          e.preventDefault();
          ingest.reset();
          setConfirming(false);
          if (input.trim() === scanId && scanId) void lookup.refetch();
          else setScanId(input.trim());
        }}
      >
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="recon scan ID"
          aria-label="Recon scan ID"
          className="tz-mono grow"
          style={{ height: 34, minWidth: 240 }}
          autoComplete="off"
          spellCheck={false}
        />
        <button type="submit" className="tz-btn" style={{ height: 34 }} disabled={!input.trim() || lookup.isFetching}>
          {lookup.isFetching ? 'Loading...' : 'Load scan'}
        </button>
        <Link href="/recon/new" className="tz-btn" style={{ height: 34 }}>
          Start recon
        </Link>
      </form>

      {lookup.isError && <Callout tone="red">{errMsg(lookup.error, 'Could not load that recon scan')}</Callout>}

      {scan && (
        <div className="an-form" style={{ marginTop: 12 }}>
          <div className="an-row" style={{ flexWrap: 'wrap' }}>
            <Link href={`/recon/${scan.scan_id}`} className="tz-cell-title tz-mono">
              {scan.target}
            </Link>
            <StatusDot status={scan.status} />
            <span className="tz-muted" style={{ fontSize: 12 }}>
              {counts
                ? `${counts.subdomains ?? '-'} subdomains, ${counts.open_ports ?? '-'} open ports, ${counts.endpoints ?? '-'} endpoints, ${counts.directories ?? '-'} directories`
                : 'No result counts available'}
            </span>
          </div>
          {!ready && <Callout tone="amber">Only a completed recon scan can be ingested.</Callout>}
          {!allowed && <Callout tone="amber">Your role cannot change the inventory (asm:create).</Callout>}
          {ready && allowed && !confirming && !ingest.isSuccess && (
            <div className="an-row">
              <button type="button" className="tz-btn" data-tone="primary" onClick={() => setConfirming(true)}>
                Ingest into inventory
              </button>
            </div>
          )}
          {confirming && (
            <Callout tone="amber">
              <div role="alertdialog" aria-label="Confirm ingest">
                <b>Replace the current picture of {scan.target}?</b>
                <div style={{ marginTop: 4 }}>
                  Assets of this root target that are missing from this scan are marked removed, so ingesting an old scan
                  can hide newer assets. New and high-risk assets raise alerts, and new assets may be queued by the
                  continuous scan loop if it is enabled.
                </div>
                <div className="an-row" style={{ marginTop: 10 }}>
                  <button type="button" className="tz-btn" data-tone="primary" disabled={ingest.isPending} onClick={() => ingest.mutate(scan.scan_id)}>
                    {ingest.isPending ? 'Ingesting...' : 'Confirm ingest'}
                  </button>
                  <button type="button" className="tz-btn" disabled={ingest.isPending} onClick={() => setConfirming(false)}>
                    Cancel
                  </button>
                </div>
              </div>
            </Callout>
          )}
          {ingest.isError && <Callout tone="red">{errMsg(ingest.error, 'Ingest failed')}</Callout>}
          {ingest.isSuccess && (
            <Callout tone="green">
              Ingested into {ingest.data.root_target}: {ingest.data.diff.new_count ?? 0} new, {ingest.data.diff.changed_count ?? 0} changed,{' '}
              {ingest.data.diff.removed_count ?? 0} removed ({ingest.data.summary.total_assets ?? 0} assets in this snapshot).
            </Callout>
          )}
        </div>
      )}
    </Card>
  );
}
