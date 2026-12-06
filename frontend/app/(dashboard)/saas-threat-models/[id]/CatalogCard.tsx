'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Database, RefreshCw } from 'lucide-react';
import { saasThreatModelsApi } from '@/lib/api/saas-threat-models';
import { useAuthStore } from '@/lib/store/authStore';
import { Callout, Card, errMsg } from '@/components/features/analysis-kit';

/** Which ATT&CK technique catalog the server uses, and a manual sync from the official MITRE feed. */
export function CatalogCard() {
  const queryClient = useQueryClient();
  const role = useAuthStore((s) => s.user?.role);
  const allowed = role === 'admin' || role === 'operator';
  const [confirming, setConfirming] = useState(false);

  const status = useQuery({ queryKey: ['mitre-catalog-status'], queryFn: () => saasThreatModelsApi.catalogStatus() });
  const sync = useMutation({
    mutationFn: () => saasThreatModelsApi.syncCatalog(),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: ['mitre-catalog-status'] }),
  });

  return (
    <Card title="ATT&CK catalog" icon={Database} sub="Used when new threat model versions are generated.">
      {status.isLoading ? (
        <p className="tz-muted">Loading catalog status...</p>
      ) : status.isError ? (
        <Callout tone="red">{errMsg(status.error, 'Catalog status is unavailable')}</Callout>
      ) : status.data ? (
        <dl className="tz-kv">
          <dt>Source</dt>
          <dd>{status.data.source === 'synced_attack_feed' ? 'Synced MITRE ATT&CK feed' : status.data.source === 'curated_fallback' ? 'Curated subset (never synced)' : status.data.source}</dd>
          <dt>Records</dt>
          <dd>{status.data.technique_count}</dd>
          <dt>Catalog version</dt>
          <dd>{status.data.catalog_version}</dd>
        </dl>
      ) : null}

      <div className="an-row" style={{ marginTop: 10, flexWrap: 'wrap' }}>
        {!confirming ? (
          <button
            type="button"
            className="tz-btn"
            disabled={!allowed || sync.isPending}
            title={allowed ? undefined : 'Your role cannot sync the catalog (saas_threat_model:create)'}
            onClick={() => {
              sync.reset();
              setConfirming(true);
            }}
          >
            <RefreshCw /> {sync.isPending ? 'Syncing (can take minutes)...' : 'Sync from MITRE'}
          </button>
        ) : (
          <div role="alertdialog" aria-label="Confirm catalog sync">
            <p style={{ fontSize: 12.5, margin: '0 0 8px' }}>
              The server will download the Enterprise ATT&CK feed from its configured source and replace the local cache.
              Existing threat model versions are not changed.
            </p>
            <div className="an-row">
              <button
                type="button"
                className="tz-btn"
                data-tone="primary"
                onClick={() => {
                  setConfirming(false);
                  sync.mutate();
                }}
              >
                Download and sync
              </button>
              <button type="button" className="tz-btn" onClick={() => setConfirming(false)}>
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>

      {sync.isError && <Callout tone="red">{errMsg(sync.error, 'Sync request failed')}</Callout>}
      {sync.data &&
        (sync.data.status === 'ok' ? (
          <Callout tone="green">
            Synced {sync.data.technique_count} technique records in {Math.round(sync.data.duration_seconds)}s.
          </Callout>
        ) : (
          <Callout tone="red">Sync failed, the previous catalog is still in use: {sync.data.error || 'unknown error'}</Callout>
        ))}
    </Card>
  );
}
