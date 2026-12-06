'use client';

import { ConsoleHeader } from '@/components/console';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useParams, useRouter } from 'next/navigation';
import { useMemo, useState } from 'react';
import { scansApi } from '@/lib/api/scans';
import { CampaignScope, useCampaignScope } from '@/components/features/scans/CampaignScope';
import { workbenchApi } from '@/lib/api/workbench';
import { ExploitsBundlePanel } from '@/components/features/workbench-tools/ExploitsBundlePanel';
import { PipelineRuns } from '@/components/features/workbench-tools/PipelineRuns';
import { SecretProbePanel } from '@/components/features/workbench-tools/SecretProbePanel';
import { HackerOneDraft } from '@/components/features/workbench-tools/HackerOneDraft';
import { authorizedTargetsApi } from '@/lib/api/exploitdb';
import { GlassCard } from '@/components/ui/GlassCard';
import { NeonButton } from '@/components/ui/NeonButton';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { useUIStore } from '@/lib/store/uiStore';
import { WorkbenchTabs, AttackGraph3DView } from '@/components/features/findings';
import { HolographicBadge } from '@/components/ui/HolographicBadge';
import Link from 'next/link';
import { ArrowLeft, Play, Download } from 'lucide-react';

export default function AnalysisScanWorkbenchPage() {
  const params = useParams();
  const router = useRouter();
  const scanId = params.scanId as string;
  const queryClient = useQueryClient();
  const addToast = useUIStore((state) => state.addToast);
  const [findingIndex, setFindingIndex] = useState(0);
  const [fuzzUrl, setFuzzUrl] = useState('');
  const [fuzzResult, setFuzzResult] = useState<string | null>(null);
  const campaignScope = useCampaignScope();

  const scanQuery = useQuery({
    queryKey: ['scan', scanId],
    queryFn: () => scansApi.get(scanId),
    enabled: !!scanId,
  });

  const findingsQuery = useQuery({
    queryKey: ['scan-findings', scanId],
    queryFn: () => scansApi.getFindings(scanId, 500),
    enabled: !!scanId,
  });

  const validationAllQuery = useQuery({
    queryKey: ['workbench-validation-all', scanId],
    queryFn: () => workbenchApi.getValidationAll(scanId),
    enabled: !!scanId,
  });

  const graphQuery = useQuery({
    queryKey: ['workbench-graph', scanId],
    queryFn: () => workbenchApi.getAttackGraph(scanId),
    enabled: !!scanId,
  });

  const runsQuery = useQuery({
    queryKey: ['workbench-runs', scanId],
    queryFn: () => workbenchApi.listWorkbenchRuns(scanId, 10),
    enabled: !!scanId,
  });

  const pipelineMutation = useMutation({
    mutationFn: () => workbenchApi.runPipeline(scanId, { include_report: true, report_format: 'html' }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['workbench-graph', scanId] });
      queryClient.invalidateQueries({ queryKey: ['workbench-validation-all', scanId] });
      queryClient.invalidateQueries({ queryKey: ['workbench-runs', scanId] });
    },
  });

  // "Run active OWASP scan" launches a new, more aggressive scan against
  // the same target with a fixed scope/config, bypassing the authorized-
  // target re-check and user confirmation the "new scan" flow requires.
  // The backend still enforces the authorized_targets allow-list server-
  // side (scan_service.create_scan rejects unauthorized targets), so this
  // was never a way to scan something truly out of scope — but the user
  // got no upfront warning before firing an aggressive scan, and only
  // found out about an authorization problem after clicking, via an error
  // toast, instead of before like the "new scan" screen does.
  const authorizedTargetsQuery = useQuery({
    queryKey: ['authorized-targets', 'active-scan'],
    queryFn: () => authorizedTargetsApi.list(true),
    staleTime: 30_000,
  });

  const isTargetAuthorizedForActiveScan = (target: string): boolean => {
    let hostname = '';
    try {
      hostname = new URL(target).hostname.replace(/^www\./, '').toLowerCase();
    } catch {
      return false;
    }
    return Boolean(
      authorizedTargetsQuery.data?.some((item) => {
        const raw = item.target.trim().toLowerCase();
        const allowed = raw.startsWith('*.') ? raw.slice(2) : raw;
        return raw === '*' || allowed === hostname || (raw.startsWith('*.') && hostname.endsWith(`.${allowed}`));
      })
    );
  };

  const activeScanMutation = useMutation({
    mutationFn: async () => {
      const target = scanQuery.data?.target;
      if (!target) throw new Error('Scan target not loaded yet');
      const targetUrl = new URL(target);

      if (!authorizedTargetsQuery.isLoading && !isTargetAuthorizedForActiveScan(target)) {
        throw new Error(`${target} is not in Authorized Targets. Add it to the engagement allow-list before scanning.`);
      }

      const confirmed = window.confirm(
        `This launches a new, aggressive OWASP-full scan against ${targetUrl.hostname} with a fixed scope ` +
          '(broad path patterns, deep unauthenticated discovery). Continue?'
      );
      if (!confirmed) {
        throw new Error('Active scan cancelled.');
      }

      return scansApi.create({
        target,
        config: {
          ...(campaignScope.selection ? { campaign_id: campaignScope.selection.campaignId } : {}),
          profile: 'owasp-full',
          deep_scan: true,
          max_scan_duration_seconds: null,
          exploitdb_enrichment: true,
          attack: {
            profile: 'owasp-full',
            max_endpoints: null,
            max_parameters: null,
            max_yaml_tests: null,
            intelligent_prioritization: true,
            deep_unauthenticated: true,
            aggressive_yaml_matching: true,
            run_unmatched_yaml_tests: true,
            continuous_queue_enabled: true,
            continuous_queue_max_depth: 3,
            continuous_queue_max_new_endpoints: 300,
            continuous_queue_new_endpoint_limit: 75,
            ssrf_simulation_enabled: true,
            ssrf_simulation_canary: 'http://127.0.0.1:1/siorf-ssrf-simulation',
            per_test_timeout_seconds: 12,
            yaml_test_timeout_seconds: 20,
            parameter_budget_timeout_seconds: 60,
          },
          detection: {
            required_metrics: 1,
            min_confidence: 0.55,
            fp_filter: true,
          },
          discovery: {
            pre_scan_recon: true,
            deep_unauthenticated: true,
            hidden_api_discovery: true,
            directory_bruteforce: true,
          },
          exploitation: {
            verify_generated_pocs: true,
            verification_timeout_seconds: 20,
            exploitdb_mode: 'airgapped-local',
            public_exploit_execution: 'blocked_by_default',
          },
          ai_brain: {
            mode: 'airgapped-local',
            ml_prioritization: true,
            digital_worker: true,
            external_ai: false,
            external_exploit_fetch: false,
          },
          rulepacks: {
            auto_sync: false,
            sync_enabled: false,
          },
          feed_intel: {
            auto_sync: false,
            sync_enabled: false,
          },
          exploitdb: {
            auto_sync: false,
            safe_validation_only: true,
          },
        },
        scope: {
          domains: [targetUrl.hostname],
          paths: ['/', '/*', '/api/*', '/auth/*', '/admin/*', '/login', '/graphql', '/swagger*', '/openapi*'],
          exclude: ['/logout', '/delete*', '*/delete*', '/reset*', '*/reset*', '/metrics', '/health', '/favicon.ico'],
        },
        depth: 10,
      }, campaignScope.selection?.workspaceId);
    },
    onSuccess: (scan) => {
      addToast(scan.reused_existing ? 'Active scan already running; opening it.' : 'Active OWASP Full scan started.', 'success');
      router.push(`/scans/${scan.id}`);
    },
    onError: (error: any) => {
      // User declining the confirmation prompt isn't a failure worth a
      // toast — just silently stop.
      if (error?.message === 'Active scan cancelled.') return;
      addToast(error?.message || 'Failed to start active scan', 'error');
    },
  });

  const fuzzMutation = useMutation({
    mutationFn: () =>
      workbenchApi.fuzz({
        url: fuzzUrl || undefined,
        method: 'GET',
        kinds: ['sqli', 'xss', 'idor'],
        max_requests: 24,
      }),
    onSuccess: (data) => setFuzzResult(JSON.stringify(data, null, 2)),
  });

  const findingOptions = useMemo(() => {
    const rows = findingsQuery.data || [];
    return rows.map((f, i) => ({
      ...f,
      scan_id: scanId,
      finding_index: typeof f.finding_index === 'number' ? f.finding_index : i,
    }));
  }, [findingsQuery.data, scanId]);

  if (scanQuery.isLoading || !scanQuery.data) {
    return (
      <div className="flex justify-center py-12">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  const pipeline = pipelineMutation.data;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Analysis', 'Workbench', 'Detail']}
        title="Workbench"
        subtitle={`${scanQuery.data.target} · ${scanId}`}
        actions={
          <>
          <NeonButton variant="secondary" size="sm" onClick={() => router.push('/analysis')}>
            <ArrowLeft className="w-4 h-4 mr-2" />
            All scans
          </NeonButton>
          <NeonButton
            size="sm"
            onClick={() => pipelineMutation.mutate()}
            isLoading={pipelineMutation.isPending}
          >
            <Play className="w-4 h-4 mr-2" />
            Run full pipeline
          </NeonButton>
          <NeonButton
            variant="secondary"
            size="sm"
            onClick={() => activeScanMutation.mutate()}
            isLoading={activeScanMutation.isPending}
          >
            <Play className="w-4 h-4 mr-2" />
            Run active OWASP scan
          </NeonButton>
          <NeonButton
            variant="secondary"
            size="sm"
            onClick={async () => {
              const b = await workbenchApi.exportBundle(scanId);
              const blob = new Blob([b.json], { type: 'application/json' });
              const a = document.createElement('a');
              a.href = URL.createObjectURL(blob);
              a.download = `workbench-${scanId}.json`;
              a.click();
              URL.revokeObjectURL(a.href);
            }}
          >
            <Download className="w-4 h-4 mr-2" />
            Export JSON
          </NeonButton>
          <HackerOneDraft scanId={scanId} findings={findingOptions} />
          <Link href={`/findings`}>
            <NeonButton variant="secondary" size="sm">
              Findings list
            </NeonButton>
          </Link>
          </>
        }
      />

      <GlassCard>
        <h2 className="text-lg font-heading text-text-primary mb-1">Authorization for the active OWASP scan</h2>
        <p className="text-xs text-text-secondary mb-3">
          Applies to &quot;Run active OWASP scan&quot; only.
        </p>
        <CampaignScope scope={campaignScope} />
      </GlassCard>

      {pipeline?.stages && (
        <GlassCard>
          <h2 className="text-lg font-heading text-text-primary mb-3">Pipeline</h2>
          <p className="text-xs text-text-secondary mb-2">
            {pipeline.run_id != null && pipeline.run_id !== '' && (
              <span className="font-code mr-2">run_id: {pipeline.run_id}</span>
            )}
            Elapsed {pipeline.elapsed_seconds}s · Report {pipeline.report_error ? 'error' : 'ok'}
          </p>
          <ul className="space-y-2 text-sm">
            {pipeline.stages.map((s) => (
              <li key={s.name} className="flex items-center gap-2">
                <HolographicBadge label={s.status} variant="status" />
                <span className="text-text-primary font-medium">{s.name}</span>
              </li>
            ))}
          </ul>
          {pipeline.report && !pipeline.report_error && (
            <NeonButton
              className="mt-4"
              variant="secondary"
              size="sm"
              onClick={() => {
                const blob = new Blob([pipeline.report as string], { type: 'text/html' });
                const a = document.createElement('a');
                a.href = URL.createObjectURL(blob);
                a.download = `report-${scanId}.html`;
                a.click();
                URL.revokeObjectURL(a.href);
              }}
            >
              Download HTML report
            </NeonButton>
          )}
          {pipeline.report_error && (
            <p className="text-amber-400 text-sm mt-2">{pipeline.report_error}</p>
          )}
        </GlassCard>
      )}

      {pipelineMutation.error ? (
        <GlassCard className="border-amber-400/30 bg-amber-400/10">
          <h2 className="text-lg font-heading text-amber-100 mb-2">Pipeline did not run active tests</h2>
          <p className="text-sm text-amber-100/80">
            {(pipelineMutation.error as Error).message ||
              'Workbench analyzes scan evidence. Start an active OWASP scan first, then run this pipeline.'}
          </p>
        </GlassCard>
      ) : null}

      <PipelineRuns
        scanId={scanId}
        runs={runsQuery.data?.runs ?? []}
        isLoading={runsQuery.isLoading}
        error={runsQuery.error}
      />

      {graphQuery.data && (
        <GlassCard>
          <h2 className="text-lg font-heading text-text-primary mb-2">Attack graph</h2>
          <AttackGraph3DView
            graph={graphQuery.data}
            scanId={scanId}
            selectedFindingIndex={findingIndex}
          />
        </GlassCard>
      )}

      <GlassCard>
        <h2 className="text-lg font-heading text-text-primary mb-3">Validation (all findings)</h2>
        {validationAllQuery.isLoading && <p className="text-text-secondary text-sm">Loading…</p>}
        {validationAllQuery.data && (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="text-text-secondary border-b border-veil/10">
                  <th className="py-2 pr-4">#</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2">Reasons</th>
                </tr>
              </thead>
              <tbody>
                {(validationAllQuery.data.results ?? []).map((r) => (
                  <tr key={r.finding_index} className="border-b border-veil/5">
                    <td className="py-2 pr-4 font-code">{r.finding_index}</td>
                    <td className="py-2 pr-4">
                      {r.status === 'VERIFIED' ? (
                        <span className="text-success">VERIFIED</span>
                      ) : r.status === 'LIKELY' ? (
                        <span className="text-warning">LIKELY</span>
                      ) : (
                        <span className="text-error">NOT VERIFIED</span>
                      )}
                    </td>
                    <td className="py-2 text-text-secondary">
                      {(r.reasons || []).join(', ') || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </GlassCard>

      <GlassCard>
        <h2 className="text-lg font-heading text-text-primary mb-3">API fuzz (authorized targets)</h2>
        <div className="flex flex-wrap gap-2 items-end">
          <input
            className="flex-1 min-w-[240px] bg-shade/40 border border-veil/10 rounded px-3 py-2 text-sm font-code text-text-primary"
            placeholder="https://target/api/user?id=123"
            value={fuzzUrl}
            onChange={(e) => setFuzzUrl(e.target.value)}
          />
          <NeonButton
            size="sm"
            onClick={() => fuzzMutation.mutate()}
            isLoading={fuzzMutation.isPending}
            disabled={!fuzzUrl}
          >
            Fuzz
          </NeonButton>
        </div>
        {fuzzResult && (
          <pre className="mt-4 text-xs font-code bg-shade/30 p-4 rounded-lg overflow-auto max-h-96 text-text-secondary">
            {fuzzResult}
          </pre>
        )}
      </GlassCard>

      <ExploitsBundlePanel key={`exploits-${scanId}`} scanId={scanId} />

      <GlassCard>
        <h2 className="text-lg font-heading text-text-primary mb-3">Finding workbench</h2>
        <label className="block text-xs text-text-secondary mb-2">
          Finding
          <select
            className="mt-1 block w-full max-w-md bg-shade/40 border border-veil/10 rounded px-2 py-2 text-text-primary text-sm"
            value={findingIndex}
            onChange={(e) => setFindingIndex(parseInt(e.target.value, 10))}
          >
            {findingOptions.map((f) => (
              <option key={f.finding_index} value={f.finding_index}>
                #{f.finding_index} — {f.vulnerability}
              </option>
            ))}
          </select>
        </label>
        {findingOptions.length > 0 && (
          <WorkbenchTabs scanId={scanId} findingIndex={findingIndex} />
        )}
        {findingOptions.length === 0 && (
          <p className="text-text-secondary text-sm">No findings for this scan.</p>
        )}
      </GlassCard>

      {!findingsQuery.isLoading && (
        <SecretProbePanel scanId={scanId} findingIndex={findingIndex} hasFindings={findingOptions.length > 0} />
      )}
    </div>
  );
}
