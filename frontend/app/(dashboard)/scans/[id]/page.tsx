'use client';

import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useScan } from '@/lib/hooks/useScans';
import { useWebSocket } from '@/lib/hooks/useWebSocket';
import { useAuthStore } from '@/lib/store/authStore';
import { NeonButton } from '@/components/ui/NeonButton';
import { ScanProgressCard } from '@/components/features/scans/ScanProgressCard';
import { EndpointConsole } from '@/components/features/scans/EndpointConsole';
import {
  Card,
  EmptyBlock,
  SEVERITY_ORDER,
  SeverityBar,
  SeverityChip,
  SeverityCounts,
  StatusDot,
  Tag,
} from '@/components/features/scans/TriageKit';
import { ConsoleHeader, Pill, PipelineFlow, type PipelineStage } from '@/components/console';
import { LogViewer } from '@/components/visualizations/LogViewer';
import { useUIStore } from '@/lib/store/uiStore';
import { scansApi } from '@/lib/api/scans';
import { formatDate, formatDuration, formatRelativeTime, renderText } from '@/lib/utils/formatters';
import { ControlFlowGraph, ScanDetail } from '@/types';
import { Pause, Play, X, KeyRound, CheckCircle2, AlertTriangle, Loader2, Download, Sparkles, Radar, Crosshair, ShieldAlert, Bug, FileText, SearchX } from 'lucide-react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { use, useMemo, useState } from 'react';

type ScanTab = 'overview' | 'findings' | 'endpoints' | 'timeline' | 'intel';
const ACTIVE_TEST_CLASSES = [
  'XSS',
  'SQLi',
  'CSP bypass',
  'Content spoofing',
  'CSRF',
  'Clickjacking',
  'Security misconfig',
  'Component/version',
  'GraphQL',
  'WebSocket',
  'OWASP YAML templates',
  'Continuous queue',
  'Recon-to-queue',
  'CVE / ExploitDB correlation',
  'Feed CVE / KEV intel',
  'Air-gapped ML model',
  'Local digital worker',
  'Safe PoC replay',
  'Safe SSRF simulation',
  'IDOR role diff',
  'CVSS severity',
];

function toLogLevel(level?: string): 'debug' | 'info' | 'warning' | 'error' | 'critical' {
  const normalized = String(level || 'info').toLowerCase();
  if (normalized === 'debug') return 'debug';
  if (normalized === 'warning') return 'warning';
  if (normalized === 'error' || normalized === 'failed') return 'error';
  if (normalized === 'critical') return 'critical';
  return 'info';
}

// Maps job.progress.auth.outcome values set by
// Orchestrator._run_auto_auth_phase / _run_browser_auth_phase
// (siorf/controller/orchestrator.py) to a user-facing explanation - kept
// in sync with the `outcome` strings those methods actually set.
function describeAuthFailure(outcome?: string | null): string {
  switch (outcome) {
    case 'no_login_form_found':
      return 'Could not find a login page on this target.';
    case 'detected_login_url_out_of_scope':
      return 'The detected login page is outside the authorized scope, so login was not attempted.';
    case 'browser_unavailable':
      return 'Automatic login requires the server-side browser engine, which is not available.';
    case 'missing_credentials':
      return 'Username or password was not provided.';
    case 'credential_decryption_failed':
      return 'Stored credentials could not be decrypted.';
    case 'invalid_credentials_or_login_failed':
      return 'Login did not succeed - the credentials may be incorrect.';
    default:
      return 'Login was not completed.';
  }
}

export default function ScanDetailPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const router = useRouter();
  const { scan, isLoading, pause, resume, cancel, isPausing, isResuming, isCancelling } =
    useScan(params.id);
  const { accessToken } = useAuthStore();
  const addToast = useUIStore((state) => state.addToast);
  const queryClient = useQueryClient();

  const [realTimeProgress, setRealTimeProgress] = useState<number | null>(null);
  const [liveProgress, setLiveProgress] = useState<any>(null);
  const [showAllFindings, setShowAllFindings] = useState(false);
  const [tab, setTab] = useState<ScanTab>('overview');
  const [liveLogLines, setLiveLogLines] = useState<Array<{ timestamp: string; level: 'debug' | 'info' | 'warning' | 'error' | 'critical'; message: string }>>([]);

  const handleDownloadPocx = async () => {
    try {
      const blob = await scansApi.downloadPocx(params.id);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `scan-${params.id}.pocx.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      addToast('POCX evidence pack downloaded', 'success');
    } catch (error: any) {
      addToast(error.message || 'Failed to download POCX pack', 'error');
    }
  };

  const { data: scanDetail } = useQuery<ScanDetail>({
    queryKey: ['scan', params.id, 'detail'],
    queryFn: () => scansApi.getDetail(params.id),
    enabled: !!scan,
    refetchInterval: scan?.status === 'running' || scan?.status === 'paused' ? 3000 : false,
  });

  const { data: progressDetails } = useQuery({
    queryKey: ['scan', params.id, 'progress'],
    queryFn: () => scansApi.getProgress(params.id),
    enabled: !!scan && (scan.status === 'running' || scan.status === 'paused'),
    refetchInterval: (query) => {
      const data = query.state.data;
      return data && (data.status === 'running' || data.status === 'paused') ? 2000 : false;
    },
  });

  const { data: progressSummary } = useQuery({
    queryKey: ['scan', params.id, 'progress-summary'],
    queryFn: () => scansApi.getProgressSummary(params.id),
    enabled: !!scan && (scan.status === 'running' || scan.status === 'paused'),
    refetchInterval: (query) => {
      const data = query.state.data;
      return data && (data.status === 'running' || data.status === 'paused') ? 2000 : false;
    },
  });

  const invalidateScanQueries = () => {
    queryClient.invalidateQueries({ queryKey: ['scan', params.id] });
    queryClient.invalidateQueries({ queryKey: ['scan', params.id, 'detail'] });
    queryClient.invalidateQueries({ queryKey: ['scan', params.id, 'progress'] });
    queryClient.invalidateQueries({ queryKey: ['scan', params.id, 'progress-summary'] });
    queryClient.invalidateQueries({ queryKey: ['scans'] });
  };

  const { isConnected } = useWebSocket({
    channel: `scan-${params.id}`,
    endpoint: `/ws/scans/${params.id}`,
    token: accessToken || '',
    events: {
      progress: (message: any) => {
        const payload = message.data || {};
        const prog = payload.progress || {};
        setLiveProgress(prog);

        let pct = 0;
        if (prog.phase === 'completed') pct = 100;
        else if (prog.phase === 'reporting') pct = 90;
        else if (prog.phase === 'exploitation') pct = 80;
        else if (prog.phase === 'detection') pct = 70;
        else if (prog.phase === 'attack') {
          const executed = prog.attack?.tests_executed || 0;
          pct = Math.min(65, 30 + (executed / 10));
        } else if (prog.phase === 'discovery') {
          const crawled = prog.discovery?.pages_crawled || 0;
          pct = Math.min(25, 5 + (crawled / 2));
        }

        setRealTimeProgress(Math.round(pct));
        invalidateScanQueries();
      },
      findings: () => {
        invalidateScanQueries();
      },
      completed: () => {
        addToast('Scan completed', 'success');
        setRealTimeProgress(100);
        invalidateScanQueries();
      },
      failed: (message: any) => {
        addToast(`Scan failed: ${message.data?.error || 'Unknown error'}`, 'error');
        invalidateScanQueries();
      },
    },
    autoConnect: !!accessToken && !!scan && (scan.status === 'running' || scan.status === 'paused'),
  });

  // Live log stream (/ws/scans/{id}/logs). The "Timeline" tab's LogViewer already polls
  // scanDetail.timeline on a 3s interval as a fallback, so lines render even if this
  // socket never connects or drops - liveLogsConnected drives the connection indicator.
  const { isConnected: liveLogsConnected } = useWebSocket({
    channel: `scan-${params.id}-logs`,
    endpoint: `/ws/scans/${params.id}/logs`,
    token: accessToken || '',
    events: {
      log: (message: any) => {
        const data = message.data || {};
        setLiveLogLines((prev) => [
          ...prev.slice(-199),
          {
            timestamp: formatDate(Date.now(), 'HH:mm:ss'),
            level: toLogLevel(data.level),
            message: String(data.message || ''),
          },
        ]);
      },
    },
    autoConnect: !!accessToken && !!scan && (scan.status === 'running' || scan.status === 'paused'),
  });

  const progress =
    progressSummary?.percentage ??
    (realTimeProgress !== null ? realTimeProgress : scan?.progress || 0);

  const authProgress =
    liveProgress?.auth || progressDetails?.progress_details?.progress?.auth || scan?.progressData?.auth;

  const detailStats = scanDetail?.stats || {};
  // Role labels discovered post-login by AuthHandler.probe_self_profile
  // (siorf/discovery/auth_handler.py) - orchestrator.py persists this into
  // job.stats.auth_session (name/login_verified/metadata only, never the
  // session's actual headers/cookies).
  const authSession = detailStats?.auth_session as
    | { name?: string; login_verified?: boolean; metadata?: Record<string, any> }
    | undefined;
  const currentEndpoint = scanDetail?.endpoints?.current;
  const findings = useMemo(() => scanDetail?.findings || [], [scanDetail?.findings]);

  const controlFlowGraph = useMemo<ControlFlowGraph | null>(() => {
    if (!scan) {
      return null;
    }

    const progressSource = liveProgress || progressDetails?.progress_details?.progress || scan.progressData || {};
    const findingsCount = Number(
      scanDetail?.coverage?.findings_count ??
      progressDetails?.statistics?.findings_count ??
      progressSource?.detection?.findings_count ??
      progressSource?.attack?.vulnerabilities_found ??
      scan?.findings_count ??
      0
    );
    const testsExecuted = Number(
      scanDetail?.coverage?.tests_executed ??
      progressDetails?.statistics?.tests_executed ??
      progressSource?.attack?.tests_executed ??
      scan.stats?.completed_tests ??
      0
    );
    const endpointsDiscovered = Number(
      scanDetail?.endpoints?.total_discovered ??
      progressDetails?.statistics?.endpoints_discovered ??
      progressSource?.discovery?.endpoints_found ??
      0
    );
    const pocsGenerated = Number(
      detailStats?.pocs_generated ??
      progressDetails?.statistics?.pocs_generated ??
      progressSource?.exploitation?.pocs_generated ??
      0
    );

    const nodes: ControlFlowGraph['nodes'] = [
      { id: 'target', address: 0x1000, type: 'function', label: scan.target },
      { id: 'discovery', address: 0x1100, type: 'function', label: `Discovery (${endpointsDiscovered})` },
      { id: 'attack', address: 0x1200, type: 'function', label: `Attack (${testsExecuted})` },
      { id: 'detection', address: 0x1300, type: 'function', label: `Detection (${findingsCount})` },
      { id: 'reporting', address: 0x1400, type: 'function', label: `Reporting (${pocsGenerated})` },
    ];

    const edges: ControlFlowGraph['edges'] = [
      { from: 'target', to: 'discovery', type: 'call' },
      { from: 'discovery', to: 'attack', type: 'call' },
      { from: 'attack', to: 'detection', type: 'call' },
      { from: 'detection', to: 'reporting', type: 'call' },
    ];

    if (findingsCount > 0) {
      nodes.push({
        id: 'findings',
        address: 0x1350,
        type: 'basic_block',
        label: `${findingsCount} Findings`,
      });
      edges.push({ from: 'detection', to: 'findings', type: 'jump' });
      edges.push({ from: 'findings', to: 'reporting', type: 'return' });
    }

    return { nodes, edges };
  }, [detailStats?.pocs_generated, liveProgress, progressDetails?.progress_details?.progress, progressDetails?.statistics, scan, scanDetail?.coverage?.findings_count, scanDetail?.coverage?.tests_executed, scanDetail?.endpoints?.total_discovered]);

  const currentFindingsCount =
    scanDetail?.coverage?.findings_count ||
    progressDetails?.statistics?.findings_count ||
    liveProgress?.detection?.findings_count ||
    liveProgress?.attack?.vulnerabilities_found ||
    scan?.findings_count ||
    0;

  // The backend reports a phase as "pending" whenever it never wrote a status for it,
  // even on a finished scan. Once the scan itself is completed every phase has run;
  // running/paused/failed/cancelled scans keep their real (possibly pending) phase status.
  const effectivePhaseStatus = (_key: string, status?: string): 'running' | 'completed' | 'failed' | 'pending' => {
    if (status === 'running' || status === 'completed' || status === 'failed') return status;
    return scan?.status === 'completed' ? 'completed' : 'pending';
  };

  const currentTestsExecuted =
    scanDetail?.coverage?.tests_executed ||
    progressDetails?.statistics?.tests_executed ||
    liveProgress?.attack?.tests_executed ||
    scan?.stats?.completed_tests ||
    0;
  const attackProgress = progressDetails?.progress_details?.progress?.attack || liveProgress?.attack || {};
  const totalTests =
    scanDetail?.coverage?.total_tests ||
    progressDetails?.statistics?.total_tests ||
    detailStats?.total_tests ||
    0;
  const endpointsCompleted =
    progressDetails?.statistics?.endpoints_completed ||
    attackProgress?.endpoints_completed ||
    0;
  const totalEndpoints =
    progressDetails?.statistics?.total_endpoints ||
    attackProgress?.total_endpoints ||
    scanDetail?.endpoints?.total_tested ||
    scanDetail?.endpoints?.total_discovered ||
    0;
  const liveCurrentEndpoint =
    progressDetails?.progress_details?.progress?.attack?.current_endpoint ||
    attackProgress?.current_endpoint ||
    currentEndpoint?.url ||
    scanDetail?.endpoints?.current_url ||
    '';
  const liveCurrentEndpointText = renderText(liveCurrentEndpoint, 'Preparing next endpoint...');
  const exploitDbCandidatesSeen =
    progressDetails?.statistics?.exploitdb_candidates_seen ||
    attackProgress?.exploitdb_candidates_seen ||
    detailStats?.exploitdb_candidates_seen ||
    0;
  const exploitDbGuidedTests =
    progressDetails?.statistics?.exploitdb_guided_tests_executed ||
    attackProgress?.exploitdb_guided_tests_executed ||
    detailStats?.exploitdb_guided_tests_executed ||
    0;
  const continuousQueueAdded =
    progressDetails?.statistics?.continuous_queue_added ||
    attackProgress?.continuous_queue_added ||
    detailStats?.continuous_queue_added ||
    0;
  const toCount = (value: unknown): number => {
    if (Array.isArray(value)) return value.length;
    const numeric = Number(value);
    return Number.isFinite(numeric) ? numeric : 0;
  };
  const queuedEndpoints =
    toCount(progressDetails?.statistics?.queued_endpoints) ||
    toCount(attackProgress?.queued_endpoints) ||
    totalEndpoints ||
    0;
  const feedIntelRecords =
    progressDetails?.statistics?.feed_intel_records ||
    attackProgress?.feed_intel_records ||
    detailStats?.feed_intel_records ||
    detailStats?.feed_intel_sync?.records ||
    0;
  const feedIntelMatches = findings.filter((finding: any) => finding.feed_intelligence || finding.known_exploited).length;
  const rulepackTemplates =
    progressDetails?.statistics?.rulepack_templates ||
    attackProgress?.rulepack_templates ||
    detailStats?.rulepack_templates ||
    detailStats?.rulepack_sync?.templates ||
    0;
  const proofBackedFindings = findings.filter((finding: any) => finding.evidence?.proof_type || finding.evidence?.evidence_type || finding.poc_verified).length;
  const hiddenPathEndpoints = (scanDetail?.endpoints?.discovered || []).filter((endpoint) => {
    const source = `${endpoint.source || ''} ${endpoint.context || ''}`.toLowerCase();
    return source.includes('directory') || source.includes('dir_') || source.includes('recon_directory');
  });
  const reconOpenPorts = scanDetail?.stats?.recon_open_ports || [];

  let statusText =
    progressSummary?.message ||
    (scan?.status === 'completed'
      ? 'Scan completed successfully'
      : scan?.status === 'failed'
        ? 'Scan failed'
        : scan?.status === 'cancelled'
          ? 'Scan cancelled'
          : scan?.status === 'paused'
            ? 'Scan paused'
            : 'Scan in progress...');

  if (!progressSummary && liveProgress) {
    if (liveProgress.phase === 'discovery') {
      statusText = `Crawling target... ${liveProgress.discovery?.pages_crawled || 0} pages crawled`;
    } else if (liveProgress.phase === 'attack') {
      statusText = `Testing endpoints... ${liveProgress.attack?.tests_executed || 0} tests executed`;
    } else if (liveProgress.phase === 'detection') {
      statusText = 'Validating findings...';
    } else if (liveProgress.phase === 'completed') {
      statusText = 'Scan completed successfully';
    }
  }

  if (currentEndpoint?.url) {
    statusText = `${renderText(statusText)} ${renderText(currentEndpoint.url)}`;
  }

  const timelineLogs = (scanDetail?.timeline || []).map((event) => ({
    timestamp: formatDate(event.created_at * 1000, 'HH:mm:ss'),
    level: toLogLevel(event.level),
    message: event.message,
    source: event.job_id,
  }));

  const handlePause = async () => {
    try {
      await pause();
      addToast('Scan paused', 'success');
    } catch (error: any) {
      addToast(error.message || 'Failed to pause scan', 'error');
    }
  };

  const handleResume = async () => {
    try {
      await resume();
      addToast('Scan resumed', 'success');
    } catch (error: any) {
      addToast(error.message || 'Failed to resume scan', 'error');
    }
  };

  const handleCancel = async () => {
    if (!confirm('Are you sure you want to cancel this scan?')) return;
    try {
      await cancel();
      addToast('Scan cancelled', 'success');
      router.push('/scans');
    } catch (error: any) {
      addToast(error.message || 'Failed to cancel scan', 'error');
    }
  };


  if (isLoading) {
    return (
      <div className="console-stack" aria-busy="true" aria-label="Loading scan">
        <div className="tz-strip">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="tz-strip-cell">
              <span className="tz-skel" style={{ width: '50%' }} />
              <span className="tz-skel" style={{ width: '70%', height: 18, marginTop: 10 }} />
            </div>
          ))}
        </div>
        <div className="tz-card">
          <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {Array.from({ length: 6 }).map((_, i) => (
              <span key={i} className="tz-skel" style={{ width: `${90 - i * 8}%` }} />
            ))}
          </div>
        </div>
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="tz-card">
        <EmptyBlock icon={SearchX} title="Scan not found" text="This scan may have been deleted, or the link is incorrect.">
          <NeonButton onClick={() => router.push('/scans')}>Back to Scans</NeonButton>
        </EmptyBlock>
      </div>
    );
  }
  const statusKeyNow = String(scan.status);
  const isActive = scan.status === 'running' || scan.status === 'paused';
  const sevBreakdown = (scanDetail?.coverage?.severity_breakdown || {}) as Record<string, number>;
  const tc = scanDetail?.target_context ?? scan.target_context;
  const hasTc = Boolean(tc && (tc.label || tc.host_ip || tc.host_mac));
  const durationSeconds = Number(detailStats?.duration) || 0;
  const endpointsDiscoveredCount = scanDetail?.endpoints?.total_discovered ?? detailStats?.endpoints_discovered ?? 0;
  const endpointsTestedCount = scanDetail?.endpoints?.total_tested ?? scanDetail?.endpoints?.tested?.length ?? 0;
  const methodEntries = Object.entries(scanDetail?.endpoints?.methods || {});
  const sourceEntries = Object.entries(scanDetail?.endpoints?.sources || {});
  const sourceMax = Math.max(1, ...sourceEntries.map(([, n]) => Number(n) || 0));
  const hasIntel = Boolean(
    detailStats?.exploit_chains?.length ||
      detailStats?.sca_summary ||
      detailStats?.postman_endpoints ||
      detailStats?.openapi_endpoints ||
      detailStats?.graphql_operations ||
      scanDetail?.ai_scan_review ||
      scanDetail?.pocx_summary?.generated ||
      scanDetail?.pocx_pack?.cards?.length ||
      detailStats?.recon_asn_ranges?.length ||
      detailStats?.recon_whois_info
  );
  const tabs: { id: ScanTab; label: string; n?: number }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'findings', label: 'Findings', n: Number(currentFindingsCount) || findings.length },
    { id: 'endpoints', label: 'Endpoints', n: Number(endpointsDiscoveredCount) || undefined },
    { id: 'timeline', label: 'Timeline', n: timelineLogs.length || undefined },
    ...(hasIntel ? [{ id: 'intel' as ScanTab, label: 'Intelligence' }] : []),
  ];
  const meterColor = scan.status === 'failed' ? 'var(--red)' : scan.status === 'paused' ? 'var(--amber)' : scan.status === 'completed' ? 'var(--green)' : 'var(--accent)';

  const phaseStatus = (key: string): PipelineStage['status'] => {
    const p = (scanDetail?.phases || []).find((x: any) => x.key === key);
    if (p) return effectivePhaseStatus(key, p.status);
    if (scan.status === 'completed') return 'completed';
    if (scan.status === 'failed') return 'failed';
    return 'pending';
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Scans', 'Detail']}
        title={scan.target}
        subtitle={
          <>
            Created {formatDate(scan.created_at)}
            {durationSeconds ? ` · Duration ${formatDuration(detailStats.duration)}` : ''}
            {hasTc && tc ? (
              <>
                {' · '}
                {tc.label ? `${tc.label} ` : ''}
                {tc.host_ip ? `IP ${tc.host_ip} ` : ''}
                {tc.host_mac ? `MAC ${tc.host_mac}` : ''}
              </>
            ) : null}
          </>
        }
        pills={
          <>
            <Pill tone={scan.status === 'running' ? 'accent' : 'default'} dot>
              <span className="capitalize">{scan.status}</span>
            </Pill>
            {isConnected && (
              <Pill tone="live" dot>
                Live connected
              </Pill>
            )}
          </>
        }
        actions={
          <>
            {scan.status === 'running' && (
              <NeonButton variant="secondary" onClick={handlePause} isLoading={isPausing} disabled={isPausing}>
                <Pause className="w-4 h-4 mr-2" />
                Pause
              </NeonButton>
            )}
            {scan.status === 'paused' && (
              <NeonButton variant="secondary" onClick={handleResume} isLoading={isResuming} disabled={isResuming}>
                <Play className="w-4 h-4 mr-2" />
                Resume
              </NeonButton>
            )}
            {(scan.status === 'running' || scan.status === 'paused') && (
              <NeonButton variant="danger" onClick={handleCancel} isLoading={isCancelling} disabled={isCancelling}>
                <X className="w-4 h-4 mr-2" />
                Cancel
              </NeonButton>
            )}
          </>
        }
      />

      {/* Summary strip */}
      <div className="tz-strip" aria-label="Scan summary">
        <div className="tz-strip-cell" data-st={statusKeyNow}>
          <div className="tz-strip-label">Status</div>
          <div className="tz-strip-value is-sm" style={{ marginTop: 8 }}>
            <StatusDot status={scan.status} />
          </div>
          <div className="tz-strip-sub" title={renderText(statusText)}>
            {progressSummary?.phase && isActive ? `Phase: ${progressSummary.phase}` : scan.status === 'completed' ? 'All phases finished' : renderText(statusText).slice(0, 48)}
          </div>
        </div>
        <div className="tz-strip-cell" data-st={statusKeyNow}>
          <div className="tz-strip-label">Progress</div>
          <div className="tz-strip-value">{Math.round(progress)}%</div>
          <div className="tz-meter" style={{ marginTop: 7, ['--st' as string]: meterColor }}>
            <i style={{ width: `${Math.min(100, Math.max(0, progress))}%` }} />
          </div>
        </div>
        <div className="tz-strip-cell">
          <div className="tz-strip-label">Findings</div>
          <div className="tz-strip-value">{currentFindingsCount}</div>
          <SeverityCounts counts={sevBreakdown} />
        </div>
        <div className="tz-strip-cell">
          <div className="tz-strip-label">Tests executed</div>
          <div className="tz-strip-value">
            {Number(currentTestsExecuted).toLocaleString()}
            {totalTests ? <span className="tz-muted" style={{ fontSize: 13, fontWeight: 400 }}> / {Number(totalTests).toLocaleString()}</span> : null}
          </div>
          <div className="tz-strip-sub">{continuousQueueAdded ? `${continuousQueueAdded} queued by recon` : 'Active checks'}</div>
        </div>
        <div className="tz-strip-cell">
          <div className="tz-strip-label">Endpoints</div>
          <div className="tz-strip-value">
            {endpointsTestedCount}
            <span className="tz-muted" style={{ fontSize: 13, fontWeight: 400 }}> / {endpointsDiscoveredCount}</span>
          </div>
          <div className="tz-strip-sub">Tested / discovered</div>
        </div>
        <div className="tz-strip-cell">
          <div className="tz-strip-label">Duration</div>
          <div className="tz-strip-value">{durationSeconds ? formatDuration(detailStats.duration) : '-'}</div>
          <div className="tz-strip-sub" title={formatDate(scan.created_at, 'PPpp')}>
            Started {formatRelativeTime(scan.created_at)}
          </div>
        </div>
      </div>

      {isActive && progressSummary ? (
        <ScanProgressCard
          percentage={progressSummary.percentage}
          message={statusText}
          status={progressSummary.status}
          phase={progressSummary.phase}
          statistics={progressDetails?.statistics}
        />
      ) : null}

      {authProgress && authProgress.status && authProgress.status !== 'pending' ? (
        <div
          className="tz-note"
          role="status"
          data-tone={authProgress.status === 'failed' ? 'red' : authProgress.status === 'success' ? 'green' : undefined}
          style={{ display: 'flex', gap: 12, alignItems: 'flex-start' }}
        >
          <div style={{ marginTop: 1 }}>
            {authProgress.status === 'success' ? (
              <CheckCircle2 className="h-4 w-4" style={{ color: 'var(--green)' }} />
            ) : authProgress.status === 'failed' ? (
              <AlertTriangle className="h-4 w-4" style={{ color: 'var(--red)' }} />
            ) : authProgress.status === 'detecting' || authProgress.status === 'logging_in' ? (
              <Loader2 className="h-4 w-4 animate-spin" style={{ color: 'var(--accent)' }} />
            ) : (
              <KeyRound className="h-4 w-4" />
            )}
          </div>
          <div style={{ minWidth: 0, flex: 1 }}>
            <div style={{ fontWeight: 600, color: 'rgb(var(--c-text))' }}>
              {authProgress.status === 'detecting' && 'Looking for a login page on the target...'}
              {authProgress.status === 'logging_in' &&
                (authProgress.detected_login_url ? `Logging in at ${authProgress.detected_login_url}...` : 'Logging in...')}
              {authProgress.status === 'success' &&
                `Logged in${authProgress.detected_login_url ? ` at ${authProgress.detected_login_url}` : ''} - scanning the authenticated session.`}
              {authProgress.status === 'failed' && describeAuthFailure(authProgress.outcome)}
            </div>
            {authProgress.status === 'failed' && <div style={{ marginTop: 2 }}>The scan is continuing unauthenticated.</div>}
            {authSession?.metadata && Object.keys(authSession.metadata).length > 0 && (
              <div className="tz-group" style={{ marginTop: 8 }}>
                <span className="tz-muted">Session role:</span>
                {Object.entries(authSession.metadata)
                  .filter(([key]) => key !== '_self_profile_endpoint')
                  .map(([key, value]) => (
                    <Tag key={key}>
                      <span className="tz-mono">
                        {key}: {String(value)}
                      </span>
                    </Tag>
                  ))}
              </div>
            )}
          </div>
        </div>
      ) : authSession?.metadata && Object.keys(authSession.metadata).length > 0 ? (
        <div className="tz-note" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <KeyRound className="h-4 w-4" />
          <strong style={{ color: 'rgb(var(--c-text))' }}>Authenticated session</strong>
          {Object.entries(authSession.metadata)
            .filter(([key]) => key !== '_self_profile_endpoint')
            .map(([key, value]) => (
              <Tag key={key}>
                <span className="tz-mono">
                  {key}: {String(value)}
                </span>
              </Tag>
            ))}
        </div>
      ) : null}

      <div className="tz-tabs" role="tablist" aria-label="Scan sections">
        {tabs.map((t) => (
          <button key={t.id} type="button" role="tab" id={`scan-tab-${t.id}`} aria-selected={tab === t.id} aria-controls={`scan-panel-${t.id}`} className="tz-tab" onClick={() => setTab(t.id)}>
            {t.label}
            {t.n !== undefined && <span className="tz-n">{t.n}</span>}
          </button>
        ))}
      </div>

      <div role="tabpanel" id={`scan-panel-${tab}`} aria-labelledby={`scan-tab-${tab}`} className="tz-stack">
        {tab === 'overview' && (
          <>
            {scan.status === 'running' && (progressSummary?.phase === 'attack' || progressDetails?.phase === 'attack') && (
              <Card
                title="Active attack phase"
                icon={Crosshair}
                sub="Findings appear after detection validates attack responses."
                aside={<Tag tone="accent">Active testing</Tag>}
              >
                <p className="tz-mono tz-ellipsis" style={{ color: 'var(--accent)', marginBottom: 12 }} title={liveCurrentEndpointText}>
                  {liveCurrentEndpointText}
                </p>
                <div className="tz-grid-stats">
                  {[
                    ['Tests executed', currentTestsExecuted],
                    ['Total planned', totalTests || '...'],
                    ['Endpoints', `${endpointsCompleted}/${totalEndpoints || '...'}`],
                    ['Candidates', attackProgress?.vulnerabilities_found || currentFindingsCount || 0],
                    ['EDB matches', exploitDbCandidatesSeen],
                    ['EDB probes', exploitDbGuidedTests],
                    ['Queue added', continuousQueueAdded],
                    ['Queued endpoints', queuedEndpoints || '...'],
                    ['Proof-backed', proofBackedFindings],
                  ].map(([label, value]) => (
                    <div key={String(label)} className="tz-mini">
                      <span>{label}</span>
                      <b>{value}</b>
                    </div>
                  ))}
                </div>
                {totalTests > 0 ? (
                  <div className="tz-meter" style={{ marginTop: 14, ['--st' as string]: 'var(--accent)' }}>
                    <i style={{ width: `${Math.min(100, (currentTestsExecuted / totalTests) * 100)}%` }} />
                  </div>
                ) : null}
              </Card>
            )}

            {controlFlowGraph && (
              <Card title="Execution pipeline" icon={Radar} sub={scanDetail?.endpoints?.current_url ? `Current endpoint: ${renderText(scanDetail.endpoints.current_url)}` : 'Live execution pipeline generated from scan progress, endpoint coverage, findings, and reporting state.'}>
                <PipelineFlow
                  stages={[
                    { key: 'discovery', label: 'Discovery', value: endpointsDiscoveredCount, icon: Radar, status: phaseStatus('discovery') },
                    { key: 'attack', label: 'Attack', value: currentTestsExecuted, icon: Crosshair, status: phaseStatus('attack') },
                    { key: 'detection', label: 'Detection', value: currentFindingsCount, icon: ShieldAlert, status: phaseStatus('detection') },
                    { key: 'exploitation', label: 'Exploitation', value: detailStats?.pocs_generated ?? proofBackedFindings ?? 0, icon: Bug, status: phaseStatus('exploitation') },
                    { key: 'reporting', label: 'Reporting', value: scan.status === 'completed' ? 'Ready' : '—', icon: FileText, status: phaseStatus('reporting') },
                  ]}
                />
                {scanDetail?.phases?.length ? (
                  <div className="tz-phases">
                    {scanDetail.phases.map((phase) => {
                      const phaseState = effectivePhaseStatus(phase.key, phase.status);
                      return (
                        <div key={phase.key} className="tz-phase">
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                            <strong>{phase.label}</strong>
                            <StatusDot status={phaseState} />
                          </div>
                          <p>{phase.summary || 'No activity recorded'}</p>
                        </div>
                      );
                    })}
                  </div>
                ) : null}
              </Card>
            )}

            <div className="tz-grid2">
              <Card title="Findings by severity" icon={ShieldAlert} aside={<span className="tz-muted">{currentFindingsCount} total</span>}>
                {Object.keys(sevBreakdown).length === 0 ? (
                  <p className="tz-muted" style={{ margin: 0 }}>
                    {scan.status === 'completed' ? 'Scan completed with no validated findings. Endpoint inventory and execution timeline are still available for verification.' : 'No validated findings yet.'}
                  </p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                    <SeverityBar counts={sevBreakdown} />
                    {SEVERITY_ORDER.filter((s) => sevBreakdown[s] !== undefined).map((s) => (
                      <div key={s} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                        <SeverityChip severity={s} />
                        <b style={{ fontVariantNumeric: 'tabular-nums' }}>{renderText(sevBreakdown[s], '0')}</b>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
              <Card title="Endpoint coverage" icon={Radar} aside={<span className="tz-muted">{scanDetail?.coverage?.total_tests ? `${scanDetail.coverage.tests_executed}/${scanDetail.coverage.total_tests} tests` : `${currentTestsExecuted} tests`}</span>}>
                <div className="tz-group" style={{ marginBottom: sourceEntries.length ? 12 : 0 }}>
                  {methodEntries.length === 0 && <span className="tz-muted">No endpoints recorded yet.</span>}
                  {methodEntries.map(([method, count]) => (
                    <Tag key={method}>
                      <span className="tz-mono">{method}</span>&nbsp;{renderText(count, '0')}
                    </Tag>
                  ))}
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                  {sourceEntries.map(([source, count]) => (
                    <div key={source}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5, marginBottom: 4 }}>
                        <span className="tz-muted">{source}</span>
                        <b style={{ fontVariantNumeric: 'tabular-nums' }}>{renderText(count, '0')}</b>
                      </div>
                      <div className="tz-meter" style={{ ['--st' as string]: 'var(--blue)' }}>
                        <i style={{ width: `${((Number(count) || 0) / sourceMax) * 100}%` }} />
                      </div>
                    </div>
                  ))}
                </div>
              </Card>
            </div>

            <Card
              title="Testing coverage"
              icon={ShieldAlert}
              sub={`Active checks run during the attack phase; detection confirms evidence, correlates CVE/ExploitDB candidates, then safe PoC replay marks findings confirmed or unconfirmed. Feed records loaded: ${feedIntelRecords || 'local cache'}.`}
            >
              <div className="tz-group">
                {ACTIVE_TEST_CLASSES.map((name) => (
                  <Tag key={name}>{name}</Tag>
                ))}
              </div>
              <div className="tz-grid-stats" style={{ marginTop: 14 }}>
                {[
                  ['Proof evidence', proofBackedFindings],
                  ['Feed matches', feedIntelMatches],
                  ['Rule templates', rulepackTemplates || 'local'],
                  ['Queue added', continuousQueueAdded],
                ].map(([label, value]) => (
                  <div key={String(label)} className="tz-mini">
                    <span>{label}</span>
                    <b>{value}</b>
                  </div>
                ))}
              </div>
            </Card>
          </>
        )}

        {tab === 'findings' && (
          <Card
            title="Findings"
            icon={ShieldAlert}
            bodyClass=""
            aside={
              <button type="button" className="tz-btn" onClick={() => router.push(`/findings?scan_id=${scan.id}`)}>
                View all
              </button>
            }
          >
            {currentFindingsCount > 0 || findings.length > 0 ? (
              <>
                {(showAllFindings ? findings : findings.slice(0, 10)).map((finding: any, index: number) => (
                  <Link
                    key={`${finding.vulnerability}-${finding.endpoint}-${index}`}
                    href={`/findings/${scan.id}/${index}`}
                    title="Open finding: PoC, request/response and manual confirm steps"
                    className="tz-list-row"
                  >
                    <div style={{ paddingTop: 1 }}>
                      <SeverityChip severity={finding.severity || 'medium'} />
                    </div>
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <span className="tz-cell-title" style={{ whiteSpace: 'normal' }}>
                        {renderText(finding.vulnerability || finding.type, 'Finding')}
                      </span>
                      <span className="tz-cell-sub tz-mono">{renderText(finding.endpoint, scan.target)}</span>
                      <div className="tz-group" style={{ marginTop: 6 }}>
                        {finding.poc && <Tag tone="accent">PoC</Tag>}
                        {(finding.exploitdb_matches?.length || 0) > 0 && <Tag tone="accent">EDB {finding.exploitdb_matches.length}</Tag>}
                        {(finding.cve_ids?.length || 0) > 0 && <Tag tone="red">CVE {finding.cve_ids.length}</Tag>}
                        {(finding.evidence?.proof_type || finding.evidence?.evidence_type) && (
                          <Tag tone="green">Proof {renderText(finding.evidence.proof_type || finding.evidence.evidence_type)}</Tag>
                        )}
                        {finding.evidence?.safe_simulation && <Tag tone="blue">Safe sim</Tag>}
                        {(finding.feed_intelligence || finding.known_exploited) && <Tag tone="accent">Feed intel</Tag>}
                        {(finding.feed_intelligence?.kev || finding.known_exploited) && <Tag tone="red">KEV</Tag>}
                        {finding.poc_verified && <Tag tone="green">Verified</Tag>}
                        {finding.deep_exploitation?.attempted && finding.deep_exploitation?.success && <Tag tone="red">Real-world impact confirmed</Tag>}
                        {(() => {
                          const llmVerdict = finding.evidence?.llm_verdict || finding.triage?.llm_verdict;
                          if (!llmVerdict) return null;
                          const tone = llmVerdict === 'confirmed' ? 'green' : llmVerdict === 'false_positive' ? undefined : 'accent';
                          const label = llmVerdict === 'confirmed' ? 'AI confirmed' : llmVerdict === 'false_positive' ? 'AI: likely FP' : 'AI: uncertain';
                          return (
                            <Tag tone={tone} title={renderText(finding.evidence?.llm_reason || finding.triage?.llm_reason)}>
                              {label}
                            </Tag>
                          );
                        })()}
                      </div>
                    </div>
                    <div className="tz-muted" style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 4, fontSize: 12, flex: 'none' }}>
                      <span className="tz-mono">{renderText(finding.method, 'GET')}</span>
                      <span style={{ color: 'var(--accent)' }}>Details &amp; PoC →</span>
                    </div>
                  </Link>
                ))}
                {findings.length > 10 && (
                  <div className="tz-foot" style={{ justifyContent: 'center' }}>
                    <button type="button" className="tz-btn" onClick={() => setShowAllFindings((v) => !v)}>
                      {showAllFindings ? 'Show fewer' : `Show all ${findings.length} findings`}
                    </button>
                  </div>
                )}
              </>
            ) : (
              <EmptyBlock
                icon={ShieldAlert}
                title={scan.status === 'completed' ? 'No validated findings' : 'No findings yet'}
                text={scan.status === 'completed' ? 'Scan completed with no validated findings. Endpoint inventory and execution timeline are still available for verification.' : 'Findings appear here once detection validates attack responses.'}
              />
            )}
          </Card>
        )}

        {tab === 'endpoints' && (
          <>
            {scanDetail ? (
              <EndpointConsole scanId={params.id} detail={scanDetail} onOpenFinding={(findingIndex) => router.push(`/findings/${params.id}/${findingIndex}`)} />
            ) : (
              <Card title="Endpoint map">
                <p className="tz-muted" style={{ margin: 0 }}>Loading endpoint inventory…</p>
              </Card>
            )}
            {scanDetail?.discovery?.pages?.length ? (
              <Card title="Crawler output" icon={Radar} aside={<span className="tz-muted">{scanDetail.discovery.pages.length} pages shown, {scanDetail.discovery.pages_crawled} crawled</span>} bodyClass="">
                <div className="tz-scroll" style={{ maxHeight: 320 }}>
                  {scanDetail.discovery.pages.map((page) => (
                    <div key={`${page.url}-${page.depth}`} className="tz-list-row" style={{ alignItems: 'center' }}>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <span className="tz-cell-title tz-mono" title={page.url}>{page.url}</span>
                        <span className="tz-cell-sub">depth {page.depth} · links {page.links} · forms {page.forms} · scripts {page.scripts}</span>
                      </div>
                      <Tag>{renderText(page.status_code, 'n/a')}</Tag>
                    </div>
                  ))}
                </div>
              </Card>
            ) : null}
            {hiddenPathEndpoints.length > 0 ? (
              <Card title="Hidden / directory paths found" icon={Radar} aside={<span className="tz-muted">{hiddenPathEndpoints.length} path(s)</span>} bodyClass="">
                <div className="tz-scroll" style={{ maxHeight: 320 }}>
                  {hiddenPathEndpoints.slice(0, 50).map((endpoint) => (
                    <div key={`${endpoint.method}-${endpoint.url}`} className="tz-list-row" style={{ alignItems: 'center' }}>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <span className="tz-cell-title tz-mono" title={renderText(endpoint.url)}>{renderText(endpoint.url)}</span>
                        <span className="tz-cell-sub">{renderText(endpoint.method, 'GET')} · {renderText(endpoint.parameter_count, '0')} parameter candidate(s)</span>
                      </div>
                      <Tag tone="accent">{renderText(endpoint.source || endpoint.context, 'directory')}</Tag>
                    </div>
                  ))}
                </div>
              </Card>
            ) : null}
            {reconOpenPorts.length > 0 && (
              <Card title="Recon open ports" icon={Radar} aside={<span className="tz-muted">{reconOpenPorts.length} open</span>}>
                <div className="tz-grid-stats">
                  {reconOpenPorts.slice(0, 12).map((port: any, index: number) => (
                    <div key={`${port.ip}-${port.port}-${index}`} className="tz-mini">
                      <span>{port.service_guess || 'unknown service'}</span>
                      <b className="tz-mono" style={{ fontSize: 13 }}>{port.host || port.ip}:{port.port}</b>
                    </div>
                  ))}
                </div>
              </Card>
            )}
          </>
        )}

        {tab === 'timeline' && (
          <Card
            title="Execution timeline"
            icon={FileText}
            aside={
              <span className="an-row" style={{ gap: 8 }}>
                <span className="tz-muted">{timelineLogs.length + liveLogLines.length} events</span>
                {(scan?.status === 'running' || scan?.status === 'paused') && (
                  <span
                    role="status"
                    title={liveLogsConnected ? 'Live log stream connected (ws/scans/{id}/logs)' : 'Live log stream not connected - showing polled timeline only'}
                    style={{ fontSize: 11, color: liveLogsConnected ? 'var(--green)' : 'var(--amber)' }}
                  >
                    ● {liveLogsConnected ? 'Live' : 'Polling'}
                  </span>
                )}
              </span>
            }
          >
            <LogViewer
              logs={
                timelineLogs.length > 0 || liveLogLines.length > 0
                  ? [...timelineLogs, ...liveLogLines]
                  : [{ timestamp: formatDate(Date.now(), 'HH:mm:ss'), level: 'info', message: renderText(statusText) }]
              }
              autoScroll={true}
              maxHeight={480}
            />
          </Card>
        )}

        {tab === 'intel' && (
          <>
            {detailStats?.exploit_chains?.length ? (
              <Card title="Exploit chains" icon={Bug} aside={<span className="tz-muted">{detailStats.exploit_chains.length} composed escalation path(s)</span>}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                  {detailStats.exploit_chains.slice(0, 10).map((chain: any) => (
                    <div key={chain.chain_id} className="tz-sub-card">
                      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                          <SeverityChip severity={chain.severity || 'medium'} />
                          <span style={{ fontWeight: 500 }}>{renderText(chain.summary)}</span>
                        </div>
                        <span className="tz-muted tz-mono">{renderText(chain.target)}</span>
                      </div>
                      <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
                        {(chain.edges || []).map((edge: any, index: number) => (
                          <div key={index} className="tz-note">
                            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                              <strong style={{ color: 'var(--accent)', textTransform: 'uppercase', fontSize: 11, letterSpacing: '0.05em' }}>{renderText(edge.capability)}</strong>
                              <span className="tz-muted">confidence {renderText(edge.confidence, '0')}</span>
                            </div>
                            <p style={{ margin: '4px 0 0' }}>{renderText(edge.narrative)}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </Card>
            ) : null}

            {(detailStats?.sca_summary || detailStats?.postman_endpoints || detailStats?.openapi_endpoints || detailStats?.graphql_operations) ? (
              <Card title="Deep scan intelligence" icon={ShieldAlert} aside={<span className="tz-muted">SCA / API-spec import</span>}>
                <div className="tz-grid-stats">
                  {detailStats?.sca_summary ? (
                    <div className="tz-mini">
                      <span>Dependency (SCA) scan</span>
                      <b>{renderText(detailStats.sca_summary.dependencies_vulnerable, '0')} vulnerable</b>
                      <em>of {renderText(detailStats.sca_summary.dependencies_scanned, '0')} scanned{detailStats.sca_summary.risk_band ? ` · risk: ${renderText(detailStats.sca_summary.risk_band)}` : ''}</em>
                    </div>
                  ) : null}
                  {detailStats?.openapi_endpoints ? (
                    <div className="tz-mini">
                      <span>OpenAPI spec</span>
                      <b>{renderText(detailStats.openapi_endpoints, '0')}</b>
                      <em>endpoint(s) expanded from spec</em>
                    </div>
                  ) : null}
                  {detailStats?.postman_endpoints ? (
                    <div className="tz-mini">
                      <span>Postman collection</span>
                      <b>{renderText(detailStats.postman_endpoints, '0')}</b>
                      <em>endpoint(s) imported</em>
                    </div>
                  ) : null}
                  {detailStats?.graphql_operations ? (
                    <div className="tz-mini">
                      <span>GraphQL schema</span>
                      <b>{renderText(detailStats.graphql_operations, '0')}</b>
                      <em>quer{Number(detailStats.graphql_operations) === 1 ? 'y' : 'ies'}/mutation(s) tested individually</em>
                    </div>
                  ) : null}
                </div>
              </Card>
            ) : null}

            {(scanDetail?.ai_scan_review || scanDetail?.pocx_summary?.generated || scanDetail?.pocx_pack?.cards?.length) ? (
              <Card
                title="AI Evidence Planner & POCX"
                icon={Sparkles}
                sub="Evidence-bound planning, safe retest guidance, and professional PoC cards."
                aside={
                  <button type="button" className="tz-btn" onClick={handleDownloadPocx}>
                    <Download /> POCX JSON
                  </button>
                }
              >
                <div className="tz-layout tz-layout-pocx">
                  <div className="tz-sub-card">
                    <span className="tz-label">Verdict</span>
                    <div style={{ fontSize: 15, fontWeight: 600 }}>{renderText(scanDetail?.ai_scan_review?.final_verdict, 'Evidence review pending')}</div>
                    <p className="tz-lead" style={{ marginTop: 6 }}>
                      {renderText(scanDetail?.ai_scan_review?.professional_summary, 'The planner will populate after detection/exploitation has evidence.')}
                    </p>
                  </div>
                  <div className="tz-sub-card">
                    <span className="tz-label">POCX cards</span>
                    <div style={{ fontSize: 26, fontWeight: 600, color: 'var(--accent)' }}>{renderText(scanDetail?.pocx_summary?.generated ?? scanDetail?.pocx_pack?.generated, '0')}</div>
                    <span className="tz-muted" style={{ fontSize: 12 }}>{renderText(scanDetail?.pocx_summary?.verified ?? scanDetail?.pocx_pack?.verified, '0')} verified</span>
                  </div>
                </div>
                {(scanDetail?.ai_scan_review?.high_value_retests || []).length > 0 && (
                  <div className="tz-grid2" style={{ marginTop: 12 }}>
                    {(scanDetail?.ai_scan_review?.high_value_retests || []).slice(0, 8).map((item: any, index: number) => (
                      <div key={index} className="tz-note" data-tone="accent">
                        <div className="tz-mono" style={{ color: 'var(--accent)' }}>{renderText(item.endpoint_id || item.evidence_id, `R-${index + 1}`)}</div>
                        <div style={{ marginTop: 2, color: 'rgb(var(--c-text))' }}>{renderText(item.endpoint || item.safe_test_family, 'Safe retest')}</div>
                        <div style={{ marginTop: 2 }}>{renderText(item.reason)}</div>
                      </div>
                    ))}
                  </div>
                )}
                {(scanDetail?.pocx_pack?.cards || []).length > 0 && (
                  <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
                    {(scanDetail?.pocx_pack?.cards || []).slice(0, 6).map((card: any, index: number) => (
                      <div key={index} className="tz-sub-card">
                        <div className="tz-group">
                          <SeverityChip severity={card.severity || 'medium'} />
                          <span className="tz-mono tz-muted">{renderText(card.pocx_id)}</span>
                          <Tag>{renderText(card.confidence)}</Tag>
                        </div>
                        <div style={{ marginTop: 8, fontWeight: 500 }}>{renderText(card.title)}</div>
                        <div className="tz-mono tz-muted" style={{ marginTop: 2, overflowWrap: 'anywhere' }}>{renderText(card.affected_endpoint)}</div>
                        <p className="tz-lead" style={{ marginTop: 6 }}>Fix: {renderText(card.fix)}</p>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            ) : null}

            {(detailStats?.recon_asn_ranges?.length || detailStats?.recon_whois_info) ? (
              <Card title="Passive recon" icon={Radar} aside={<span className="tz-muted">ASN / WHOIS</span>}>
                <div className="tz-grid2">
                  {detailStats?.recon_asn_ranges?.length ? (
                    <div className="tz-sub-card">
                      <span className="tz-label">ASN / announced prefixes</span>
                      {detailStats.recon_asn_ranges.slice(0, 5).map((entry: any, index: number) => (
                        <p key={index} className="tz-mono" style={{ margin: '2px 0', overflowWrap: 'anywhere' }}>
                          {renderText(entry.query)}: AS{renderText(entry.asn, '?')} {entry.prefixes?.length ? `(${entry.prefixes.join(', ')})` : ''}
                        </p>
                      ))}
                    </div>
                  ) : null}
                  {detailStats?.recon_whois_info ? (
                    <div className="tz-sub-card">
                      <span className="tz-label">WHOIS / RDAP</span>
                      <dl className="tz-kv" style={{ gridTemplateColumns: '90px minmax(0,1fr)' }}>
                        <dt>Registrar</dt><dd>{renderText(detailStats.recon_whois_info.registrar, 'unknown')}</dd>
                        <dt>Created</dt><dd>{renderText(detailStats.recon_whois_info.created, 'unknown')}</dd>
                        <dt>Expires</dt><dd>{renderText(detailStats.recon_whois_info.expires, 'unknown')}</dd>
                      </dl>
                    </div>
                  ) : null}
                </div>
              </Card>
            ) : null}
          </>
        )}
      </div>
    </div>
  );
}
