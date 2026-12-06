'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { StaticEvidencePublisher } from '@/components/features/binary-analysis/StaticEvidencePublisher';
import { usePermissions } from '@/components/features/platform-audit/shared';
import { CorrelateBlastRadiusModal } from '@/components/features/binary-analysis/CorrelateBlastRadiusModal';
import { AndroidIntelligence } from '@/components/features/mobile/AndroidIntelligence';
import '@/components/features/scanner/scanner.css';
import { ReactNode, use, useCallback, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { EmptyBlock, PanelSkeleton, StripCell, StripSkeleton } from '@/components/features/analysis-kit';
import { ProgressCard } from '@/components/features/binary-analysis/ProgressCard';
import { formatFileSize, formatDate, formatAddress } from '@/lib/utils/formatters';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import {
  FileText,
  Code,
  Network,
  Shield,
  HardDrive,
  Wrench,
  Radar,
  Boxes,
  Link2,
  ShieldAlert,
  Info,
  ExternalLink,
  ChevronDown,
  ChevronRight,
  Download,
  Flame,
} from 'lucide-react';

/** Panel shell for the overview sections (flat hairline card; layout classes pass through). */
function GlassCard({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <section className={`tz-card ${className}`} style={{ minWidth: 0 }}>
      <div className="tz-card-body">{children}</div>
    </section>
  );
}

function hrefIfWebUrl(raw: string): string | undefined {
  const u = raw.trim();
  if (!u) return undefined;
  if (/^https?:\/\//i.test(u)) return u;
  return undefined;
}

function formatSecretPreview(entry: Record<string, unknown>): string {
  const t = entry.type ?? entry.kind ?? entry.category;
  const d = entry.description ?? entry.detail ?? entry.value ?? entry.secret;
  const parts: string[] = [];
  if (t != null) parts.push(String(t));
  if (d != null) parts.push(String(d).slice(0, 240));
  if (parts.length) return parts.join(' — ');
  try {
    return JSON.stringify(entry).slice(0, 280);
  } catch {
    return String(entry);
  }
}

export default function BinaryAnalysisOverviewPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const permissions = usePermissions();
  const canWriteEvidence = permissions.has('evidence:write');
  const router = useRouter();

  const { data: analysis, isLoading } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
    refetchInterval: (query) => 
      query.state.data && (query.state.data.status === 'completed' || query.state.data.status === 'failed') ? false : 2000,
  });

  const { data: progress, isLoading: progressLoading } = useQuery({
    queryKey: ['binary-analysis', params.id, 'progress'],
    queryFn: () => binaryAnalysisApi.getProgressSummary(params.id),
    enabled: !!analysis && (analysis.status === 'running' || analysis.status === 'paused'),
    refetchInterval: (query) => {
      const data = query.state.data;
      return data && (data.status === 'running' || data.status === 'paused') ? 2000 : false;
    },
  });

  const { data: progressDetails } = useQuery({
    queryKey: ['binary-analysis', params.id, 'progress-details'],
    queryFn: () => binaryAnalysisApi.getProgress(params.id),
    enabled: !!analysis && (analysis.status === 'running' || analysis.status === 'paused'),
    refetchInterval: (query) => {
      const data = query.state.data;
      return data && (data.status === 'running' || data.status === 'paused') ? 2000 : false;
    },
  });

  const { data: staticAnalysis, isLoading: staticLoading, error: staticError } = useQuery({
    queryKey: ['binary-analysis', params.id, 'static'],
    queryFn: () => binaryAnalysisApi.getStatic(params.id),
    enabled: !!analysis && analysis.status === 'completed',
    retry: 2,
    refetchOnWindowFocus: false,
  });

  const [correlationPanel, setCorrelationPanel] = useState<string | null>(null);
  const [isDownloadingReport, setIsDownloadingReport] = useState(false);
  const [blastRadiusOpen, setBlastRadiusOpen] = useState(false);

  const scrollToId = useCallback((elementId: string) => {
    if (typeof document === 'undefined') return;
    document.getElementById(elementId)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, []);

  const downloadReport = async () => {
    setIsDownloadingReport(true);
    try {
      const blob = await binaryAnalysisApi.exportPdf(params.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `anaveshak-binary-analysis-${params.id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloadingReport(false);
    }
  };

  if (isLoading) {
    return (
      <div className="console-stack">
        <BinaryDetailHead id={params.id} active="overview" analysis={undefined} icon={FileText} crumb="Detail" title="Binary analysis" />
        <PanelSkeleton rows={8} minHeight={260} />
      </div>
    );
  }

  if (!analysis) {
    return (
      <div className="console-stack">
        <BinaryDetailHead id={params.id} active="overview" analysis={undefined} icon={FileText} crumb="Detail" title="Binary analysis" />
        <section className="tz-card">
          <EmptyBlock icon={FileText} title="Analysis not found" text="This analysis may have been deleted.">
            <button type="button" className="tz-btn" onClick={() => router.push('/binary-analysis')}>Back to Analyses</button>
          </EmptyBlock>
        </section>
      </div>
    );
  }

  const correlation = analysis.results?.correlation || staticAnalysis?.correlation;
  const recursiveArtifacts = analysis.results?.recursive_artifacts || staticAnalysis?.recursive_artifacts || [];
  const posture = staticAnalysis?.posture;
  const capabilities = staticAnalysis?.capabilities || analysis.results?.binary_info?.capabilities || [];
  const indicators = staticAnalysis?.indicators || analysis.results?.binary_info?.indicators || [];
  const taintFlows = staticAnalysis?.taint_flows || [];
  const urls = staticAnalysis?.urls || analysis.results?.binary_info?.urls || [];
  const binaryMetadata = (staticAnalysis?.metadata || staticAnalysis?.binary_info?.metadata || analysis.results?.binary_info?.metadata || {}) as Record<string, any>;
  const parsedManifestTree = Array.isArray(binaryMetadata.manifest_tree) ? binaryMetadata.manifest_tree : [];
  const parsedResourceTree = Array.isArray(binaryMetadata.resource_tree)
    ? binaryMetadata.resource_tree
    : Array.isArray(staticAnalysis?.resources?.resource_tree)
      ? staticAnalysis?.resources?.resource_tree as Array<Record<string, any>>
      : [];
  const machoSegments = Array.isArray(binaryMetadata.segments) ? binaryMetadata.segments : [];
  const machoSections = Array.isArray(binaryMetadata.sections) ? binaryMetadata.sections : [];
  const objcMetadata = (binaryMetadata.objc_metadata || {}) as Record<string, any>;
  const swiftMetadata = (binaryMetadata.swift_metadata || {}) as Record<string, any>;
  const dexGraph = (binaryMetadata.dex_graph || {}) as Record<string, any>;
  const dexClasses = Array.isArray(dexGraph.classes) ? dexGraph.classes : [];
  const dexMethods = Array.isArray(dexGraph.methods) ? dexGraph.methods : [];
  const dexEdges = Array.isArray(dexGraph.edges) ? dexGraph.edges : [];
  const resolvedResourceEntries = Array.isArray(staticAnalysis?.resources?.resolved_entries)
    ? staticAnalysis?.resources?.resolved_entries as Array<Record<string, any>>
    : [];
  const machoDylibs = Array.isArray(binaryMetadata.dylibs) ? binaryMetadata.dylibs : [];
  const machoSymbols = Array.isArray(binaryMetadata.symbol_candidates) ? binaryMetadata.symbol_candidates : [];
  const machoEntitlements = Array.isArray(binaryMetadata.entitlement_candidates) ? binaryMetadata.entitlement_candidates : [];
  const resourceValueTable = Array.isArray(staticAnalysis?.resources?.value_table_preview)
    ? staticAnalysis?.resources?.value_table_preview as Array<Record<string, any>>
    : [];
  const machoUuid = typeof binaryMetadata.uuid === 'string' ? binaryMetadata.uuid : null;
  const machoBuildVersions = Array.isArray(binaryMetadata.build_versions) ? binaryMetadata.build_versions : [];
  const machoMinVersions = Array.isArray(binaryMetadata.min_versions) ? binaryMetadata.min_versions : [];
  const machoCodeSignature = (binaryMetadata.code_signature || null) as Record<string, any> | null;
  const machoImports = Array.isArray(binaryMetadata.imports) ? binaryMetadata.imports : [];
  const machoExports = Array.isArray(binaryMetadata.exports) ? binaryMetadata.exports : [];
  const analysisFlow = analysis.results?.analysis_flow ?? staticAnalysis?.analysis_flow;
  const staticMode = staticAnalysis?.analysis_mode;
  const staticAnalysisNote = staticAnalysis?.static_analysis_note;

  const apkBinary = (staticAnalysis?.binary_info || analysis?.results?.binary_info || {}) as Record<string, any>;
  const analysisFormat = String(
    staticAnalysis?.file_info?.format ||
    staticAnalysis?.binary_info?.format ||
    analysisFlow?.format ||
    ''
  ).toLowerCase();
  const isApk = analysisFormat === 'apk';
  const isMachO = analysisFormat === 'mach-o' || analysisFormat === 'macho';
  const applicability = staticAnalysis?.analysis_applicability || analysis.analysis_applicability || analysis.results?.binary_info?.analysis_applicability;
  const nsProbe = (binaryMetadata.network_security_probe || {}) as Record<string, unknown>;
  const apkCerts = Array.isArray(binaryMetadata.certificates) ? binaryMetadata.certificates : [];
  const secretsList = (staticAnalysis?.secrets ||
    analysis.results?.binary_info?.secrets ||
    apkBinary.secrets ||
    []) as Array<Record<string, unknown>>;
  const exportedComponentsList = Array.isArray(binaryMetadata.exported_components)
    ? (binaryMetadata.exported_components as Array<Record<string, unknown> | string>)
    : [];
  const cleartextDomains = Array.isArray(nsProbe.cleartext_permitted_domains)
    ? (nsProbe.cleartext_permitted_domains as string[])
    : [];
  const correlationTags = Array.isArray(correlation?.tags) ? correlation!.tags : [];

  function openRiskFactor(factor: string) {
    const f = factor.toLowerCase();
    if (f === 'network_surface') {
      setCorrelationPanel('urls');
      return;
    }
    if (f === 'embedded_secrets') {
      setCorrelationPanel('secrets');
      return;
    }
    if (f === 'nested_payloads') {
      setCorrelationPanel('nested');
      scrollToId('overview-nested-artifacts');
      return;
    }
    if (f === 'embedded_certificates') {
      setCorrelationPanel('certs');
      return;
    }
    if (f.includes('exported') && exportedComponentsList.length > 0) {
      setCorrelationPanel('exported');
      return;
    }
    setCorrelationPanel(`factor:${factor}`);
  }

  return (
    <div className="console-stack">
      {analysis.status === 'completed' && canWriteEvidence && <StaticEvidencePublisher key={params.id} analysisId={params.id} />}
      <BinaryDetailHead
        id={params.id}
        active="overview"
        analysis={analysis}
        icon={FileText}
        crumb="Detail"
        title={analysis.filename}
        subtitle={`${formatFileSize(analysis.file_size)} · ${formatDate(analysis.created_at, 'PPp')}${applicability?.artifact_label ? ` · ${String(applicability.artifact_label).replace(/_/g, ' ').toUpperCase()}` : ''}`}
        actions={
          analysis.status === 'completed' ? (
            <>
              <button type="button" onClick={downloadReport} disabled={isDownloadingReport} className="tz-btn">
                <Download /> {isDownloadingReport ? 'Preparing...' : 'Download Report'}
              </button>
              <button type="button" onClick={() => setBlastRadiusOpen(true)} className="tz-btn">
                <Flame /> Correlate Blast Radius
              </button>
            </>
          ) : undefined
        }
        extraCells={
          analysis.status === 'completed' ? (
            <>
              <StripCell label="Risk score" sub="overall">
                <span style={(correlation?.overall_risk_score ?? 0) >= 65 ? { color: 'var(--red)' } : undefined}>{staticLoading ? '-' : correlation?.overall_risk_score ?? 0}</span>
              </StripCell>
              <StripCell label="Findings" sub="vulnerabilities">{staticLoading ? '-' : correlation?.vulnerability_count ?? 0}</StripCell>
              <StripCell label="Capabilities" sub={`${indicators.length} indicators`}>{staticLoading ? '-' : capabilities.length}</StripCell>
              <StripCell label="URLs" sub={`${recursiveArtifacts.length} nested artifacts`}>{staticLoading ? '-' : urls.length}</StripCell>
            </>
          ) : undefined
        }
      />
      {/* Progress Card - Show when running or paused */}
      {(analysis.status === 'running' || analysis.status === 'paused') && progress && (
        <ProgressCard
          percentage={progress.percentage}
          message={progress.message}
          status={progress.status}
          stage={progress.stage}
          statistics={progressDetails?.statistics}
        />
      )}

      {analysis.status === 'completed' && analysis.analysis_coverage && !analysis.analysis_coverage.fully_executed && (
        <GlassCard>
          <div className="flex items-start gap-3">
            <Info className="w-5 h-5 text-amber-500 mt-0.5" />
            <div>
              <p className="text-sm font-medium text-text-primary">
                Completed with unavailable stage{analysis.analysis_coverage.unavailable_stages.length > 1 ? 's' : ''}
              </p>
              <p className="text-sm text-text-secondary mt-1">
                &quot;Completed&quot; means the pipeline finished without crashing - it does not mean every stage ran.
              </p>
              <ul className="text-sm text-text-secondary mt-2 list-disc list-inside">
                {analysis.analysis_coverage.stages
                  .filter((s) => s.status === 'unavailable')
                  .map((s) => (
                    <li key={s.stage}>
                      <span className="text-text-primary">{s.stage.replace(/_/g, ' ')}</span>: {s.detail || 'unavailable'}
                    </li>
                  ))}
              </ul>
            </div>
          </div>
        </GlassCard>
      )}

      {analysis.status === 'completed' && analysis.analysis_type === 'dynamic' && (
        <GlassCard>
          <p className="text-text-secondary text-sm">
            This record was created with `dynamic` analysis only, so static tabs will remain empty for
            this analysis ID. Use `comprehensive` analysis for the full production workflow.
          </p>
        </GlassCard>
      )}

      {analysis.status === 'completed' && applicability && !applicability.supports_executable_analysis && (
        <GlassCard>
          <div className="flex items-start gap-3">
            <Info className="w-5 h-5 text-text-secondary mt-0.5" />
            <div>
              <p className="text-sm font-medium text-text-primary">Artifact-specific analysis mode</p>
              <p className="text-sm text-text-secondary mt-1">{applicability.summary}</p>
            </div>
          </div>
        </GlassCard>
      )}

      {analysis.status === 'completed' && analysisFlow && (
        <div id="overview-analysis-flow">
        <GlassCard className="">
          <h2 className="an-h2 mb-3 flex items-center gap-2">
            <Radar className="w-5 h-5 text-accent" />
            Analysis flow
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-sm">
            <div className="rounded-lg bg-veil/5 p-3">
              <div className="text-xs text-text-secondary">Format</div>
              <div className="text-text-primary font-mono">{analysisFlow.format}</div>
              <div className="text-[11px] text-text-secondary mt-1">
                confidence {(analysisFlow.format_confidence * 100).toFixed(0)}%
              </div>
            </div>
            <div className="rounded-lg bg-veil/5 p-3">
              <div className="text-xs text-text-secondary">Declared architecture</div>
              <div className="text-text-primary font-mono">{analysisFlow.declared_architecture}</div>
            </div>
            <div className="rounded-lg bg-veil/5 p-3">
              <div className="text-xs text-text-secondary">Native static</div>
              <div className="text-text-primary">{analysisFlow.native_static_analysis}</div>
            </div>
            <div className="rounded-lg bg-veil/5 p-3">
              <div className="text-xs text-text-secondary">Dynamic emulation</div>
              <div className="text-text-primary">{analysisFlow.dynamic_eligible ? 'Eligible' : 'Skipped'}</div>
            </div>
          </div>
        </GlassCard>
        </div>
      )}

      {analysis.status === 'completed' && staticMode === 'metadata_only' && staticAnalysisNote && (
        <GlassCard className="">
          <div className="flex items-start gap-3">
            <Info className="w-5 h-5 text-text-secondary mt-0.5" />
            <div>
              <p className="text-sm font-medium text-text-primary">Native code analysis</p>
              <p className="text-sm text-text-secondary mt-1">{staticAnalysisNote}</p>
            </div>
          </div>
        </GlassCard>
      )}

      {/* Overview Content */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {staticAnalysis && isApk && (
          <>
            <GlassCard className="lg:col-span-2 ">
              <h2 className="an-h2 mb-4 flex items-center gap-2">
                <Shield className="w-5 h-5 text-accent" />
                Android package (APK)
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
                <div className="rounded-lg bg-veil/5 p-3">
                  <div className="text-xs text-text-secondary">Package</div>
                  <div className="text-text-primary font-mono text-xs break-all">{apkBinary.package_name || '—'}</div>
                </div>
                <div className="rounded-lg bg-veil/5 p-3">
                  <div className="text-xs text-text-secondary">Version</div>
                  <div className="text-text-primary">
                    {apkBinary.version_name ?? '—'} {apkBinary.version_code != null ? `(${apkBinary.version_code})` : ''}
                  </div>
                </div>
                <div className="rounded-lg bg-veil/5 p-3">
                  <div className="text-xs text-text-secondary">minSdk / targetSdk</div>
                  <div className="text-text-primary">
                    {apkBinary.min_sdk ?? '—'} / {apkBinary.target_sdk ?? '—'}
                  </div>
                </div>
                <div className="rounded-lg bg-veil/5 p-3">
                  <div className="text-xs text-text-secondary">DEX / native .so</div>
                  <div className="text-text-primary">
                    {(apkBinary.dex_files || []).length} DEX · {(apkBinary.native_libraries || []).length} libs
                  </div>
                </div>
              </div>
              {(apkBinary.permissions || []).length > 0 && (
                <div className="mt-4">
                  <div className="text-xs text-text-secondary mb-2">Permissions ({(apkBinary.permissions || []).length})</div>
                  <div className="flex flex-wrap gap-2 max-h-32 overflow-y-auto scrollbar-custom">
                    {(apkBinary.permissions || []).slice(0, 24).map((p: string) => (
                      <span key={p} className="rounded-full border border-veil/10 bg-veil/5 px-2 py-1 text-[11px] text-text-secondary">
                        {p.replace('android.permission.', '')}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </GlassCard>

            <GlassCard className="lg:col-span-2">
              <h2 className="an-h2 mb-4">Network security & visibility</h2>
              <div className="space-y-3 text-sm">
                {binaryMetadata.network_security_config_ref != null && String(binaryMetadata.network_security_config_ref).length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    <span className="text-text-secondary">networkSecurityConfig:</span>
                    <code className="text-accent text-xs break-all">{String(binaryMetadata.network_security_config_ref)}</code>
                  </div>
                ) : null}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <div className="rounded-lg bg-veil/5 p-2 text-center">
                    <div className="text-xs text-text-secondary">res/xml scanned</div>
                    <div className="text-lg text-text-primary">{Number(nsProbe.files_scanned ?? 0)}</div>
                  </div>
                  <div className="rounded-lg bg-veil/5 p-2 text-center">
                    <div className="text-xs text-text-secondary">Pinning hints</div>
                    <div className="text-lg text-text-primary">{nsProbe.certificate_pinning ? 'Yes' : 'No'}</div>
                  </div>
                  <div className="rounded-lg bg-veil/5 p-2 text-center">
                    <div className="text-xs text-text-secondary">Cleartext domains</div>
                    <div className="text-lg text-text-primary">{nsProbe.cleartext_permitted_domains ? 'Yes' : 'No'}</div>
                  </div>
                  <div className="rounded-lg bg-veil/5 p-2 text-center">
                    <div className="text-xs text-text-secondary">Trust anchors</div>
                    <div className="text-lg text-text-primary">{nsProbe.trust_anchors_seen ? 'Yes' : 'No'}</div>
                  </div>
                </div>
                {(binaryMetadata.uses_libraries || []).length > 0 && (
                  <div>
                    <div className="text-xs text-text-secondary mb-1">uses-library</div>
                    <div className="flex flex-wrap gap-2">
                      {(binaryMetadata.uses_libraries as string[]).slice(0, 12).map((lib) => (
                        <span key={lib} className="rounded border border-veil/15 bg-veil/5 px-2 py-1 text-[11px] text-text-secondary">{lib}</span>
                      ))}
                    </div>
                  </div>
                )}
                {(binaryMetadata.queries_packages || []).length > 0 && (
                  <div>
                    <div className="text-xs text-text-secondary mb-1">&lt;queries&gt; packages (Android 11+)</div>
                    <div className="flex flex-wrap gap-2">
                      {(binaryMetadata.queries_packages as string[]).slice(0, 16).map((pkg) => (
                        <span key={pkg} className="rounded border border-veil/15 bg-veil/5 px-2 py-1 text-[11px] text-text-secondary">{pkg}</span>
                      ))}
                    </div>
                  </div>
                )}
                {apkCerts.length > 0 && (
                  <div>
                    <div className="text-xs text-text-secondary mb-1">Signing (META-INF)</div>
                    <ul className="space-y-1 text-text-secondary text-xs">
                      {apkCerts.slice(0, 8).map((c: Record<string, unknown>, i: number) => (
                        <li key={i} className="break-all">
                          {String(c.name || '')} — {formatFileSize(Number(c.size || 0))}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </GlassCard>

            {binaryMetadata.android_report && (
              <div className="lg:col-span-2 console-stack">
                {binaryMetadata.android_report.status === 'failed' && (
                  <p role="alert" className="text-red-700 dark:text-red-400 text-sm">
                    AndroidManifest.xml could not be analyzed: {binaryMetadata.android_report.error}. This is not a clean result.
                  </p>
                )}
                <AndroidIntelligence
                  results={{
                    ...binaryMetadata.android_report,
                    scan_status: binaryMetadata.android_report.status,
                    components: binaryMetadata.android_report.manifest ? binaryMetadata.android_report.components : undefined,
                    permission_details: binaryMetadata.android_report.manifest ? binaryMetadata.android_report.permissions : undefined,
                    risk: binaryMetadata.android_report.risk ?? undefined,
                  }}
                />
              </div>
            )}
          </>
        )}

        <GlassCard>
          <h2 className="an-h2 mb-4">File Information</h2>
          <div className="space-y-3 text-sm">
            <div className="flex justify-between">
              <span className="text-text-secondary">Filename:</span>
              <span className="text-text-primary">{analysis.filename}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-text-secondary">Size:</span>
              <span className="text-text-primary">{formatFileSize(analysis.file_size)}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-text-secondary">Hash:</span>
              <span className="text-text-primary font-code text-xs break-all">
                {analysis.file_hash}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-text-secondary">Type:</span>
              <span className="text-text-primary capitalize">{analysis.analysis_type}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-text-secondary">Profile:</span>
              <span className="text-text-primary capitalize">{staticAnalysis?.profile || analysis.results?.profile || 'deep'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-text-secondary">Status:</span>
              <span className="text-text-primary capitalize">{analysis.status}</span>
            </div>
          </div>
        </GlassCard>

        {staticLoading ? (
          <GlassCard>
            <div className="flex flex-col gap-3 py-2" aria-hidden>
              {Array.from({ length: 5 }).map((_, i) => (
                <span key={i} className="tz-skel" style={{ width: `${45 + ((i * 23) % 50)}%`, height: 10 }} />
              ))}
            </div>
          </GlassCard>
        ) : staticError ? (
          <GlassCard>
            <div className="text-center py-8">
              <p className="text-text-secondary text-sm">Failed to load binary information</p>
            </div>
          </GlassCard>
        ) : staticAnalysis && staticAnalysis.file_info ? (
          <GlassCard>
            <h2 className="an-h2 mb-4">Binary Information</h2>
            <div className="space-y-3 text-sm">
              <div className="flex justify-between">
                <span className="text-text-secondary">Format:</span>
                <span className="text-text-primary uppercase">{staticAnalysis.file_info.format || 'unknown'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-secondary">Architecture:</span>
                <span className="text-text-primary uppercase">
                  {staticAnalysis.file_info.architecture || 'unknown'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-secondary">Entry Point:</span>
                <span className="text-text-primary font-code">
                  {formatAddress(staticAnalysis.file_info.entry_point || 0)}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-secondary">Base Address:</span>
                <span className="text-text-primary font-code">
                  {formatAddress(staticAnalysis.file_info.base_address || 0)}
                </span>
              </div>
            </div>
          </GlassCard>
        ) : null}

        {staticAnalysis && (
          <>
            <GlassCard>
              <h2 className="an-h2 mb-4 flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-accent" />
                Platform Posture
              </h2>
              {posture ? (
                <div className="space-y-4 text-sm">
                  <div className="flex items-center justify-between">
                    <span className="text-text-secondary">Platform</span>
                    <span className="text-text-primary uppercase">{posture.platform}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-text-secondary">Hardening Score</span>
                    <span className="text-text-primary">{Math.round((posture.score || 0) * 100)}%</span>
                  </div>
                  <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-custom">
                    {(posture.checks || []).map((check, index) => (
                      <div key={index} className="flex items-center justify-between rounded-lg bg-veil/5 px-3 py-2">
                        <span className="text-text-secondary">{check.name}</span>
                        <span
                          className={
                            (check as { determined?: boolean }).determined === false
                              ? 'text-text-secondary'
                              : check.enabled ? 'text-green-700 dark:text-green-400' : 'text-red-700 dark:text-red-400'
                          }
                        >
                          {(check as { determined?: boolean }).determined === false ? 'Unknown' : check.enabled ? 'Enabled' : 'Missing'}
                        </span>
                      </div>
                    ))}
                  </div>
                  {posture.risks?.length ? (
                    <div className="flex flex-wrap gap-2">
                      {posture.risks.map((risk) => (
                        <span key={risk} className="rounded-full border border-red-400/30 bg-red-500/10 px-3 py-1 text-xs text-red-700 dark:text-red-300">
                          {risk.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-green-700 dark:text-green-400 text-sm">No major posture risks inferred.</p>
                  )}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No posture data available</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4 flex items-center gap-2">
                <Radar className="w-5 h-5 text-accent" />
                Correlation & Risk
              </h2>
              {correlation ? (
                <div className="space-y-4 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-text-secondary">Artifact Type</span>
                    <button
                      type="button"
                      onClick={() => scrollToId('overview-analysis-flow')}
                      className="text-left text-text-primary uppercase font-medium rounded-lg px-2 py-1 hover:bg-veil/10 hover:text-accent transition-colors"
                    >
                      {String(
                        correlation.artifact_type ||
                          analysisFlow?.format ||
                          applicability?.format ||
                          'unknown'
                      )}
                    </button>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-text-secondary">Overall Risk</span>
                    <span className="text-text-primary font-mono text-lg">{correlation.overall_risk_score ?? 0}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <button
                      type="button"
                      onClick={() => {
                        setCorrelationPanel((p) => (p === 'nested' ? null : 'nested'));
                        scrollToId('overview-nested-artifacts');
                      }}
                      className={`rounded-lg p-3 text-left transition-all border ${
                        correlationPanel === 'nested'
                          ? 'bg-accent/15 border-accent/40 ring-1 ring-accent/30'
                          : 'bg-veil/5 border-veil/10 hover:border-accent/30 hover:bg-veil/[0.07]'
                      }`}
                    >
                      <div className="text-xs text-text-secondary flex items-center gap-1">
                        Nested
                        <ChevronRight className="w-3 h-3 opacity-60" />
                      </div>
                      <div className="text-lg text-text-primary">{correlation.recursive_artifact_count ?? 0}</div>
                      <div className="text-[11px] text-text-secondary mt-1">Open embedded artifacts list</div>
                    </button>
                    <Link
                      href={`/binary-analysis/${params.id}/vulnerabilities`}
                      className="rounded-lg p-3 text-left transition-all border block bg-veil/5 border-veil/10 hover:border-accent/30 hover:bg-veil/[0.07]"
                    >
                      <div className="text-xs text-text-secondary flex items-center gap-1">
                        Findings
                        <ExternalLink className="w-3 h-3 opacity-60" />
                      </div>
                      <div className="text-lg text-text-primary">{correlation.vulnerability_count ?? 0}</div>
                      <div className="text-[11px] text-text-secondary mt-1">Vulnerabilities tab</div>
                    </Link>
                    <button
                      type="button"
                      onClick={() => setCorrelationPanel((p) => (p === 'urls' ? null : 'urls'))}
                      className={`rounded-lg p-3 text-left transition-all border ${
                        correlationPanel === 'urls'
                          ? 'bg-accent/15 border-accent/40 ring-1 ring-accent/30'
                          : 'bg-veil/5 border-veil/10 hover:border-accent/30 hover:bg-veil/[0.07]'
                      }`}
                    >
                      <div className="text-xs text-text-secondary flex items-center gap-1">
                        URLs
                        <ChevronDown className="w-3 h-3 opacity-60" />
                      </div>
                      <div className="text-lg text-text-primary">{urls.length}</div>
                      <div className="text-[11px] text-text-secondary mt-1">Show all recovered URLs</div>
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-2 items-center">
                    <span className="text-xs text-text-secondary w-full sm:w-auto">Capability tags</span>
                    {correlationTags.length ? (
                      correlationTags.map((tag) => (
                        <button
                          key={tag}
                          type="button"
                          onClick={() => scrollToId('overview-capabilities')}
                          className="rounded-full border border-accent/25 bg-accent/10 px-3 py-1 text-xs text-accent hover:bg-accent/20"
                        >
                          {tag.replace(/_/g, ' ')}
                        </button>
                      ))
                    ) : (
                      <span className="text-text-secondary text-xs">None</span>
                    )}
                  </div>

                  {correlation.summary?.length ? (
                    <div className="space-y-2">
                      <div className="text-xs font-medium text-text-secondary">Summary</div>
                      {correlation.summary.map((item, index) => (
                        <div key={index} className="rounded-lg bg-veil/5 px-3 py-2 text-text-secondary">
                          {item}
                        </div>
                      ))}
                    </div>
                  ) : null}

                  <div className="space-y-2">
                    <div className="text-xs font-medium text-text-secondary">Risk factors (click for detail)</div>
                    <div className="flex flex-wrap gap-2">
                      {(correlation.risk_factors || []).length ? (
                        (correlation.risk_factors || []).map((item) => (
                          <button
                            key={item}
                            type="button"
                            onClick={() => openRiskFactor(item)}
                            className="rounded-full border border-veil/15 bg-veil/5 px-3 py-1 text-xs text-text-secondary hover:bg-veil/10 hover:border-accent/40"
                          >
                            {item.replace(/_/g, ' ')}
                          </button>
                        ))
                      ) : (
                        <span className="text-text-secondary text-xs">None recorded</span>
                      )}
                    </div>
                  </div>

                  {correlationPanel === 'urls' && (
                    <div className="rounded-lg border border-veil/10 bg-shade/20 p-3 space-y-2 max-h-72 overflow-y-auto scrollbar-custom">
                      <div className="text-xs text-text-secondary sticky top-0 bg-shade/40 pb-2">
                        All URLs ({urls.length})
                      </div>
                      {urls.length === 0 && (
                        <p className="text-text-secondary text-xs">No URLs in this analysis payload.</p>
                      )}
                      {urls.map((u, i) => {
                        const href = hrefIfWebUrl(u);
                        return (
                          <div
                            key={`${i}-${u.slice(0, 48)}`}
                            className="flex items-start gap-2 text-xs rounded-md bg-veil/5 px-2 py-1.5 break-all"
                          >
                            {href ? (
                              <a
                                href={href}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-accent hover:underline inline-flex items-center gap-1 flex-1 min-w-0"
                              >
                                {u}
                                <ExternalLink className="w-3 h-3 flex-shrink-0 opacity-70" />
                              </a>
                            ) : (
                              <code className="text-text-primary flex-1">{u}</code>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {correlationPanel === 'secrets' && (
                    <div className="rounded-lg border border-veil/10 bg-veil/5 p-3 space-y-2 max-h-72 overflow-y-auto scrollbar-custom">
                      <div className="text-xs text-text-secondary">Embedded secrets ({secretsList.length})</div>
                      {secretsList.length ? (
                        secretsList.map((s, i) => (
                          <div key={i} className="rounded-md bg-veil/5 px-2 py-2 text-xs text-text-secondary">
                            {formatSecretPreview(s)}
                          </div>
                        ))
                      ) : (
                        <p className="text-text-secondary text-xs">No secret records in API payload (indicator may still be set).</p>
                      )}
                    </div>
                  )}

                  {correlationPanel === 'nested' && recursiveArtifacts.length > 0 && (
                    <div className="rounded-lg border border-veil/10 bg-shade/20 p-3 space-y-2 max-h-72 overflow-y-auto scrollbar-custom">
                      <div className="text-xs text-text-secondary">Nested artifacts ({recursiveArtifacts.length})</div>
                      {recursiveArtifacts.map((artifact, index) => (
                        <div key={`${artifact.name}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-text-primary text-xs break-all">{artifact.name}</span>
                            <span className="text-text-secondary text-[11px] uppercase">{artifact.format}</span>
                          </div>
                          <div className="mt-1 flex items-center justify-between text-[11px] text-text-secondary">
                            <span>{artifact.analysis_hint || artifact.kind || 'embedded'}</span>
                            <span>{formatFileSize(artifact.size || 0)}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {correlationPanel === 'certs' && (
                    <div className="rounded-lg border border-veil/10 bg-veil/5 p-3 space-y-2 max-h-72 overflow-y-auto scrollbar-custom">
                      <div className="text-xs text-text-secondary">Certificates / signing ({apkCerts.length})</div>
                      {apkCerts.length ? (
                        apkCerts.map((c: Record<string, unknown>, i: number) => (
                          <pre key={i} className="text-[11px] text-text-secondary overflow-x-auto whitespace-pre-wrap break-all">
                            {JSON.stringify(c, null, 2)}
                          </pre>
                        ))
                      ) : (
                        <p className="text-text-secondary text-xs">No certificate objects in metadata.</p>
                      )}
                    </div>
                  )}

                  {correlationPanel === 'urls' &&
                    (cleartextDomains.length > 0 || Boolean(nsProbe.certificate_pinning)) && (
                    <div className="rounded-lg border border-veil/10 bg-veil/5 p-3 space-y-2 text-xs">
                      <div className="font-medium text-text-primary">Network security surface</div>
                      {Boolean(nsProbe.certificate_pinning) && (
                        <p className="text-text-secondary">Certificate pinning configured (NSC)</p>
                      )}
                      {cleartextDomains.length > 0 && (
                        <div>
                          <div className="text-text-secondary mb-1">Cleartext permitted domains</div>
                          <ul className="list-disc pl-4 space-y-1 text-text-primary">
                            {cleartextDomains.map((d) => (
                              <li key={d} className="break-all">
                                {hrefIfWebUrl(d) ? (
                                  <a
                                    href={hrefIfWebUrl(d)!}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-accent hover:underline"
                                  >
                                    {d}
                                  </a>
                                ) : (
                                  d
                                )}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}

                  {correlationPanel?.startsWith('factor:') && (
                    <div className="rounded-lg border border-veil/10 bg-veil/5 p-3 text-xs text-text-secondary">
                      Posture-related factor:{' '}
                      <span className="text-text-primary font-mono">
                        {correlationPanel.replace(/^factor:/, '').replace(/_/g, ' ')}
                      </span>
                      . See Platform Posture and Capabilities sections below.
                      <button
                        type="button"
                        className="block mt-2 text-accent hover:underline"
                        onClick={() => scrollToId('overview-capabilities')}
                      >
                        Jump to capabilities &amp; indicators
                      </button>
                    </div>
                  )}

                  {exportedComponentsList.length > 0 && (
                    <div className="rounded-lg border border-veil/10 bg-veil/5 p-3">
                      <button
                        type="button"
                        onClick={() => setCorrelationPanel((p) => (p === 'exported' ? null : 'exported'))}
                        className="flex items-center gap-2 text-xs font-medium text-text-secondary hover:text-accent w-full text-left"
                      >
                        {correlationPanel === 'exported' ? (
                          <ChevronDown className="w-4 h-4" />
                        ) : (
                          <ChevronRight className="w-4 h-4" />
                        )}
                        Exported components ({exportedComponentsList.length})
                      </button>
                      {correlationPanel === 'exported' && (
                        <ul className="mt-2 space-y-1 text-xs text-text-primary max-h-48 overflow-y-auto scrollbar-custom list-disc pl-4">
                          {exportedComponentsList.map((ex, i) => (
                            <li key={i} className="break-all">
                              {typeof ex === 'string' ? ex : JSON.stringify(ex)}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">Correlation summary not available</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Sections</h2>
              {staticAnalysis.sections && staticAnalysis.sections.length > 0 ? (
                <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-custom">
                  {staticAnalysis.sections.map((section: any, index: number) => (
                    <div
                      key={index}
                      className="flex items-center justify-between p-2 rounded-lg hover:bg-veil/5"
                    >
                      <span className="text-text-primary font-code text-sm">{section.name || section.Name || 'Unknown'}</span>
                      <span className="text-text-secondary text-xs">
                        {formatFileSize(section.size || section.Size || 0)}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No sections found</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Imports</h2>
              {staticAnalysis.imports && staticAnalysis.imports.length > 0 ? (
                <div className="space-y-2 max-h-96 overflow-y-auto scrollbar-custom">
                  {staticAnalysis.imports.map((imp: any, index: number) => (
                    <div
                      key={index}
                      className="flex items-center justify-between p-2 rounded-lg hover:bg-veil/5"
                    >
                      <div>
                        <span className="text-text-primary text-sm">{imp.function || imp.name || 'Unknown'}</span>
                        <span className="text-text-secondary text-xs ml-2">({imp.library || imp.module || 'Unknown'})</span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No imports found</p>
              )}
            </GlassCard>

            <div id="overview-nested-artifacts">
            <GlassCard>
              <h2 className="an-h2 mb-4 flex items-center gap-2">
                <Boxes className="w-5 h-5 text-accent" />
                Recursive Artifacts
              </h2>
              {recursiveArtifacts.length > 0 ? (
                <div className="space-y-2 max-h-96 overflow-y-auto scrollbar-custom">
                  {recursiveArtifacts.map((artifact, index) => (
                    <div key={`${artifact.name}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-text-primary text-sm break-all">{artifact.name}</span>
                        <span className="text-text-secondary text-xs uppercase">{artifact.format}</span>
                      </div>
                      <div className="mt-1 flex items-center justify-between text-xs text-text-secondary">
                        <span>{artifact.analysis_hint || artifact.kind || 'embedded artifact'}</span>
                        <span>{formatFileSize(artifact.size || 0)}</span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No embedded artifacts summarized</p>
              )}
            </GlassCard>
            </div>

            <div id="overview-capabilities">
            <GlassCard>
              <h2 className="an-h2 mb-4 flex items-center gap-2">
                <Link2 className="w-5 h-5 text-accent" />
                Capabilities & Flows
              </h2>
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  {capabilities.length > 0 ? capabilities.map((capability) => (
                    <span key={capability} className="rounded-full border border-accent/30 bg-accent/10 px-3 py-1 text-xs text-accent">
                      {capability.replace(/_/g, ' ')}
                    </span>
                  )) : <span className="text-text-secondary text-sm">No capabilities inferred</span>}
                </div>
                <div className="flex flex-wrap gap-2">
                  {indicators.length > 0 ? indicators.map((indicator) => (
                    <span key={indicator} className="rounded-full border border-veil/15 bg-veil/5 px-3 py-1 text-xs text-text-secondary">
                      {indicator.replace(/_/g, ' ')}
                    </span>
                  )) : <span className="text-text-secondary text-sm">No indicators extracted</span>}
                </div>
                {taintFlows.length > 0 ? (
                  <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-custom">
                    {taintFlows.map((flow, index) => (
                      <div key={index} className="rounded-lg bg-veil/5 px-3 py-2">
                        <div className="text-sm text-text-primary">{flow.source} {'->'} {flow.sink}</div>
                        <div className="text-xs text-text-secondary">{flow.description}</div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-text-secondary text-sm">No source-to-sink flows inferred yet.</p>
                )}
              </div>
            </GlassCard>
            </div>

            {isApk && (
            <>
            <GlassCard>
              <h2 className="an-h2 mb-4">Parsed Manifest Tree</h2>
              {parsedManifestTree.length > 0 ? (
                <div className="space-y-2 max-h-72 overflow-y-auto scrollbar-custom">
                  {parsedManifestTree.slice(0, 18).map((node, index) => (
                    <div key={`${node.path || node.name}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-text-primary text-sm break-all">{node.path || node.name || 'node'}</span>
                        <span className="text-text-secondary text-xs">line {node.line ?? '-'}</span>
                      </div>
                      {node.attributes && Object.keys(node.attributes).length > 0 ? (
                        <div className="mt-2 flex flex-wrap gap-2">
                          {Object.entries(node.attributes).slice(0, 6).map(([key, value]) => (
                            <span key={key} className="rounded-full border border-veil/10 bg-veil/5 px-2 py-1 text-[11px] text-text-secondary">
                              {key}: {String(value)}
                            </span>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No parsed Android XML tree available</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Resource Table</h2>
              {parsedResourceTree.length > 0 ? (
                <div className="space-y-2 max-h-72 overflow-y-auto scrollbar-custom">
                  {parsedResourceTree.slice(0, 16).map((entry, index) => (
                    <div key={`${entry.package}-${entry.type}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-text-primary text-sm">{entry.package || 'package'} / {entry.type || 'type'}</span>
                        <span className="text-text-secondary text-xs">{entry.entry_count ?? 0} entries</span>
                      </div>
                      {Array.isArray(entry.sample_keys) && entry.sample_keys.length > 0 ? (
                        <div className="mt-2 flex flex-wrap gap-2">
                          {entry.sample_keys.slice(0, 8).map((key: string) => (
                            <span key={key} className="rounded-full border border-accent/20 bg-accent/10 px-2 py-1 text-[11px] text-accent">
                              {key}
                            </span>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No decoded resource table available</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">DEX Class/Method Graph</h2>
              {dexClasses.length > 0 || dexMethods.length > 0 ? (
                <div className="space-y-4 text-sm">
                  <div className="grid grid-cols-3 gap-3">
                    <div className="rounded-lg bg-veil/5 p-3">
                      <div className="text-xs text-text-secondary">Classes</div>
                      <div className="text-lg text-text-primary">{dexGraph.class_count ?? dexClasses.length}</div>
                    </div>
                    <div className="rounded-lg bg-veil/5 p-3">
                      <div className="text-xs text-text-secondary">Methods</div>
                      <div className="text-lg text-text-primary">{dexGraph.method_count ?? dexMethods.length}</div>
                    </div>
                    <div className="rounded-lg bg-veil/5 p-3">
                      <div className="text-xs text-text-secondary">Edges</div>
                      <div className="text-lg text-text-primary">{dexEdges.length}</div>
                    </div>
                  </div>
                  <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-custom">
                    {dexEdges.slice(0, 12).map((edge, index) => (
                      <div key={`${edge.source}-${edge.target}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                        <div className="text-text-primary text-sm break-all">{edge.source} {'->'} {edge.target}</div>
                        <div className="text-xs text-text-secondary">{edge.kind || 'declares'}</div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No DEX class-method graph available</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Resolved Resource Entries</h2>
              {resolvedResourceEntries.length > 0 ? (
                <div className="space-y-2 max-h-72 overflow-y-auto scrollbar-custom">
                  {resolvedResourceEntries.slice(0, 14).map((entry, index) => (
                    <div key={`${entry.resource_id}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-text-primary text-sm break-all">{entry.qualified_name || entry.key}</span>
                        <span className="text-text-secondary font-code text-xs">{entry.resource_id}</span>
                      </div>
                      <div className="mt-1 text-xs text-text-secondary">
                        {entry.value_preview ? `value: ${String(entry.value_preview)}` : 'value preview unavailable'}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No resolved Android resource IDs available</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Resource Value Table</h2>
              {resourceValueTable.length > 0 ? (
                <div className="space-y-2 max-h-72 overflow-y-auto scrollbar-custom">
                  {resourceValueTable.slice(0, 14).map((entry, index) => (
                    <div key={`${entry.resource_id}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-text-primary text-sm break-all">{entry.qualified_name}</span>
                        <span className="text-text-secondary text-xs uppercase">{entry.value_kind || 'unknown'}</span>
                      </div>
                      <div className="mt-1 text-xs text-text-secondary">
                        {entry.value_preview ? String(entry.value_preview) : 'No decoded value preview'}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No Android resource values decoded</p>
              )}
            </GlassCard>
            </>
            )}

            {isMachO && (
            <>
            <GlassCard>
              <h2 className="an-h2 mb-4">Mach-O Runtime Metadata</h2>
              {machoSegments.length > 0 || machoSections.length > 0 || objcMetadata.symbol_samples || swiftMetadata.symbol_samples ? (
                <div className="space-y-4 text-sm">
                  <div className="grid grid-cols-2 gap-3">
                    <div className="rounded-lg bg-veil/5 p-3">
                      <div className="text-xs text-text-secondary">Segments</div>
                      <div className="text-lg text-text-primary">{machoSegments.length}</div>
                    </div>
                    <div className="rounded-lg bg-veil/5 p-3">
                      <div className="text-xs text-text-secondary">Sections</div>
                      <div className="text-lg text-text-primary">{machoSections.length}</div>
                    </div>
                  </div>
                  <div className="space-y-2">
                    {machoSegments.slice(0, 6).map((segment, index) => (
                      <div key={`${segment.name}-${index}`} className="flex items-center justify-between rounded-lg bg-veil/5 px-3 py-2">
                        <span className="text-text-primary">{segment.name}</span>
                        <span className="text-text-secondary text-xs">{formatFileSize(segment.filesize || segment.vmsize || 0)}</span>
                      </div>
                    ))}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {((objcMetadata.symbol_samples || []) as string[]).slice(0, 6).map((item) => (
                      <span key={item} className="rounded-full border border-veil/15 bg-veil/5 px-3 py-1 text-xs text-text-secondary">
                        ObjC: {item}
                      </span>
                    ))}
                    {((swiftMetadata.symbol_samples || []) as string[]).slice(0, 6).map((item) => (
                      <span key={item} className="rounded-full border border-veil/15 bg-veil/5 px-3 py-1 text-xs text-text-secondary">
                        Swift: {item}
                      </span>
                    ))}
                  </div>
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No Mach-O language/runtime metadata available</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Mach-O Dylibs</h2>
              {machoDylibs.length > 0 ? (
                <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-custom">
                  {machoDylibs.slice(0, 16).map((dylib) => (
                    <div key={dylib} className="rounded-lg bg-veil/5 px-3 py-2 text-sm text-text-primary break-all">
                      {dylib}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No linked Mach-O dylibs recovered</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Mach-O Symbols</h2>
              {machoSymbols.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {machoSymbols.slice(0, 16).map((symbol) => (
                    <span key={symbol} className="rounded-full border border-veil/15 bg-veil/5 px-3 py-1 text-xs text-text-secondary">
                      {symbol}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No ObjC/Swift symbol candidates recovered</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Mach-O Imports</h2>
              {machoImports.length > 0 ? (
                <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-custom">
                  {machoImports.slice(0, 16).map((item, index) => (
                    <div key={`${item.name}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="text-text-primary text-sm break-all">{item.name || 'import'}</div>
                      <div className="text-xs text-text-secondary">section {item.section ?? 0} • value {item.value ?? 0}</div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No Mach-O imports recovered</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Mach-O Exports</h2>
              {machoExports.length > 0 ? (
                <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-custom">
                  {machoExports.slice(0, 16).map((item, index) => (
                    <div key={`${item.name}-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="text-text-primary text-sm break-all">{item.name || 'export'}</div>
                      <div className="text-xs text-text-secondary">section {item.section ?? 0} • value {item.value ?? 0}</div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No Mach-O exports recovered</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Mach-O Entitlements</h2>
              {machoEntitlements.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {machoEntitlements.slice(0, 16).map((item) => (
                    <span key={item} className="rounded-full border border-veil/15 bg-veil/5 px-3 py-1 text-xs text-text-secondary">
                      {item}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No entitlement candidates surfaced</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Mach-O UUID & Versions</h2>
              {machoUuid || machoBuildVersions.length > 0 || machoMinVersions.length > 0 ? (
                <div className="space-y-3 text-sm">
                  {machoUuid ? (
                    <div className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="text-xs text-text-secondary">UUID</div>
                      <div className="text-text-primary font-code break-all">{machoUuid}</div>
                    </div>
                  ) : null}
                  {machoBuildVersions.slice(0, 4).map((item, index) => (
                    <div key={`build-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="text-xs text-text-secondary">Build Version</div>
                      <div className="text-text-primary">
                        platform {item.platform}, minOS {item.minos}, sdk {item.sdk}, tools {item.ntools}
                      </div>
                    </div>
                  ))}
                  {machoMinVersions.slice(0, 4).map((item, index) => (
                    <div key={`min-${index}`} className="rounded-lg bg-veil/5 px-3 py-2">
                      <div className="text-xs text-text-secondary">{item.platform || 'Minimum Version'}</div>
                      <div className="text-text-primary">version {item.version}, sdk {item.sdk}</div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No Mach-O UUID or version metadata available</p>
              )}
            </GlassCard>

            <GlassCard>
              <h2 className="an-h2 mb-4">Mach-O Code Signature</h2>
              {machoCodeSignature ? (
                <div className="space-y-3 text-sm">
                  <div className="flex items-center justify-between rounded-lg bg-veil/5 px-3 py-2">
                    <span className="text-text-secondary">Offset</span>
                    <span className="text-text-primary font-code">{machoCodeSignature.offset ?? 0}</span>
                  </div>
                  <div className="flex items-center justify-between rounded-lg bg-veil/5 px-3 py-2">
                    <span className="text-text-secondary">Size</span>
                    <span className="text-text-primary">{formatFileSize(machoCodeSignature.size ?? 0)}</span>
                  </div>
                </div>
              ) : (
                <p className="text-text-secondary text-sm text-center py-4">No Mach-O code-signature metadata available</p>
              )}
            </GlassCard>
            </>
            )}
          </>
        )}
      </div>
      <CorrelateBlastRadiusModal
        binaryAnalysisId={params.id}
        isOpen={blastRadiusOpen}
        onClose={() => setBlastRadiusOpen(false)}
      />
    </div>
  );
}
