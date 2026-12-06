'use client';

import { ScannerEvidence } from '@/components/features/scanner/ScannerEvidence';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { sastApi, type SASTFinding } from '@/lib/api/sast';
import { AlertTriangle, ShieldCheck } from 'lucide-react';
import {
  AiReviewCard,
  Block,
  Card,
  CategoryTiles,
  CodeBlock,
  type Col,
  DetailSkeleton,
  DownloadButton,
  EmptyBlock,
  ExpandTable,
  FailedPanel,
  FilterBar,
  HeaderActions,
  Notice,
  NotFoundCard,
  ProgressPanel,
  Sev,
  SummaryStrip,
  Tag,
  TierTag,
  countBy,
} from '@/components/features/scanner/ScannerKit';
import { DeleteScanButton, useLiveProgress } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { isLiveStatus } from '@/components/features/scan-lifecycle/logic';
import { useRouter } from 'next/navigation';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info';
type Tier = 'confirmed' | 'needs_review' | 'advisory' | 'suppressed';

const TIER_TABS: { id: Tier; label: string; hint: string }[] = [
  { id: 'confirmed', label: 'Confirmed', hint: 'A data-flow engine traced attacker input to the sink with every step resolved, or a very-high-precision query matched. Not tested at runtime.' },
  { id: 'needs_review', label: 'Needs review', hint: 'Not proven: a pattern match, or a traced path with an unresolved step. It may be a false positive; confirm before acting.' },
  { id: 'advisory', label: 'Advisory', hint: 'Semgrep audit rules: places worth reviewing, with lower confidence and no evidence that attacker input reaches them. Not counted in the risk score or release gates.' },
  { id: 'suppressed', label: 'Hidden signals', hint: 'Keyword-only matches and duplicates of a stronger finding. Not counted; shown for transparency.' },
];

const tierOf = (f: SASTFinding): Tier => (f.confidence_tier as Tier) || 'needs_review';

const CATEGORY_LABEL: Record<string, string> = {
  sql_injection: 'SQL Injection',
  command_injection: 'Command Injection',
  path_traversal: 'Path Traversal',
  ssrf: 'Server-Side Request Forgery',
  insecure_deserialization: 'Insecure Deserialization',
  xss: 'Cross-Site Scripting',
  weak_cryptography: 'Weak Cryptography',
  insecure_randomness: 'Insecure Randomness',
  hardcoded_crypto_key: 'Hardcoded Crypto Key',
  disabled_cert_verification: 'Disabled Certificate Verification',
  integer_overflow: 'Integer Overflow',
  buffer_overflow: 'Buffer/Bounds Overflow',
  use_after_free: 'Use-After-Free',
  race_condition_toctou: 'Race Condition (TOCTOU)',
  tainted_flow: 'Tainted Data Flow',
  code_injection: 'Code Injection',
  template_injection: 'Template Injection',
  open_redirect: 'Open Redirect',
  ldap_injection: 'LDAP Injection',
  xpath_injection: 'XPath Injection',
  xxe: 'XML External Entity',
  trust_boundary: 'Trust Boundary',
  weak_hash: 'Weak Hash',
  weak_randomness: 'Weak Randomness',
  insecure_cookie: 'Insecure Cookie',
};

const ENGINE_LABEL: Record<string, string> = {
  pattern: 'pattern',
  semgrep: 'dataflow',
  codeql: 'codeql',
  taint: 'anaveshak',
};
const ENGINE_TITLE: Record<string, string> = {
  pattern: 'Built-in pattern rule',
  taint: 'Anaveshak data-flow analysis (Python, Java, JavaScript/TypeScript, Go)',
  semgrep: 'Semgrep AST / dataflow taint-tracking',
  codeql: 'CodeQL interprocedural dataflow',
};

const REACH_TONE: Record<string, 'accent' | 'green' | 'amber' | undefined> = {
  entrypoint: 'accent',
  reachable: 'green',
  not_imported: 'amber',
};

const SEVS = ['critical', 'high', 'medium', 'low', 'info'] as const;

export default function SASTResultsPage(props: { params: Promise<{ id: string }> }) {
  return (
    <TenantGate>
      <SASTResultsView {...props} />
    </TenantGate>
  );
}

function SASTResultsView({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [expandedCategory, setExpandedCategory] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [tierFilter, setTierFilter] = useState<Tier>('confirmed');
  const [isDownloading, setIsDownloading] = useState(false);

  const { data: scan, isLoading } = useQuery({
    queryKey: ['sast-scan', params.id],
    queryFn: () => sastApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      // Live updates come from /progress below; this slow refetch is only a fallback.
      return status === 'completed' || status === 'failed' ? false : 15000;
    },
  });
  const router = useRouter();
  const live = useLiveProgress({
    queryKey: ['sast-scan', params.id],
    status: scan?.status,
    fetchProgress: () => sastApi.getProgress(params.id),
  });

  const results = scan?.results;

  const downloadReport = async () => {
    setIsDownloading(true);
    try {
      const blob = await sastApi.exportPdf(params.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `anaveshak-sast-${params.id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloading(false);
    }
  };

  // Advisory matches arrive in their own list: they are not findings the scan counts.
  const allFindings = useMemo(
    () => [...(results?.findings || []), ...(results?.advisory_findings || [])],
    [results]
  );

  const tierCounts = useMemo(() => {
    const c: Record<Tier, number> = { confirmed: 0, needs_review: 0, advisory: 0, suppressed: 0 };
    allFindings.forEach((f) => { c[tierOf(f)] += 1; });
    return c;
  }, [allFindings]);

  // Findings in the active tier only: category tiles and the table share this
  // set so counts never include suppressed keyword matches.
  const tierFindings = useMemo(
    () => allFindings.filter((f) => tierOf(f) === tierFilter),
    [allFindings, tierFilter]
  );

  const findingsByCategory = useMemo(() => {
    const map: Record<string, SASTFinding[]> = {};
    tierFindings.forEach((f) => {
      map[f.category] = map[f.category] || [];
      map[f.category].push(f);
    });
    return map;
  }, [tierFindings]);

  const baseFindings = expandedCategory ? findingsByCategory[expandedCategory] || [] : tierFindings;

  const visibleFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return baseFindings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.description.toLowerCase().includes(q) ||
        f.file.toLowerCase().includes(q) ||
        f.cwe.toLowerCase().includes(q)
      );
    });
  }, [baseFindings, searchQuery, severityFilter]);

  const activeTab = TIER_TABS.find((t) => t.id === tierFilter)!;
  const sevCounts = countBy(baseFindings, (f) => f.severity);

  const columns: Col<SASTFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    {
      key: 'file',
      header: 'Location',
      cell: (f) => (
        <div style={{ minWidth: 0 }}>
          <span className="tz-ellipsis tz-mono" style={{ maxWidth: 300 }} title={`${f.file}:${f.line}`}>
            {f.file}
          </span>
          <span className="tz-cell-sub">line {f.line}</span>
        </div>
      ),
    },
    { key: 'cwe', header: 'CWE', cell: (f) => <span className="tz-mono tz-muted">{f.cwe}</span> },
    { key: 'conf', header: 'Confidence', cell: (f) => <TierTag tier={tierOf(f)} title={f.confidence_reason} /> },
    {
      key: 'engine',
      header: 'Engine',
      cell: (f) => (
        <Tag tone={f.engine === 'semgrep' || f.engine === 'taint' ? 'accent' :f.engine === 'codeql' ? 'blue' : undefined} title={ENGINE_TITLE[f.engine || 'pattern']}>
          {ENGINE_LABEL[f.engine || 'pattern'] || 'pattern'}
        </Tag>
      ),
    },
    {
      key: 'reach',
      header: 'Reach',
      cell: (f) =>
        f.reachability && f.reachability.supported ? (
          <Tag tone={REACH_TONE[f.reachability.status]} title={f.reachability.reason}>
            {f.reachability.status === 'not_imported' ? (f.reachability_demoted ? 'orphan - demoted' : 'orphan') : f.reachability.status}
          </Tag>
        ) : (
          <span className="tz-muted">-</span>
        ),
    },
    { key: 'desc', header: 'Description', cell: (f) => <span className="sk-clamp" style={{ minWidth: 240, maxWidth: 420 }} title={f.description}>{f.description}</span> },
  ];

  const header = (
    <ConsoleHeader
      crumbs={['Console', 'SAST Scan']}
      title="SAST Scan"
      subtitle={scan?.file_path ?? (isLoading ? 'Loading scan...' : undefined)}
      actions={
        scan ? (
          <HeaderActions status={scan.status}>
            <DeleteScanButton
              noun="scan"
              name={scan.file_path || params.id}
              status={scan.status}
              onDelete={() => sastApi.delete(params.id)}
              invalidate={[['sast-scans']]}
              onDeleted={() => router.push('/sast')}
            />
            {scan.status === 'completed' && <DownloadButton onClick={downloadReport} busy={isDownloading} />}
          </HeaderActions>
        ) : undefined
      }
    />
  );

  if (isLoading) {
    return (
      <div className="console-stack">
        {header}
        <DetailSkeleton />
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="console-stack">
        {header}
        <NotFoundCard noun="Scan" />
      </div>
    );
  }

  return (
    <div className="console-stack">
      {header}

      {isLiveStatus(scan.status) && (
        <>
          <ProgressPanel stage={(live.progress ?? scan.progress)?.stage} percentage={(live.progress ?? scan.progress)?.percentage} />
          {live.error && <Notice>Live progress unavailable: {live.error}</Notice>}
        </>
      )}
      {scan.status === 'failed' && <FailedPanel error={scan.progress?.error} />}

      {scan.status === 'completed' && results && (
        <>
          <SummaryStrip
            status={scan.status}
            target={scan.file_path}
            createdAt={scan.created_at}
            updatedAt={scan.updated_at}
            riskScore={results.risk_score}
            riskBand={results.risk_band}
            riskLabel="Risk score"
            summaryText={`${results.files_scanned} files scanned${results.truncated ? ' - list truncated' : ''}`}
            findingCount={results.findings.length}
            counts={results.counts_by_severity}
            extra={[
              {
                label: 'Confidence',
                value: <span>{tierCounts.confirmed} <span className="tz-muted" style={{ fontSize: 13, fontWeight: 400 }}>confirmed</span></span>,
                sub: `${tierCounts.needs_review} to review - ${tierCounts.advisory} advisory - ${tierCounts.suppressed} hidden`,
              },
            ]}
          />

          <Card
            title="Summary"
            sub="Risk score is computed from confirmed findings only."
            aside={
              <>
                {(['Semgrep', 'CodeQL'] as const).map((name) => {
                  const eng = name === 'Semgrep' ? results.semgrep : results.codeql;
                  return eng ? (
                    <Tag key={name} tone={eng.available ? 'green' : 'amber'} title={eng.available ? undefined : eng.reason || eng.error}>
                      {name}: {eng.available ? 'ran' : 'not available'}
                    </Tag>
                  ) : null;
                })}
              </>
            }
          >
            <p className="tz-lead">{results.summary}</p>
            {Object.entries(results.language_breakdown || {}).length > 0 && (
              <div className="sk-chips" style={{ marginTop: 10 }} aria-label="Languages">
                {Object.entries(results.language_breakdown).map(([lang, count]) => (
                  <Tag key={lang}>{lang} ({count})</Tag>
                ))}
              </div>
            )}
            {(results.semgrep || results.codeql) && !results.codeql?.available && !results.semgrep?.available && !results.dataflow?.available && (
              <div style={{ marginTop: 10 }}>
                <Notice>No dataflow engine ran: findings cannot be auto-confirmed.</Notice>
              </div>
            )}
          </Card>

          {results.ai_review && <AiReviewCard review={results.ai_review} />}

          <section className="tz-card">
            <div className="tz-tabs" role="tablist" aria-label="Finding confidence">
              {TIER_TABS.map((tab) => (
                <button
                  key={tab.id}
                  role="tab"
                  type="button"
                  className="tz-tab"
                  aria-selected={tierFilter === tab.id}
                  onClick={() => { setTierFilter(tab.id); setExpandedCategory(null); }}
                >
                  {tab.label} <span className="tz-n">{tierCounts[tab.id]}</span>
                </button>
              ))}
            </div>
            <p className="tz-card-sub" style={{ padding: '10px 16px 0' }}>{activeTab.hint}</p>
            {tierFilter === 'advisory' && results.advisory_truncated && <Notice>The advisory list is truncated.</Notice>}

            {tierFindings.length === 0 ? (
              <EmptyBlock
                icon={ShieldCheck}
                title={`No ${activeTab.label.toLowerCase()} findings`}
                text={
                  tierFilter === 'confirmed' && tierCounts.needs_review > 0
                    ? `${tierCounts.needs_review} finding(s) need review. Static analysis cannot prove the absence of bugs.`
                    : 'Static analysis cannot prove the absence of bugs.'
                }
              />
            ) : (
              <>
                <div style={{ padding: 12 }}>
                  <CategoryTiles
                    active={expandedCategory}
                    onToggle={(id) => setExpandedCategory(expandedCategory === id ? null : id)}
                    items={Object.entries(findingsByCategory).map(([category, list]) => ({
                      id: category,
                      label: CATEGORY_LABEL[category] || category,
                      count: list.length,
                      icon: AlertTriangle,
                    }))}
                  />
                </div>
                <FilterBar
                  search={searchQuery}
                  onSearch={setSearchQuery}
                  placeholder="Search findings..."
                  severities={SEVS}
                  counts={sevCounts}
                  severity={severityFilter}
                  onSeverity={(v) => setSeverityFilter(v as SeverityFilter)}
                  shown={visibleFindings.length}
                  total={baseFindings.length}
                />
                <ExpandTable
                  label="SAST findings"
                  rows={visibleFindings}
                  columns={columns}
                  minWidth={900}
                  maxHeight={620}
                  rowKey={(f, i) => `${f.file}:${f.line}:${f.rule_id}:${i}`}
                  renderDetail={(f) => (
                    <>
                      <ScannerEvidence assessment={f.assessment} />
                      <Block label="Description">
                        <p>{f.description}</p>
                      </Block>
                      {f.snippet && <CodeBlock title={`${f.file}:${f.line}`} code={f.snippet} maxHeight={220} />}
                      <div className="sk-detail-grid">
                        {f.dataflow_steps && f.dataflow_steps.length > 0 && (
                          <Block label="Dataflow path">
                            <ol className="sk-flow">
                              {f.dataflow_steps.map((s, i) => (
                                <li key={i}>
                                  {s.role ? `${s.role.replace('taint_', '')}: ` : `${i + 1}. `}
                                  {s.file ? `${s.file}:` : ''}{s.line} {s.message || s.content || ''}
                                </li>
                              ))}
                            </ol>
                          </Block>
                        )}
                        {f.corroborated_by && f.corroborated_by.length > 0 && (
                          <Block label="Also reported by">
                            <p>{f.corroborated_by.join(', ')}</p>
                          </Block>
                        )}
                        {f.confidence_reason && (
                          <Block label="Why this confidence">
                            <p>{f.confidence_reason}</p>
                          </Block>
                        )}
                        {f.llm_available && f.llm_explanation && (
                          <Block label={`LLM review (${f.llm_exploitability} exploitability)`}>
                            <p>{f.llm_explanation}</p>
                          </Block>
                        )}
                      </div>
                    </>
                  )}
                />
              </>
            )}
          </section>
        </>
      )}
    </div>
  );
}
