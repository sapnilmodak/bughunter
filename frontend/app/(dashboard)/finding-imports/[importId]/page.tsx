'use client';

import { ScannerEvidence } from '@/components/features/scanner/ScannerEvidence';

import { use, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowLeft, FileInput, RefreshCw, SearchX, Trash2 } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import {
  Block,
  Card,
  CodeBlock,
  type Col,
  DetailSkeleton,
  EmptyBlock,
  ExpandTable,
  MiniTable,
  Notice,
  RelTime,
  Sev,
  StripCell,
  Tag,
} from '@/components/features/scanner/ScannerKit';
import { TenantGate } from '@/components/features/workspaces/TenantGate';
import {
  findingImportsApi,
  IMPORT_SEVERITIES,
  importErrorMessage,
  INGESTION_POLL_MS,
  isImportNotFound,
  isIngesting,
  type FindingImport,
  type ImportedFinding,
  type ImportSeverity,
} from '@/lib/api/findingImports';
import { storedTenant } from '@/lib/api/tenant';
import { useUIStore } from '@/lib/store/uiStore';
import { DeleteImportDialog, importKeys, ImportStatusTag, IngestionTag, Pager, SeverityTally } from '../shared';

const PAGE_SIZE = 25;

type RouteProps = { params: Promise<{ importId: string }> };

export default function FindingImportDetailPage(props: RouteProps) {
  return (
    <TenantGate>
      <FindingImportDetail {...props} />
    </TenantGate>
  );
}

/** The route segment may arrive still percent-encoded. */
function decodeSegment(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function FindingImportDetail({ params }: RouteProps) {
  const importId = decodeSegment(use(params).importId);
  const router = useRouter();
  // TenantGate stores the selection before rendering and remounts this view when it changes.
  const [workspaceId] = useState(storedTenant);
  const [deleting, setDeleting] = useState(false);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: importKeys.detail(workspaceId, importId),
    queryFn: () => findingImportsApi.get(workspaceId, importId),
    retry: (failures, e) => !isImportNotFound(e) && failures < 1,
    // Stops once the status leaves "running"; react-query also stops it on unmount.
    refetchInterval: (query) => (isIngesting(query.state.data) ? INGESTION_POLL_MS : false),
  });
  const missing = Boolean(error) && isImportNotFound(error);
  const record = missing ? undefined : data;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Analysis', 'Report import', 'Detail']}
        title="Imported Report"
        icon={FileInput}
        subtitle={record?.filename ?? (isLoading ? 'Loading import...' : undefined)}
        actions={
          <div className="tz-group" style={{ gap: 10 }}>
            <Link href="/finding-imports" className="tz-btn">
              <ArrowLeft aria-hidden /> All imports
            </Link>
            {record && (
              <button type="button" className="tz-btn" data-tone="danger" onClick={() => setDeleting(true)}>
                <Trash2 aria-hidden /> Delete
              </button>
            )}
          </div>
        }
      />

      {isLoading ? (
        <DetailSkeleton />
      ) : missing ? (
        <section className="tz-card">
          <EmptyBlock
            icon={SearchX}
            title="Import not found"
            text="It may have been deleted, belong to another team workspace, or the link is wrong."
          />
        </section>
      ) : !record ? (
        <section className="tz-card" role="alert">
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load this import" text={importErrorMessage(error, 'The import could not be loaded.')}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw aria-hidden /> Try again
            </button>
          </EmptyBlock>
        </section>
      ) : (
        <>
          {error && <Notice>Could not refresh this import: {importErrorMessage(error, 'unknown error')}</Notice>}
          <Summary record={record} />
          {record.status === 'failed' && (
            <div className="tz-note" data-tone="red" role="alert">
              This import failed. See the warnings below for what the server reported.
            </div>
          )}
          {record.status === 'partial' && (
            <Notice>This import is partial: some of the report could not be imported.</Notice>
          )}
          <Warnings warnings={record.warnings} />
          <Ingestion workspaceId={workspaceId} record={record} />
          <Findings workspaceId={workspaceId} record={record} />
        </>
      )}

      <DeleteImportDialog
        workspaceId={workspaceId}
        target={deleting && record ? record : null}
        onClose={() => setDeleting(false)}
        onDeleted={() => router.push('/finding-imports')}
      />
    </div>
  );
}

function Summary({ record }: { record: FindingImport }) {
  return (
    <>
      <div className="tz-strip" aria-label="Import summary">
        <StripCell label="Status" small sub={<RelTime value={record.created_at} />}>
          <ImportStatusTag status={record.status} />
        </StripCell>
        <StripCell label="Project" small>
          <span className="tz-ellipsis" title={record.project}>{record.project}</span>
        </StripCell>
        <StripCell label="Tool" small sub={record.format_id || undefined}>
          <span className="tz-ellipsis" title={record.tool}>{record.tool || '-'}</span>
        </StripCell>
        <StripCell label="Findings">{record.finding_count.toLocaleString()}</StripCell>
        <StripCell label="Skipped" sub="Rows not imported">{record.skipped_count.toLocaleString()}</StripCell>
        <StripCell label="Imported by" small>
          <span className="tz-ellipsis" title={record.created_by}>{record.created_by || '-'}</span>
        </StripCell>
      </div>
      <Card title="Severity">
        <SeverityTally counts={record.severity_counts} />
      </Card>
    </>
  );
}

function Warnings({ warnings }: { warnings: string[] }) {
  if (warnings.length === 0) return null;
  return (
    <Card title={`Warnings (${warnings.length})`}>
      <ul className="sk-points" style={{ maxHeight: 260, overflowY: 'auto' }} tabIndex={0} aria-label="Import warnings">
        {warnings.map((w, i) => (
          <li key={i}>
            <span style={{ overflowWrap: 'anywhere' }}>{w}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function Ingestion({ workspaceId, record }: { workspaceId: string; record: FindingImport }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const run = record.ingestion;
  const running = isIngesting(record);

  const ingest = useMutation({
    mutationFn: () => findingImportsApi.ingest(workspaceId, record.import_id),
    onSuccess: (updated) => {
      queryClient.setQueryData(importKeys.detail(workspaceId, record.import_id), updated);
      const next = updated.ingestion;
      if (!next || next.status === 'failed' || next.errors.length > 0) {
        addToast('Ingestion did not complete cleanly. See the details below.', 'error');
      } else {
        addToast(next.status === 'running' ? 'Ingestion started' : 'Ingestion finished', 'success');
      }
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: importKeys.all(workspaceId) });
      // Intelligence Core screens cache their data per workspace under this key.
      queryClient.invalidateQueries({ queryKey: ['ic', workspaceId] });
    },
  });

  // When a background run finishes, the import list and Intelligence Core screens are stale,
  // and an "already running" error from a retry no longer applies.
  const wasRunning = useRef(running);
  const resetIngest = ingest.reset;
  useEffect(() => {
    if (wasRunning.current && !running) {
      resetIngest();
      queryClient.invalidateQueries({ queryKey: importKeys.list(workspaceId) });
      // Intelligence Core screens cache their data per workspace under this key.
      queryClient.invalidateQueries({ queryKey: ['ic', workspaceId] });
    }
    wasRunning.current = running;
  }, [running, resetIngest, queryClient, workspaceId]);

  const counts = Object.entries(run?.counts ?? {});

  return (
    <Card
      title="Intelligence Core"
      aside={
        <>
          <IngestionTag record={record} />
          <button
            type="button"
            className="tz-btn"
            onClick={() => ingest.mutate()}
            disabled={ingest.isPending || record.finding_count === 0}
          >
            <RefreshCw aria-hidden className={ingest.isPending ? 'animate-spin' : undefined} />
            {ingest.isPending ? 'Starting...' : run ? 'Retry ingestion' : 'Send to Intelligence Core'}
          </button>
        </>
      }
    >
      <div className="sk-form" aria-live="polite">
        {running && (
          <Notice tone="accent">
            Ingestion is running in the background and this page updates automatically. A retry is refused while it runs; a run
            stuck for over an hour (for example after a server restart) can be retried.
          </Notice>
        )}
        {ingest.isError && (
          <div className="tz-note" data-tone="red" role="alert" style={{ overflowWrap: 'anywhere' }}>
            {importErrorMessage(ingest.error, 'Ingestion could not be started.')}
          </div>
        )}
        {!run ? (
          <p className="tz-lead">
            {record.finding_count === 0
              ? 'This import has no findings to ingest.'
              : 'These findings have not been fed into the Intelligence Core.'}
          </p>
        ) : (
          <>
            {run.batch_id && <p className="sk-mono-line">Batch {run.batch_id}</p>}
            {counts.length > 0 && (
              <div className="sk-chips" aria-label="Ingestion counts">
                {counts.map(([name, value]) => (
                  <Tag key={name}>
                    {name.replace(/_/g, ' ')}: {value.toLocaleString()}
                  </Tag>
                ))}
              </div>
            )}
            {run.errors.length > 0 && (
              <Block label={`Ingestion errors (${run.errors.length})`}>
                <MiniTable
                  headers={['Source record', 'Error']}
                  rows={run.errors.map((e) => [
                    <span key="id" className="sk-file">{e.source_id || '-'}</span>,
                    <span key="error" className="sk-line">{e.error}</span>,
                  ])}
                />
              </Block>
            )}
            <p className="sk-hint">
              <Link href="/intelligence#findings" className="sk-link">
                Open Intelligence Core findings
              </Link>
            </p>
          </>
        )}
      </div>
    </Card>
  );
}

const COLUMNS: Col<ImportedFinding>[] = [
  { key: 'severity', header: 'Severity', cell: (f) => <Sev severity={f.severity} score={f.cvss_score} /> },
  { key: 'title', header: 'Finding', cell: (f) => <span className="sk-clamp" style={{ minWidth: 240, maxWidth: 420 }} title={f.title}>{f.title}</span> },
  {
    key: 'target',
    header: 'Target',
    cell: (f) => (
      <div style={{ minWidth: 0, maxWidth: 320 }}>
        <span className="tz-mono sk-wrap">{f.target || '-'}</span>
        {f.target_kind && <span className="tz-cell-sub">{f.target_kind}</span>}
      </div>
    ),
  },
  { key: 'rule', header: 'Rule', cell: (f) => <span className="tz-mono sk-wrap">{f.rule_id || '-'}</span> },
];

/** Report content is untrusted: it is only ever rendered as React text nodes, with no links built from it. */
function FindingDetail({ finding }: { finding: ImportedFinding }) {
  const facts: [string, string][] = [
    ['Target', finding.target],
    ['Location', finding.location],
    ['Rule', finding.rule_id],
    ['CVE', finding.cves.join(', ')],
    ['CWE', finding.cwes.join(', ')],
    ['CVSS score', finding.cvss_score === null ? '' : String(finding.cvss_score)],
  ];
  return (
    <>
      <ScannerEvidence assessment={finding.assessment} />
      {finding.description && (
        <Block label="Description">
          <p>{finding.description}</p>
        </Block>
      )}
      <div className="sk-detail-grid">
        {facts
          .filter(([, value]) => value)
          .map(([label, value]) => (
            <Block key={label} label={label}>
              <span className="sk-file" style={{ whiteSpace: 'pre-wrap' }}>{value}</span>
            </Block>
          ))}
      </div>
      {finding.remediation && (
        <Block label="Remediation">
          <p>{finding.remediation}</p>
        </Block>
      )}
      {finding.evidence ? (
        <CodeBlock title="Evidence" code={finding.evidence} maxHeight={320} />
      ) : (
        <p className="sk-hint">The report included no evidence for this finding.</p>
      )}
    </>
  );
}

function Findings({ workspaceId, record }: { workspaceId: string; record: FindingImport }) {
  const [severity, setSeverity] = useState<ImportSeverity | 'all'>('all');
  const [offset, setOffset] = useState(0);
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: [...importKeys.findings(workspaceId, record.import_id), severity, offset],
    queryFn: () =>
      findingImportsApi.findings(workspaceId, record.import_id, {
        limit: PAGE_SIZE,
        offset,
        severity: severity === 'all' ? undefined : severity,
      }),
    placeholderData: (previous) => previous,
  });
  const rows = data?.items ?? [];

  const choose = (next: ImportSeverity | 'all') => {
    setSeverity(next);
    setOffset(0);
  };

  return (
    <section className="tz-card" aria-label="Imported findings" aria-busy={isFetching}>
      <header className="tz-card-head">
        <h2 className="tz-card-title">Findings</h2>
      </header>
      <div className="sk-filterbar">
        <div className="tz-group" role="group" aria-label="Severity filter">
          <button type="button" className="tz-chip" aria-pressed={severity === 'all'} onClick={() => choose('all')}>
            All <span className="tz-n">{record.finding_count}</span>
          </button>
          {IMPORT_SEVERITIES.map((s) => (
            <button
              key={s}
              type="button"
              className="tz-chip"
              data-sev={s}
              aria-pressed={severity === s}
              onClick={() => choose(severity === s ? 'all' : s)}
            >
              <span className="tz-dot" />
              {s} <span className="tz-n">{record.severity_counts[s]}</span>
            </button>
          ))}
        </div>
        {isFetching && <span className="sk-count" role="status">Loading...</span>}
      </div>

      {isError ? (
        <div role="alert">
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load findings" text={importErrorMessage(error, 'The findings could not be loaded.')}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw aria-hidden /> Try again
            </button>
          </EmptyBlock>
        </div>
      ) : isLoading ? (
        <div className="sk-pad" aria-label="Loading findings">
          {[90, 74, 82, 66].map((w) => (
            <span key={w} className="tz-skel" style={{ width: `${w}%`, height: 11 }} />
          ))}
        </div>
      ) : rows.length === 0 ? (
        <EmptyBlock
          icon={SearchX}
          title={offset > 0 ? 'Nothing on this page' : severity === 'all' ? 'No findings' : `No ${severity} findings`}
          text={severity === 'all' && offset === 0 ? 'No findings were imported from this report.' : undefined}
        >
          {(severity !== 'all' || offset > 0) && (
            <button type="button" className="tz-btn" onClick={() => choose('all')}>
              Show all findings
            </button>
          )}
        </EmptyBlock>
      ) : (
        <>
          <ExpandTable
            key={`${severity}-${offset}`}
            label="Imported findings"
            rows={rows}
            columns={COLUMNS}
            minWidth={820}
            rowKey={(f, i) => `${f.finding_id}-${i}`}
            renderDetail={(f) => <FindingDetail finding={f} />}
          />
          <Pager offset={offset} limit={PAGE_SIZE} total={data?.total ?? 0} noun="finding" onOffset={setOffset} />
        </>
      )}
    </section>
  );
}
