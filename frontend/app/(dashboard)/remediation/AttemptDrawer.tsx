'use client';

import { useQuery } from '@tanstack/react-query';
import { ExternalLink, RefreshCw } from 'lucide-react';
import { remediationApi } from '@/lib/api/remediation';
import { StatusDot } from '@/components/features/scans/TriageKit';
import { formatDate } from '@/lib/utils/formatters';
import { Drawer } from '../_ops/ops';

/** Only http(s) links from the server are made clickable. */
const safeUrl = (url: string | null) => (url && /^https?:\/\//i.test(url) ? url : null);

/** Full record of one remediation attempt, including the explanation or failure reason. */
export function AttemptDrawer({ attemptId, onClose }: { attemptId: string | null; onClose: () => void }) {
  const query = useQuery({
    queryKey: ['remediation', 'attempt', attemptId],
    queryFn: () => remediationApi.getAttempt(attemptId as string),
    enabled: Boolean(attemptId),
  });
  const a = query.data;
  const link = safeUrl(a?.pr_url ?? null);

  const rows: Array<[string, string | null | undefined]> = a
    ? [
        ['Attempt ID', a.attempt_id],
        ['Repository', a.github_owner && a.github_repo ? `${a.github_owner}/${a.github_repo}` : null],
        ['File', a.file_path],
        ['Branch', a.branch],
        ['Finding ID', a.finding_id],
        ['Scan ID', a.scan_id],
        ['Created by', a.created_by],
        ['Created', a.created_at ? formatDate(a.created_at * 1000, 'PPpp') : null],
        ['Updated', a.updated_at ? formatDate(a.updated_at * 1000, 'PPpp') : null],
      ]
    : [];

  return (
    <Drawer
      open={Boolean(attemptId)}
      onClose={onClose}
      title="Remediation attempt"
      sub={a?.file_path || attemptId || ''}
      width={620}
      footer={<button type="button" className="tz-btn" onClick={onClose}>Close</button>}
    >
      {query.isLoading ? (
        <p className="tz-muted">Loading attempt...</p>
      ) : query.isError ? (
        <div className="tz-note" data-tone="red" role="alert">
          {(query.error as { message?: string })?.message || 'Could not load the attempt'}
          <button type="button" className="tz-btn" style={{ marginLeft: 10 }} onClick={() => void query.refetch()}>
            <RefreshCw /> Try again
          </button>
        </div>
      ) : a ? (
        <>
          <StatusDot status={a.status === 'succeeded' ? 'completed' : 'failed'} label={a.status} />
          {a.error && (
            <div className="tz-note" data-tone="red" role="alert" style={{ overflowWrap: 'anywhere' }}>
              {a.error}
            </div>
          )}
          <dl style={{ display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '6px 14px', fontSize: 12.5 }}>
            {rows.map(([label, value]) => (
              <div key={label} style={{ display: 'contents' }}>
                <dt className="tz-muted">{label}</dt>
                <dd className="tz-mono" style={{ margin: 0, overflowWrap: 'anywhere' }}>{value || '-'}</dd>
              </div>
            ))}
          </dl>
          <div>
            <h3 className="ops-section-h">Explanation</h3>
            <p style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', fontSize: 13 }}>
              {a.explanation || 'No explanation was recorded for this attempt.'}
            </p>
          </div>
          {link ? (
            <a href={link} target="_blank" rel="noreferrer noopener" className="ops-link">
              View pull request #{a.pr_number} <ExternalLink style={{ width: 12, height: 12, display: 'inline' }} />
            </a>
          ) : (
            <p className="tz-muted">No pull request was opened.</p>
          )}
        </>
      ) : null}
    </Drawer>
  );
}
