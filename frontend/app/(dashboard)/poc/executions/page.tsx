'use client';

import { ConsoleHeader } from '@/components/console';
import { Fragment, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ScrollText, ChevronRight, AlertTriangle, RefreshCw, SearchX } from 'lucide-react';
import { pocApi } from '@/lib/api/exploitdb';
import { PocExecutionLogEntry } from '@/types';
import { CodeBlock, EmptyBlock, RelTime, SkeletonRows, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { Actor, Chip, SearchBox } from '../../_ops/ops';

type Outcome = 'denied' | 'success' | 'failed';
const outcomeOf = (e: PocExecutionLogEntry): Outcome =>
  e.exit_code === null || e.exit_code === undefined ? 'denied' : e.exit_code === 0 ? 'success' : 'failed';

export default function PocExecutionsPage() {
  const [q, setQ] = useState('');
  const [outcome, setOutcome] = useState<'' | Outcome>('');
  const [open, setOpen] = useState<number | null>(null);

  const { data: executions, isLoading, isError, refetch } = useQuery({
    queryKey: ['poc-executions'],
    queryFn: () => pocApi.executions(),
  });

  const all: PocExecutionLogEntry[] = useMemo(() => executions || [], [executions]);
  const counts = useMemo(() => {
    const c = { success: 0, failed: 0, denied: 0 };
    all.forEach((e) => (c[outcomeOf(e)] += 1));
    return c;
  }, [all]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return all.filter(
      (e) =>
        (!outcome || outcomeOf(e) === outcome) &&
        (!needle || `${e.edb_id || ''} ${e.target} ${e.executed_by}`.toLowerCase().includes(needle))
    );
  }, [all, q, outcome]);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'PoC Execution Log']} title="PoC Execution Log" icon={ScrollText} subtitle="Audit trail of every Exploit-DB PoC run or denied attempt, success or failure." />

      <div className="tz-strip" aria-label="Execution summary">
        <StripCell label="Executions" sub="Logged attempts">{isLoading ? '-' : all.length}</StripCell>
        <StripCell label="Succeeded" sub="Exit code 0">{isLoading ? '-' : counts.success}</StripCell>
        <StripCell label="Failed" sub="Non-zero exit">
          <span style={counts.failed > 0 ? { color: 'var(--amber)' } : undefined}>{isLoading ? '-' : counts.failed}</span>
        </StripCell>
        <StripCell label="Denied" sub="Blocked by authorization gate">
          <span style={counts.denied > 0 ? { color: 'var(--red)' } : undefined}>{isLoading ? '-' : counts.denied}</span>
        </StripCell>
      </div>

      <section className="tz-card" aria-label="PoC executions">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Search EDB-ID, target or operator..." label="Search executions" />
          <span className="tz-group" role="group" aria-label="Result">
            <span className="tz-group-label">Result</span>
            <Chip active={!outcome} onClick={() => setOutcome('')}>All</Chip>
            <Chip active={outcome === 'success'} onClick={() => setOutcome('success')} count={counts.success}>Success</Chip>
            <Chip active={outcome === 'failed'} onClick={() => setOutcome('failed')} count={counts.failed}>Failed</Chip>
            <Chip active={outcome === 'denied'} onClick={() => setOutcome('denied')} count={counts.denied}>Denied</Chip>
          </span>
        </div>
        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load execution log" text="The API did not respond. Check the connection and try again.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && rows.length === 0 ? (
          <EmptyBlock icon={q || outcome ? SearchX : ScrollText} title={all.length === 0 ? 'No PoC executions' : 'No executions match'} text={all.length === 0 ? 'Every Exploit-DB PoC run or denied attempt will be recorded here.' : 'Try a different search or result filter.'} />
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th style={{ width: 28 }}><span className="sr-only">Expand</span></th>
                  <th>Executed</th>
                  <th>EDB-ID</th>
                  <th>Target</th>
                  <th>Executed by</th>
                  <th>Result</th>
                  <th className="tz-num">Duration</th>
                </tr>
              </thead>
              {isLoading ? (
                <SkeletonRows rows={8} cols={7} />
              ) : (
                <tbody>
                  {rows.map((e) => {
                    const o = outcomeOf(e);
                    const isOpen = open === e.id;
                    return (
                      <Fragment key={e.id}>
                        <tr
                          className="tz-row"
                          tabIndex={0}
                          aria-expanded={isOpen}
                          onClick={() => setOpen(isOpen ? null : e.id)}
                          onKeyDown={(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), setOpen(isOpen ? null : e.id))}
                        >
                          <td><ChevronRight className="ops-chev" data-open={isOpen} /></td>
                          <td><RelTime value={e.executed_at} seconds /></td>
                          <td><code className="tz-mono">{e.edb_id || '—'}</code></td>
                          <td><code className="tz-mono tz-ellipsis" style={{ maxWidth: 300 }} title={e.target}>{e.target}</code></td>
                          <td><Actor name={e.executed_by} /></td>
                          <td>
                            {o === 'denied' ? <Tag tone="red">Denied</Tag> : o === 'success' ? <Tag tone="green">Success</Tag> : <Tag tone="amber">Exit {e.exit_code}</Tag>}
                          </td>
                          <td className="tz-num">{e.duration_ms != null ? `${e.duration_ms}ms` : '—'}</td>
                        </tr>
                        {isOpen && (
                          <tr className="ops-expand">
                            <td />
                            <td colSpan={6}>
                              <div style={{ display: 'grid', gap: 10, padding: '6px 0 12px' }}>
                                {e.command && <CodeBlock title="Command" code={e.command} maxHeight={160} />}
                                {e.stdout && <CodeBlock title="stdout" code={e.stdout} maxHeight={220} />}
                                {e.stderr && <CodeBlock title="stderr" code={e.stderr} maxHeight={220} />}
                                {!e.command && !e.stdout && !e.stderr && (
                                  <p className="tz-muted" style={{ margin: 0, fontSize: 12.5 }}>
                                    {o === 'denied' ? 'This attempt was denied before execution; no output was captured.' : 'No command output was recorded for this run.'}
                                  </p>
                                )}
                                <dl className="ops-kvgrid">
                                  <div><dt>Finding</dt><dd className="tz-mono">{e.finding_id || '-'}</dd></div>
                                  <div><dt>Authorized target</dt><dd className="tz-mono">{e.authorized_target_id || '-'}</dd></div>
                                </dl>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              )}
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
