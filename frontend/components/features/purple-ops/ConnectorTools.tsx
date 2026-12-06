'use client';

/** Read-only inspection of one connector: last real health check, ad hoc search, query validation and field availability. */
import { useState } from 'react';
import { Panel } from '@/components/console';
import { Row, purpleOps } from '@/lib/api/purple-ops';
import { Action, Code, Empty, Form, H, Loaded, Status, Table, fmt, useGet, usePurple } from './kit';

const LANGUAGES: [string, string][] = [['lucene', 'Lucene'], ['esql', 'ES|QL'], ['eql', 'EQL'], ['spl', 'SPL'], ['kql', 'KQL']];

export function ConnectorTools({ ws, id, enabled }: { ws: string; id: string; enabled: boolean }) {
  const health = useGet(ws, `connectors/${id}/health`);
  const [search, setSearch] = useState<{ body: Row; result: Row } | null>(null);
  const [verdict, setVerdict] = useState<Row | null>(null);
  const [fields, setFields] = useState<Row | null>(null);
  const { canWrite } = usePurple();
  const runSearch = async (body: Row) => ({ body, result: await purpleOps.post(ws, `connectors/${id}/query`, body) });
  return (
    <Panel title="Connector tools">
      <H>Last real check</H>
      <Loaded q={health}>
        {(h) => (
          <p className="text-sm"><Status v={h.health_status} /> {h.health_detail ?? 'no detail recorded'}<br /><span className="text-xs text-text-secondary">Checked {fmt(h.checked_at)} · last sync {fmt(h.last_sync_at)}. {h.note}.</span></p>
        )}
      </Loaded>
      {!enabled && <p className="mt-1 text-xs text-amber-300">This connector is disabled; searches and field checks are refused until it is enabled.</p>}

      <H>Inspect source records (not stored, secrets redacted)</H>
      <Form submit="Run search" disabled={!canWrite} why="Requires purple:write." onDone={setSearch}
        run={(v) => { setSearch(null); return runSearch({ query: v.query ?? null, since: v.since, until: v.until, size: v.size ?? 100 }); }}
        fields={[{ name: 'query', label: 'Query (empty = everything in the window; some connector kinds accept no query)', type: 'textarea', rows: 2 }, { name: 'since', label: 'From', type: 'datetime', required: true }, { name: 'until', label: 'To (at most 31 days after From)', type: 'datetime', required: true }, { name: 'size', label: 'Records per page (1-500)', type: 'number' }]} />
      {search && (
        <div className="mt-2">
          <p className="text-xs">{search.result.records?.length ?? 0} records on this page · total {search.result.total ?? 'not reported'}{search.result.timed_out ? ' · the source timed out: the result is incomplete' : ''}</p>
          {search.result.records?.length ? <Code value={search.result.records} /> : <Empty>No record in this window.</Empty>}
          {search.result.next !== null && search.result.next !== undefined && <Action label="Next page" disabled={!canWrite} onDone={setSearch} run={() => runSearch({ ...search.body, after: search.result.next })} />}
        </div>
      )}

      <H>Validate a query</H>
      <p className="text-xs text-text-secondary">A language the connector supports is checked by the connected system. Otherwise only the syntax (and any field list you give) is checked and nothing is executed.</p>
      <Form submit="Validate query" disabled={!canWrite} why="Requires purple:write." onDone={setVerdict}
        run={(v) => { setVerdict(null); return purpleOps.post(ws, `connectors/${id}/validate-query`, { query: v.query, language: v.language, schema_fields: v.schema_fields ?? null }); }}
        fields={[{ name: 'language', label: 'Language', type: 'select', required: true, options: LANGUAGES, initial: 'lucene' }, { name: 'query', label: 'Query to validate', type: 'textarea', rows: 3, required: true }, { name: 'schema_fields', label: 'Known field names (syntax checks only)', type: 'list' }]} />
      {verdict && (
        <div role="status" className="mt-2 text-sm">
          <p><Status v={verdict.valid ? 'valid' : 'invalid'} /> {'fields' in verdict ? 'Syntax check only; not executed against any system.' : 'Checked by the connected system.'}</p>
          {verdict.errors?.length > 0 && <ul className="list-disc pl-5 text-xs text-red-300">{verdict.errors.map((e: string, i: number) => <li key={i}>{e}</li>)}</ul>}
          {'fields' in verdict && <p className="text-xs text-text-secondary">Referenced fields: {verdict.fields.join(', ') || 'none found'}. Unknown against your list: {verdict.unknown_fields.join(', ') || 'none'}.</p>}
        </div>
      )}

      <H>Field availability</H>
      <Form submit="Check fields" disabled={!enabled || !canWrite} why={!enabled ? 'The connector is disabled.' : 'Requires purple:write.'} onDone={setFields}
        run={(v) => { setFields(null); return purpleOps.post(ws, `connectors/${id}/fields`, { fields: v.fields }); }}
        fields={[{ name: 'fields', label: 'Field names (up to 100)', type: 'list', required: true }]} />
      {fields && (
        <Table rowKey="field" empty="No field checked."
          rows={[...Object.entries((fields.available ?? {}) as Row).map(([field, types]) => ({ field, types: (types as string[]).join(', ') })), ...((fields.missing ?? []) as string[]).map((field) => ({ field, types: null }))]}
          cols={[['Field', (r) => r.field], ['Types', (r) => r.types ?? <span className="text-red-300">missing</span>]]} />
      )}
    </Panel>
  );
}
