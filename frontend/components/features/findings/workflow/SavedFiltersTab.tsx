'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bookmark, Play, Plus, Trash2 } from 'lucide-react';
import { Card, EmptyBlock, RelTime, SEVERITY_ORDER, statusText } from '@/components/features/scans/TriageKit';
import { findingsApi, type FindingRow, type SavedFindingFilter } from '@/lib/api/findings';
import { useUIStore } from '@/lib/store/uiStore';
import { useFindingStore } from '@/lib/store/findingStore';
import { RECORD_STATUSES, buildFilterCriteria, describeCriteria, errorText, findingKey, type SavedFilterForm } from '@/lib/findings/workflow';
import { FindingRowsTable, OffsetPager, QueryError, useGate } from './shared';

const PAGE = 50;

function Toggle({ options, value, onChange, label }: { options: readonly string[]; value: string[]; onChange: (v: string[]) => void; label: string }) {
  return (
    <div className="tz-group" role="group" aria-label={label} style={{ flexWrap: 'wrap', marginBottom: 10 }}>
      <span className="tz-group-label">{label}</span>
      {options.map((o) => (
        <button key={o} type="button" className="tz-chip" aria-pressed={value.includes(o)} onClick={() => onChange(value.includes(o) ? value.filter((v) => v !== o) : [...value, o])}>
          {statusText(o)}
        </button>
      ))}
    </div>
  );
}

export function SavedFiltersTab({ selection, onToggle }: { selection: string[]; onToggle: (id: string) => void }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const current = useFindingStore((s) => s.filters);
  const noRead = useGate('findings:read');
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [form, setForm] = useState<SavedFilterForm>({});
  const [formError, setFormError] = useState('');
  const [applied, setApplied] = useState<SavedFindingFilter | null>(null);
  const [offset, setOffset] = useState(0);

  const list = useQuery({ queryKey: ['findings-workflow', 'saved-filters'], queryFn: () => findingsApi.savedFilters() });
  const results = useQuery({
    queryKey: ['findings-workflow', 'applied', applied?.filter_id, offset],
    queryFn: () => findingsApi.applySavedFilter(applied!.filter_id, PAGE, offset),
    enabled: Boolean(applied),
  });

  const create = useMutation({
    mutationFn: (criteria: Record<string, unknown>) =>
      findingsApi.createSavedFilter({ name: name.trim(), description: description.trim() || undefined, filters: criteria }),
    onSuccess: (saved) => {
      addToast(`Saved filter "${saved.name}".`, 'success');
      setCreating(false);
      setName('');
      setDescription('');
      queryClient.invalidateQueries({ queryKey: ['findings-workflow', 'saved-filters'] });
    },
    onError: (e) => addToast(errorText(e), 'error'),
  });

  const remove = useMutation({
    mutationFn: (id: string) => findingsApi.deleteSavedFilter(id),
    onSuccess: (_r, id) => {
      if (applied?.filter_id === id) setApplied(null);
      addToast('Saved filter deleted.', 'success');
      queryClient.invalidateQueries({ queryKey: ['findings-workflow', 'saved-filters'] });
    },
    onError: (e) => addToast(errorText(e), 'error'),
  });

  const openForm = () => {
    // Start from whatever is filtered on the "All findings" tab.
    setForm({ severity: current.severity, status: current.status, scanId: current.scan_id });
    setFormError('');
    setCreating(true);
  };

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    try {
      create.mutate(buildFilterCriteria(form));
      setFormError('');
    } catch (error) {
      setFormError(errorText(error));
    }
  };

  const text = (key: keyof SavedFilterForm, label: string, placeholder = '') => (
    <label className="tz-field">
      <span>{label}</span>
      <input value={(form[key] as string) || ''} placeholder={placeholder} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
    </label>
  );

  const rows: FindingRow[] = (results.data || []).map((f) => ({
    finding_id: findingKey(f),
    vulnerability: f.vulnerability,
    endpoint: f.endpoint,
    severity: f.severity,
    status: f.lifecycle?.status || f.status,
    owner: f.owner,
  }));

  return (
    <div className="tz-stack">
      <Card
        title="Saved filters"
        icon={Bookmark}
        sub="Private to your account."
        bodyClass=""
        aside={
          <button type="button" className="tz-btn" data-tone="primary" onClick={openForm} disabled={Boolean(noRead)} title={noRead || undefined}>
            <Plus /> New filter
          </button>
        }
      >
        {creating && (
          <form onSubmit={submit} className="tz-card-body">
            <div className="tz-grid2" style={{ gap: 10 }}>
              <label className="tz-field">
                <span>Name</span>
                <input required value={name} onChange={(e) => setName(e.target.value)} />
              </label>
              <label className="tz-field">
                <span>Description</span>
                <input value={description} onChange={(e) => setDescription(e.target.value)} />
              </label>
            </div>
            <Toggle label="Severity" options={SEVERITY_ORDER} value={form.severity || []} onChange={(severity) => setForm({ ...form, severity })} />
            <Toggle label="Status" options={RECORD_STATUSES} value={form.status || []} onChange={(s) => setForm({ ...form, status: s })} />
            <div className="tz-grid2" style={{ gap: 10 }}>
              {text('vulnType', 'Vulnerability type (exact)')}
              {text('scanId', 'Scan id')}
              {text('owner', 'Owner')}
              {text('slaPolicy', 'SLA policy')}
              {text('endpointPattern', 'Endpoint regex')}
              {text('parameterPattern', 'Parameter regex')}
              {text('confidenceMin', 'Minimum confidence %', '0-100')}
              <label className="tz-field">
                <span>Overdue</span>
                <span className="tz-group">
                  <input type="checkbox" checked={Boolean(form.overdueOnly)} onChange={(e) => setForm({ ...form, overdueOnly: e.target.checked })} />
                  Only open findings past their due date
                </span>
              </label>
            </div>
            {formError && <div className="tz-note" data-tone="red" role="alert">{formError}</div>}
            <span className="tz-group">
              <button type="submit" className="tz-btn" data-tone="primary" disabled={!name.trim() || create.isPending}>
                {create.isPending ? 'Saving...' : 'Save filter'}
              </button>
              <button type="button" className="tz-btn" onClick={() => setCreating(false)}>Cancel</button>
            </span>
          </form>
        )}

        {list.isError ? (
          <QueryError title="Unable to load saved filters" error={list.error} onRetry={() => void list.refetch()} />
        ) : list.isLoading ? (
          <div className="tz-card-body"><span className="tz-skel" style={{ width: '60%' }} /></div>
        ) : !list.data?.length ? (
          <EmptyBlock icon={Bookmark} title="No saved filters" text="Save a set of criteria to reuse it later." />
        ) : (
          <div className="tz-scroll">
            <table className="tz-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Criteria</th>
                  <th>Created</th>
                  <th className="tz-col-act"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {list.data.map((f) => (
                  <tr key={f.filter_id} aria-selected={applied?.filter_id === f.filter_id}>
                    <td>
                      <span className="tz-cell-title">{f.name}</span>
                      {f.description && <span className="tz-cell-sub">{f.description}</span>}
                    </td>
                    <td style={{ whiteSpace: 'normal' }}>{describeCriteria(f.filters)}</td>
                    <td><RelTime value={f.created_at} seconds /></td>
                    <td className="tz-col-act">
                      <span className="tz-group" style={{ flexWrap: 'nowrap' }}>
                        <button type="button" className="tz-btn" onClick={() => { setApplied(f); setOffset(0); }}>
                          <Play /> Apply
                        </button>
                        <button
                          type="button"
                          className="tz-icon-btn"
                          aria-label={`Delete filter ${f.name}`}
                          disabled={remove.isPending}
                          onClick={() => window.confirm(`Delete saved filter "${f.name}"?`) && remove.mutate(f.filter_id)}
                        >
                          <Trash2 />
                        </button>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {applied && (
        <Card
          title={`Results: ${applied.name}`}
          icon={Play}
          sub={describeCriteria(applied.filters)}
          bodyClass=""
          aside={<button type="button" className="tz-btn" onClick={() => setApplied(null)}>Close</button>}
        >
          {results.isError ? (
            <QueryError title="Unable to apply this filter" error={results.error} onRetry={() => void results.refetch()} />
          ) : !results.isLoading && rows.length === 0 ? (
            <EmptyBlock icon={Bookmark} title="No findings match" text="Nothing currently matches these criteria." />
          ) : (
            <>
              <FindingRowsTable rows={rows} isLoading={results.isLoading} selection={selection} onToggle={onToggle} extra={{ header: 'Owner', cell: (r) => r.owner || <span className="tz-muted">Unassigned</span> }} />
              <OffsetPager offset={offset} limit={PAGE} count={rows.length} hasMore={rows.length >= PAGE} onChange={setOffset} />
            </>
          )}
        </Card>
      )}
    </div>
  );
}
