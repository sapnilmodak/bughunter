'use client';

import { useQueries } from '@tanstack/react-query';
import { SlidersHorizontal } from 'lucide-react';
import { searchApi } from '@/lib/api/search';
import { errorText } from '@/lib/findings/workflow';

export type Criteria = Record<string, Record<string, string>>;

const label = (text: string) => text.replace(/_/g, ' ');

/** Fields come from /search/filters/metadata and are applied by the server search. */
export function SearchFilters({
  entityTypes,
  criteria,
  onChange,
}: {
  entityTypes: string[];
  criteria: Criteria;
  onChange: (next: Criteria) => void;
}) {
  const queries = useQueries({
    queries: entityTypes.map((type) => ({
      queryKey: ['search-filter-metadata', type],
      queryFn: () => searchApi.getFilterMetadata(type),
      staleTime: 5 * 60 * 1000,
    })),
  });
  const set = (type: string, name: string, value: string) =>
    onChange({ ...criteria, [type]: { ...criteria[type], [name]: value } });
  const active = Object.values(criteria).some((group) => Object.values(group || {}).some(Boolean));

  return (
    <section className="tz-card" aria-label="Result filters">
      <header className="tz-card-head">
        <h2 className="tz-card-title"><SlidersHorizontal /> Filters</h2>
        {active && <button type="button" className="tz-btn" onClick={() => onChange({})}>Clear</button>}
      </header>
      <div style={{ padding: 12, display: 'grid', gap: 10 }}>
        {entityTypes.map((type, i) => {
          const q = queries[i];
          return (
            <details key={type} open={Boolean(Object.values(criteria[type] || {}).some(Boolean))}>
              <summary style={{ cursor: 'pointer', textTransform: 'capitalize', fontWeight: 600 }}>{label(type)}</summary>
              {q.isError ? (
                <div className="tz-note" data-tone="red" role="alert">{errorText(q.error)}</div>
              ) : !q.data ? (
                <span className="tz-skel" style={{ width: '60%' }} />
              ) : (
                q.data.filters.map((f) => {
                  const value = criteria[type]?.[f.name] || '';
                  return (
                    <label key={f.name} className="tz-field">
                      <span style={{ textTransform: 'capitalize' }}>{label(f.name)}</span>
                      {f.type === 'select' ? (
                        <select value={value} onChange={(e) => set(type, f.name, e.target.value)}>
                          <option value="">Any</option>
                          {(f.options || []).map((o) => <option key={o} value={o}>{label(o)}</option>)}
                        </select>
                      ) : (
                        <input type={f.type === 'date' ? 'date' : 'text'} value={value} onChange={(e) => set(type, f.name, e.target.value)} />
                      )}
                    </label>
                  );
                })
              )}
            </details>
          );
        })}
      </div>
    </section>
  );
}
