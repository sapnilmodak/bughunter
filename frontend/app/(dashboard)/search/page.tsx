'use client';

import { ConsoleHeader } from '@/components/console';
import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { searchApi } from '@/lib/api/search';
import { Search, Save, Filter, FileSearch, Binary, Radar, Bookmark, SearchX, AlertTriangle, RefreshCw, Trash2 } from 'lucide-react';
import Link from 'next/link';
import { EmptyBlock, RelTime, SeverityChip, StatusDot, StripCell } from '@/components/features/scans/TriageKit';
import { Highlight } from '../_ops/ops';
import { SearchFilters, type Criteria } from '@/components/features/search/SearchFilters';
import { useGate } from '@/components/features/findings/workflow/shared';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText } from '@/lib/findings/workflow';

const TYPE_META: Record<string, { label: string; icon: React.ComponentType<{ className?: string }> }> = {
  scans: { label: 'Scans', icon: Radar },
  findings: { label: 'Findings', icon: FileSearch },
  binary_analysis: { label: 'Binary Analysis', icon: Binary },
};

function ResultGroup({ icon: Icon, title, count, children }: { icon: React.ComponentType<{ className?: string }>; title: string; count: number; children: React.ReactNode }) {
  return (
    <section className="tz-card" aria-label={title}>
      <header className="tz-card-head">
        <h2 className="tz-card-title">
          <Icon /> {title}
          <span className="tz-n tz-muted" style={{ fontWeight: 500 }}>{count}</span>
        </h2>
      </header>
      <div>{children}</div>
    </section>
  );
}

export default function SearchPage() {
  const [query, setQuery] = useState('');
  const [entityTypes, setEntityTypes] = useState<string[]>(['scans', 'findings', 'binary_analysis']);
  const [showSuggest, setShowSuggest] = useState(false);
  const [criteria, setCriteria] = useState<Criteria>({});
  const [saveName, setSaveName] = useState<string | null>(null);
  const [sort, setSort] = useState('created_at:desc');
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const noSave = useGate('scans:create');
  const noDelete = useGate('scans:delete');

  // Deep links (e.g. an Anaveshak Sakha citation) open /search?q=<id> — prefill and run it.
  useEffect(() => {
    const q = new URLSearchParams(window.location.search).get('q');
    if (q) setQuery(q);
  }, []);

  const { data: suggestions } = useQuery({
    queryKey: ['search-suggestions', query],
    queryFn: () => searchApi.getSuggestions(query),
    enabled: query.length > 2,
  });

  // Only the searched types' non-empty filters are sent.
  const filters = Object.fromEntries(
    entityTypes
      .map((type) => [type, Object.fromEntries(Object.entries(criteria[type] || {}).filter(([, v]) => v.trim() !== ''))] as const)
      .filter(([, group]) => Object.keys(group).length > 0)
  );
  // Severity ordering exists only when findings are searched.
  const [sortBy, sortOrder] = (sort.startsWith('severity') && !entityTypes.includes('findings') ? 'created_at:desc' : sort).split(':');

  const { data: results, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['search-results', query, entityTypes, filters, sortBy, sortOrder],
    queryFn: () =>
      searchApi.advancedSearch({
        query,
        filters,
        entity_types: entityTypes,
        sort_by: sortBy,
        sort_order: sortOrder,
        limit: 50,
        offset: 0,
      }),
    // An empty scope means "everything" to the server, so do not send it.
    enabled: query.length > 0 && entityTypes.length > 0,
  });

  const saved = useQuery({
    queryKey: ['saved-searches'],
    queryFn: () => searchApi.getSavedSearches(),
  });
  const savedSearches: any[] = Array.isArray(saved.data?.searches) ? saved.data.searches : [];

  const save = useMutation({
    mutationFn: (name: string) => searchApi.saveSearch({ name, query, filters: criteria, entity_types: entityTypes }),
    onSuccess: () => {
      setSaveName(null);
      addToast('Search saved.', 'success');
      queryClient.invalidateQueries({ queryKey: ['saved-searches'] });
    },
    onError: (e) => addToast(errorText(e), 'error'),
  });
  const removeSaved = useMutation({
    mutationFn: (id: string) => searchApi.deleteSavedSearch(id),
    onSuccess: () => {
      addToast('Saved search deleted.', 'success');
      queryClient.invalidateQueries({ queryKey: ['saved-searches'] });
    },
    onError: (e) => addToast(errorText(e), 'error'),
  });

  const applySaved = (search: any) => {
    setQuery(search.query || '');
    if (Array.isArray(search.entity_types) && search.entity_types.length) setEntityTypes(search.entity_types);
    setCriteria(search.filters && typeof search.filters === 'object' ? (search.filters as Criteria) : {});
    setShowSuggest(false);
  };

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setShowSuggest(false);
    if (query.length > 0) {
      refetch();
    }
  };

  const toggleEntityType = (type: string) => {
    setEntityTypes((prev) =>
      prev.includes(type) ? prev.filter((t) => t !== type) : [...prev, type]
    );
  };

  const rowsFor = (type: string): any[] => (entityTypes.includes(type) ? results?.results?.[type] || [] : []);
  const scans = rowsFor('scans');
  const findings = rowsFor('findings');
  const binaries = rowsFor('binary_analysis');
  const counts: Record<string, number> = { scans: scans.length, findings: findings.length, binary_analysis: binaries.length };
  const suggestionList: any[] = suggestions?.suggestions || [];
  const hasResults = Boolean(results) && !isLoading;
  const shown = scans.length + findings.length + binaries.length;
  const matched = Object.values((results?.matched || {}) as Record<string, number>).reduce((a, b) => a + b, 0);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Search']} title="Search" icon={Search} subtitle="Advanced search across scans, findings and analysis" />

      <form onSubmit={handleSearch} className="tz-card" role="search" style={{ overflow: 'visible' }}>
        <div className="tz-toolbar" style={{ borderBottom: 0, padding: 12 }}>
          <div className="tz-search" style={{ maxWidth: 'none' }}>
            <Search aria-hidden />
            <input
              type="text"
              style={{ height: 40, fontSize: 14 }}
              placeholder="Search for scans, findings, vulnerabilities..."
              aria-label="Search query"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setShowSuggest(true);
              }}
              onKeyDown={(e) => e.key === 'Escape' && setShowSuggest(false)}
              autoComplete="off"
            />
            {showSuggest && suggestionList.length > 0 && (
              <div className="ops-suggest" role="listbox" aria-label="Suggestions">
                {suggestionList.slice(0, 5).map((suggestion: any, index: number) => (
                  <button key={index} type="button" onClick={() => { setQuery(suggestion.text); setShowSuggest(false); }}>
                    {suggestion.text}
                  </button>
                ))}
              </div>
            )}
          </div>
          <select aria-label="Sort results" value={`${sortBy}:${sortOrder}`} onChange={(e) => setSort(e.target.value)} style={{ height: 40 }}>
            <option value="created_at:desc">Newest first</option>
            <option value="created_at:asc">Oldest first</option>
            {entityTypes.includes('findings') && <option value="severity:desc">Findings: most severe first</option>}
          </select>
          <button type="submit" className="tz-btn" data-tone="primary" style={{ height: 40 }} disabled={query.length === 0}>
            <Search /> Search
          </button>
          {query.length > 0 && (
            <button
              type="button"
              className="tz-btn"
              style={{ height: 40 }}
              disabled={Boolean(noSave)}
              title={noSave || undefined}
              onClick={() => setSaveName(`Search: ${query.substring(0, 30)}`)}
            >
              <Save /> Save
            </button>
          )}
        </div>
      </form>

      {saveName !== null && (
        <form
          className="tz-card"
          onSubmit={(e) => {
            e.preventDefault();
            if (saveName.trim() && query) save.mutate(saveName.trim());
          }}
        >
          <div className="tz-toolbar" style={{ borderBottom: 0 }}>
            <div className="tz-search">
              <Bookmark aria-hidden />
              <input autoFocus value={saveName} onChange={(e) => setSaveName(e.target.value)} aria-label="Saved search name" />
            </div>
            <button type="submit" className="tz-btn" data-tone="primary" disabled={!saveName.trim() || !query || save.isPending}>
              {save.isPending ? 'Saving...' : 'Save search'}
            </button>
            <button type="button" className="tz-btn" onClick={() => setSaveName(null)}>Cancel</button>
          </div>
        </form>
      )}

      <div className="ops-layout-side">
        <aside className="tz-stack">
          <section className="tz-card" aria-label="Search scope">
            <header className="tz-card-head">
              <h2 className="tz-card-title"><Filter /> Search in</h2>
            </header>
            <div className="ops-side-list">
              {Object.entries(TYPE_META).map(([type, meta]) => (
                <button key={type} type="button" className="ops-side-item" aria-pressed={entityTypes.includes(type)} onClick={() => toggleEntityType(type)}>
                  <meta.icon />
                  {meta.label}
                  {hasResults && entityTypes.includes(type) && <span className="tz-n">{counts[type]}</span>}
                </button>
              ))}
            </div>
          </section>
          <SearchFilters entityTypes={entityTypes} criteria={criteria} onChange={setCriteria} />
          <section className="tz-card" aria-label="Saved searches">
            <header className="tz-card-head">
              <h2 className="tz-card-title"><Bookmark /> Saved searches</h2>
            </header>
            {saved.isError ? (
              <div className="tz-note" data-tone="red" role="alert" style={{ margin: 12 }}>{errorText(saved.error)}</div>
            ) : savedSearches.length === 0 ? (
              <p className="tz-muted" style={{ margin: 12, fontSize: 12.5 }}>{saved.isLoading ? 'Loading...' : 'None saved.'}</p>
            ) : (
              <div className="ops-side-list">
                {savedSearches.map((search: any) => (
                  <span key={search.search_id} style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    <button type="button" className="ops-side-item" style={{ flex: 1, minWidth: 0 }} title={search.query || ''} onClick={() => applySaved(search)}>
                      <Search />
                      <span className="tz-ellipsis">{search.name || search.query}</span>
                    </button>
                    <button
                      type="button"
                      className="tz-icon-btn"
                      aria-label={`Delete saved search ${search.name}`}
                      disabled={removeSaved.isPending || Boolean(noDelete)}
                      title={noDelete || 'Delete'}
                      onClick={() => window.confirm(`Delete saved search "${search.name}"?`) && removeSaved.mutate(search.search_id)}
                    >
                      <Trash2 />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </section>
        </aside>

        <div className="tz-stack">
          {hasResults && (
            <div className="tz-strip" aria-label="Result summary">
              <StripCell label="Results" sub={matched > shown ? `First ${shown} of ${matched} matches` : `For "${query}"`}>{shown}</StripCell>
              <StripCell label="Scans">{counts.scans}</StripCell>
              <StripCell label="Findings">{counts.findings}</StripCell>
              <StripCell label="Binary analyses">{counts.binary_analysis}</StripCell>
            </div>
          )}

          {isLoading && (
            <section className="tz-card" aria-busy aria-label="Searching">
              <div style={{ padding: 16, display: 'grid', gap: 16 }}>
                {Array.from({ length: 6 }).map((_, i) => (
                  <div key={i} style={{ display: 'grid', gridTemplateColumns: '32px 1fr', gap: 12 }}>
                    <span className="tz-skel" style={{ width: 28, height: 28, borderRadius: 8 }} />
                    <div style={{ display: 'grid', gap: 7 }}>
                      <span className="tz-skel" style={{ width: `${40 + ((i * 13) % 35)}%` }} />
                      <span className="tz-skel" style={{ width: '65%' }} />
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {isError && !isLoading && (
            <section className="tz-card">
              <EmptyBlock icon={AlertTriangle} tone="red" title="Search failed" text={errorText(error)}>
                <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
                  <RefreshCw /> Try again
                </button>
              </EmptyBlock>
            </section>
          )}

          {hasResults && scans.length > 0 && (
            <ResultGroup icon={Radar} title="Scans" count={scans.length}>
              {scans.map((scan: any) => (
                <Link key={scan.id} href={`/scans/${scan.id}`} className="ops-result">
                  <span className="ops-fileico" data-tone="accent"><Radar /></span>
                  <span style={{ minWidth: 0 }}>
                    <div className="ops-result-title"><Highlight text={String(scan.target || '')} query={query} /></div>
                    <div className="ops-result-sub">Scan ID: {scan.id?.substring(0, 8)}...</div>
                  </span>
                  <StatusDot status={scan.state} />
                </Link>
              ))}
            </ResultGroup>
          )}

          {hasResults && findings.length > 0 && (
            <ResultGroup icon={FileSearch} title="Findings" count={findings.length}>
              {findings.map((finding: any) => (
                <Link
                  key={finding.id}
                  href={`/findings/${encodeURIComponent(finding.scan_id)}/${finding.finding_index}`}
                  className="ops-result"
                >
                  <span className="ops-fileico" data-tone="amber"><FileSearch /></span>
                  <span style={{ minWidth: 0 }}>
                    <div className="ops-result-title"><Highlight text={String(finding.vulnerability || finding.type || '')} query={query} /></div>
                    <div className="ops-result-sub">
                      <Highlight text={String(finding.endpoint || 'N/A')} query={query} />
                    </div>
                  </span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
                    <SeverityChip severity={finding.severity} />
                  </span>
                </Link>
              ))}
            </ResultGroup>
          )}

          {hasResults && binaries.length > 0 && (
            <ResultGroup icon={Binary} title="Binary Analyses" count={binaries.length}>
              {binaries.map((analysis: any) => (
                <Link key={analysis.id} href={`/binary-analysis/${encodeURIComponent(analysis.id)}`} className="ops-result">
                  <span className="ops-fileico" data-tone="blue"><Binary /></span>
                  <span style={{ minWidth: 0 }}>
                    <div className="ops-result-title"><Highlight text={String(analysis.file_path || analysis.id)} query={query} /></div>
                    <div className="ops-result-sub">{analysis.created_at ? <RelTime value={analysis.created_at} seconds /> : null}</div>
                  </span>
                  <StatusDot status={analysis.status} />
                </Link>
              ))}
            </ResultGroup>
          )}

          {hasResults && shown === 0 && (
            <section className="tz-card">
              <EmptyBlock
                icon={SearchX}
                title={`No results found for "${query}"`}
                text={Object.keys(filters).length ? 'Nothing matches the query and filters. Try clearing the filters.' : 'Try a different search query or scope.'}
              />
            </section>
          )}

          {!results && !isLoading && !isError && query.length === 0 && (
            <section className="tz-card">
              <EmptyBlock icon={Search} title="Start Searching" text="Enter a search query above to find scans, findings, and binary analyses" />
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
