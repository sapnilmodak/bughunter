'use client';

import { useEffect, useMemo, useState } from 'react';
import { Download, Search } from 'lucide-react';
import { Card, CodeBlock, EmptyBlock, SeverityChip, Tag } from './TriageKit';
import { renderText } from '@/lib/utils/formatters';
import { ScanDetail, ScanEndpointSummary } from '@/types';

interface EndpointConsoleProps {
  scanId: string;
  detail: ScanDetail;
  onOpenFinding: (findingIndex: number) => void;
}

function endpointKey(endpoint?: ScanEndpointSummary | null): string {
  if (!endpoint) return '';
  return `${renderText(endpoint.method, 'GET')}:${renderText(endpoint.url)}`;
}

function getEndpointStatus(endpoint: ScanEndpointSummary): number | null {
  const value =
    (endpoint as any).status_code ??
    (endpoint as any).status ??
    (endpoint as any).response_status ??
    (endpoint as any).http_status ??
    null;
  const numeric = Number(value);
  return Number.isFinite(numeric) ? numeric : null;
}

function downloadTextFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function EndpointConsole({ scanId, detail, onOpenFinding }: EndpointConsoleProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [methodFilter, setMethodFilter] = useState('all');
  const [coverageFilter, setCoverageFilter] = useState<'all' | 'tested' | 'current'>('all');
  const [selectedEndpointUrl, setSelectedEndpointUrl] = useState<string | null>(null);

  const discoveredEndpoints = useMemo(
    () => detail.endpoints.discovered || [],
    [detail.endpoints.discovered]
  );
  const testedEndpoints = useMemo(
    () => detail.endpoints.tested || [],
    [detail.endpoints.tested]
  );
  const currentEndpoint = detail.endpoints.current;
  const endpointTraces = useMemo(() => detail.endpoint_traces || {}, [detail.endpoint_traces]);

  const testedEndpointKeys = useMemo(
    () => new Set(testedEndpoints.map((endpoint) => endpointKey(endpoint))),
    [testedEndpoints]
  );

  const traceBackedEndpointKeys = useMemo(
    () =>
      new Set(
        Object.entries(endpointTraces)
          .filter(([, traces]) =>
            traces.some((trace) => {
              const status = Number(trace.response?.status_code);
              return !Number.isFinite(status) || status < 400 || status === 401 || status === 403;
            })
          )
          .map(([url]) => {
            const method = endpointTraces[url]?.[0]?.request?.method || 'GET';
            return `${method}:${url}`;
          })
      ),
    [endpointTraces]
  );

  const confirmedEndpoints = useMemo(() => {
    const seen = new Set<string>();
    const candidates = [...testedEndpoints, ...discoveredEndpoints];
    return candidates.filter((endpoint) => {
      const key = endpointKey(endpoint);
      if (!key || seen.has(key)) return false;
      seen.add(key);

      const status = getEndpointStatus(endpoint);
      if (status === 404) return false;

      return testedEndpointKeys.has(key) || traceBackedEndpointKeys.has(key);
    });
  }, [discoveredEndpoints, testedEndpointKeys, testedEndpoints, traceBackedEndpointKeys]);

  const availableMethods = useMemo(
    () =>
      Array.from(new Set(confirmedEndpoints.map((endpoint) => renderText(endpoint.method, 'GET'))))
        .filter(Boolean)
        .sort(),
    [confirmedEndpoints]
  );

  const filteredEndpoints = useMemo(() => {
    const search = searchTerm.toLowerCase();
    return confirmedEndpoints.filter((endpoint) => {
      const key = endpointKey(endpoint);
      const isTested = testedEndpointKeys.has(key);
      const isCurrent = endpoint.url === currentEndpoint?.url;
      // endpoint.url/method/parameters are typed as required on
      // ScanEndpointSummary, but that's a TypeScript-only guarantee — a
      // partial/failed discovery record from the backend can still omit
      // them at runtime, and calling .toLowerCase()/.some() on
      // undefined here crashed the whole Endpoint Map panel for that
      // scan. Coerce defensively via renderText/Array.isArray instead of
      // assuming the shape matches the type.
      const endpointUrl = renderText(endpoint.url).toLowerCase();
      const endpointMethod = renderText(endpoint.method, 'GET').toLowerCase();
      const endpointParams = Array.isArray(endpoint.parameters) ? endpoint.parameters : [];
      const matchesSearch =
        !search ||
        endpointUrl.includes(search) ||
        endpointMethod.includes(search) ||
        endpointParams.some((param) => renderText(param).toLowerCase().includes(search));
      const matchesMethod = methodFilter === 'all' || endpoint.method === methodFilter;
      const matchesCoverage =
        coverageFilter === 'all' ||
        (coverageFilter === 'tested' && isTested) ||
        (coverageFilter === 'current' && isCurrent);
      return matchesSearch && matchesMethod && matchesCoverage;
    });
  }, [confirmedEndpoints, coverageFilter, currentEndpoint?.url, methodFilter, searchTerm, testedEndpointKeys]);

  useEffect(() => {
    if (!filteredEndpoints.length) {
      setSelectedEndpointUrl(null);
      return;
    }
    if (selectedEndpointUrl && filteredEndpoints.some((endpoint) => endpoint.url === selectedEndpointUrl)) {
      return;
    }
    setSelectedEndpointUrl(currentEndpoint?.url || filteredEndpoints[0].url);
  }, [currentEndpoint?.url, filteredEndpoints, selectedEndpointUrl]);

  const selectedEndpoint = filteredEndpoints.find((endpoint) => endpoint.url === selectedEndpointUrl) || null;
  const selectedTraces = selectedEndpointUrl ? endpointTraces[selectedEndpointUrl] || [] : [];

  const exportJson = () => {
    const payload = {
      scan_id: detail.job_id,
      target: detail.target,
      exported_at: new Date().toISOString(),
      filters: { searchTerm, methodFilter, coverageFilter, confirmed_only: true, excluded_statuses: [404] },
      endpoints: filteredEndpoints,
      traces: Object.fromEntries(filteredEndpoints.map((endpoint) => [endpoint.url, endpointTraces[endpoint.url] || []])),
    };
    downloadTextFile(`${scanId}-endpoint-map.json`, JSON.stringify(payload, null, 2), 'application/json');
  };

  const exportCsv = () => {
    const rows = [
      ['method', 'url', 'source', 'context', 'parameter_count', 'parameters', 'tested', 'current', 'status'],
      ...filteredEndpoints.map((endpoint) => [
        renderText(endpoint.method, 'GET'),
        renderText(endpoint.url),
        renderText(endpoint.source),
        renderText(endpoint.context),
        renderText(endpoint.parameter_count || (Array.isArray(endpoint.parameters) ? endpoint.parameters.length : 0) || 0),
        Array.isArray(endpoint.parameters) ? endpoint.parameters.map((param) => renderText(param)).join('|') : renderText(endpoint.parameters),
        testedEndpointKeys.has(endpointKey(endpoint)) ? 'yes' : 'no',
        currentEndpoint?.url === endpoint.url ? 'yes' : 'no',
        getEndpointStatus(endpoint) ?? '',
      ]),
    ];
    const csv = rows.map((row) => row.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(',')).join('\n');
    downloadTextFile(`${scanId}-endpoint-map.csv`, csv, 'text/csv;charset=utf-8');
  };


  return (
    <div className="tz-layout tz-layout-ep">
      <Card
        title="Endpoint map"
        sub="Filter, inspect, and export confirmed reachable endpoints."
        bodyClass=""
        aside={
          <>
            <button type="button" className="tz-btn" onClick={exportJson}><Download /> Export JSON</button>
            <button type="button" className="tz-btn" onClick={exportCsv}><Download /> Export CSV</button>
          </>
        }
      >
        <div className="tz-toolbar">
          <div className="tz-search">
            <Search aria-hidden />
            <input
              value={searchTerm}
              onChange={(event) => setSearchTerm(event.target.value)}
              placeholder="Search URL, method, or parameter"
              aria-label="Search endpoint"
            />
          </div>
          <select
            value={methodFilter}
            onChange={(event) => setMethodFilter(event.target.value)}
            aria-label="Method"
            style={{ height: 34, width: 130, fontSize: 13 }}
          >
            <option value="all">All methods</option>
            {availableMethods.map((method) => <option key={method} value={method}>{method}</option>)}
          </select>
          <div className="tz-group" role="group" aria-label="Coverage filter">
            {(['all', 'tested', 'current'] as const).map((value) => (
              <button key={value} type="button" className="tz-chip" aria-pressed={coverageFilter === value} onClick={() => setCoverageFilter(value)}>{value}</button>
            ))}
          </div>
          <span className="tz-spacer" />
          <span className="tz-muted" style={{ fontSize: 12.5 }}>{filteredEndpoints.length} confirmed endpoints visible</span>
        </div>

        <div className="tz-scroll" style={{ maxHeight: 620 }}>
          {filteredEndpoints.map((endpoint) => {
            const key = endpointKey(endpoint);
            const isCurrent = endpoint.url === currentEndpoint?.url;
            const isTested = testedEndpointKeys.has(key);
            const selected = selectedEndpointUrl === endpoint.url;
            const params = Array.isArray(endpoint.parameters) && endpoint.parameters.length ? endpoint.parameters.map((param) => renderText(param)).join(', ') : 'none';
            return (
              <button
                key={key}
                type="button"
                className="tz-list-row"
                aria-pressed={selected}
                onClick={() => setSelectedEndpointUrl(endpoint.url)}
                style={{ width: '100%', textAlign: 'left', border: 0, background: selected ? 'var(--accent-soft)' : 'transparent', borderBottom: '1px solid var(--hair)', cursor: 'pointer', font: 'inherit', color: 'inherit' }}
              >
                <span className="tz-tag tz-mono" style={{ minWidth: 48, justifyContent: 'center', color: 'rgb(var(--c-text))' }}>{renderText(endpoint.method, 'GET')}</span>
                <span style={{ minWidth: 0, flex: 1 }}>
                  <span className="tz-cell-title tz-mono" title={renderText(endpoint.url)}>{renderText(endpoint.url)}</span>
                  <span className="tz-cell-sub">Params: {params}{endpoint.source ? ` · ${renderText(endpoint.source)}` : ''}</span>
                </span>
                <Tag tone={isCurrent ? 'blue' : 'green'}>{isCurrent ? 'current' : isTested ? 'tested' : 'confirmed'}</Tag>
              </button>
            );
          })}
          {filteredEndpoints.length === 0 ? (
            <EmptyBlock icon={Search} title="No endpoints matched" text="No endpoints matched the current filters." />
          ) : null}
        </div>
      </Card>

      <Card title="Endpoint drilldown" sub="Selected endpoint request/response traces and related findings.">
        {!selectedEndpoint ? (
          <p className="tz-muted" style={{ margin: 0 }}>Choose an endpoint from the map to inspect traces.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="tz-sub-card">
              <div className="tz-group" style={{ marginBottom: 6 }}>
                <span className="tz-tag tz-mono" style={{ color: 'rgb(var(--c-text))' }}>{renderText(selectedEndpoint.method, 'GET')}</span>
                <span className="tz-muted" style={{ fontSize: 12 }}>{renderText(selectedEndpoint.context || selectedEndpoint.source, 'unknown')}</span>
              </div>
              <p className="tz-mono" style={{ margin: 0, overflowWrap: 'anywhere' }}>{renderText(selectedEndpoint.url)}</p>
              <p className="tz-muted" style={{ margin: '6px 0 0', fontSize: 12.5 }}>Parameters: {Array.isArray(selectedEndpoint.parameters) && selectedEndpoint.parameters.length ? selectedEndpoint.parameters.map((param) => renderText(param)).join(', ') : 'none'}</p>
            </div>
            {selectedTraces.length === 0 ? (
              <p className="tz-muted" style={{ margin: 0 }}>No validated request/response traces available for this endpoint yet.</p>
            ) : selectedTraces.map((trace) => (
              <div key={trace.finding_id} className="tz-sub-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                  <div className="tz-group">
                    <SeverityChip severity={trace.severity || 'info'} />
                    <span style={{ fontWeight: 500 }}>{renderText(trace.vulnerability, 'unknown')}</span>
                  </div>
                  <button type="button" className="tz-btn" onClick={() => onOpenFinding(trace.finding_index)}>Open Finding</button>
                </div>
                <CodeBlock
                  title="Request"
                  code={`${renderText(trace.request.method, 'GET')} ${renderText(trace.request.url)}${trace.parameter ? `\n# parameter: ${renderText(trace.parameter)}` : ''}${trace.payload ? `\n\n${renderText(trace.payload)}` : ''}`}
                  maxHeight={180}
                />
                <CodeBlock
                  title="Response"
                  badge={<Tag>{`Status ${renderText(trace.response.status_code, 'unknown')}`}</Tag>}
                  code={renderText(trace.response.body, 'No response body captured')}
                  maxHeight={220}
                />
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}