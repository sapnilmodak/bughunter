'use client';

import { useQuery } from '@tanstack/react-query';
import { useCallback, useRef, useState } from 'react';
import { GlassCard } from '@/components/ui/GlassCard';
import { NeonButton } from '@/components/ui/NeonButton';
import { workbenchApi } from '@/lib/api/workbench';
import { getWebSocketUrl } from '@/lib/api/websocket';
import { useAuthStore } from '@/lib/store/authStore';
import { Activity, Bug, GitBranch, ShieldCheck, Terminal } from 'lucide-react';
import { AttackGraph3DView } from './AttackGraph3D';

type TabId = 'exploit' | 'graph' | 'runtime' | 'validation';

export function WorkbenchTabs({
  scanId,
  findingIndex,
  hasEvidenceProfile = false,
}: {
  scanId: string;
  findingIndex: number;
  hasEvidenceProfile?: boolean;
}) {
  // Closed until picked: these are optional tools and must not push the finding itself down the page.
  const [tab, setTab] = useState<TabId | null>(null);
  const accessToken = useAuthStore((s) => s.accessToken);

  const exploitQuery = useQuery({
    queryKey: ['workbench-exploit', scanId, findingIndex],
    queryFn: () => workbenchApi.getExploit(scanId, findingIndex),
    enabled: tab === 'exploit' && !hasEvidenceProfile,
  });

  const graphQuery = useQuery({
    queryKey: ['workbench-graph', scanId],
    queryFn: () => workbenchApi.getAttackGraph(scanId),
    enabled: tab === 'graph',
  });

  const validationQuery = useQuery({
    queryKey: ['workbench-validation', scanId, findingIndex],
    queryFn: () => workbenchApi.getValidation(scanId, findingIndex),
    enabled: tab === 'validation' && !hasEvidenceProfile,
  });

  const TabBtn = ({
    id,
    label,
    icon: Icon,
  }: {
    id: TabId;
    label: string;
    icon: typeof Bug;
  }) => (
    <button
      type="button"
      onClick={() => setTab((current) => (current === id ? null : id))}
      aria-pressed={tab === id}
      className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
        tab === id
          ? 'bg-accent/20 text-accent border border-accent/40'
          : 'text-text-secondary hover:text-text-primary border border-transparent'
      }`}
    >
      <Icon className="w-4 h-4" />
      {label}
    </button>
  );

  return (
    <GlassCard className="space-y-4">
      <h2 className="text-sm font-heading text-text-primary">Analyst workbench</h2>
      <div className="flex flex-wrap gap-2 items-center justify-between">
        <div className="flex flex-wrap gap-2">
          {hasEvidenceProfile ? (
            <a href="#scanner-evidence" className="px-4 py-2 text-sm font-medium text-accent underline">Scanner evidence</a>
          ) : <TabBtn id="exploit" label="Exploit / PoC" icon={Bug} />}
          <TabBtn id="graph" label="Attack graph" icon={GitBranch} />
          <TabBtn id="runtime" label="Runtime (Frida)" icon={Terminal} />
          {!hasEvidenceProfile && <TabBtn id="validation" label="Validation" icon={ShieldCheck} />}
        </div>
        {!hasEvidenceProfile && <NeonButton
          variant="secondary"
          size="sm"
          onClick={async () => {
            const bundle = await workbenchApi.exportBundle(scanId);
            const blob = new Blob([bundle.json], { type: 'application/json' });
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = `workbench-${scanId}.json`;
            a.click();
            URL.revokeObjectURL(a.href);
          }}
        >
          <Activity className="w-4 h-4 mr-2" />
          Export bundle
        </NeonButton>}
      </div>

      {tab === 'exploit' && !hasEvidenceProfile && (
        <div className="space-y-3">
          {exploitQuery.isLoading && <p className="text-text-secondary text-sm">Loading exploit templates…</p>}
          {exploitQuery.error && (
            <p className="text-red-400 text-sm">{(exploitQuery.error as Error).message}</p>
          )}
          {exploitQuery.data && (
            <pre className="text-xs font-code bg-shade/30 p-4 rounded-lg overflow-auto max-h-[480px] text-text-secondary whitespace-pre-wrap">
              {JSON.stringify(exploitQuery.data, null, 2)}
            </pre>
          )}
        </div>
      )}

      {tab === 'graph' && (
        <div className="space-y-4">
          {graphQuery.isLoading && <p className="text-text-secondary text-sm">Loading graph…</p>}
          {graphQuery.data && (
            <>
              <div>
                <h3 className="text-sm font-heading text-text-primary mb-2">Graph (3D)</h3>
                <p className="text-xs text-text-secondary mb-2">
                  Nodes are findings; edges are shared endpoints. Click a node to open that finding.
                </p>
                <AttackGraph3DView
                  graph={graphQuery.data}
                  scanId={scanId}
                  selectedFindingIndex={findingIndex}
                />
              </div>
              <div>
                <h3 className="text-sm font-heading text-text-primary mb-2">Suggested chains</h3>
                <ul className="space-y-2 text-sm text-text-secondary">
                  {graphQuery.data.suggested_chains?.length ? (
                    graphQuery.data.suggested_chains.map((c) => (
                      <li key={c.id || c.label} className="border border-veil/10 rounded-lg p-3">
                        <span className="text-accent font-medium">{c.label}</span>
                        <span className="text-text-muted"> ({c.severity})</span>
                        <p className="mt-1">{c.description}</p>
                      </li>
                    ))
                  ) : (
                    <li>No rule-based chains matched this scan corpus.</li>
                  )}
                </ul>
              </div>
              <div>
                <h3 className="text-sm font-heading text-text-primary mb-2">Nodes</h3>
                <div className="flex flex-wrap gap-2">
                  {graphQuery.data.nodes.map((n) => (
                    <span
                      key={n.id}
                      className={`text-xs font-code px-2 py-1 rounded border ${
                        n.finding_index === findingIndex
                          ? 'border-accent bg-accent/10 text-accent'
                          : 'border-veil/10 text-text-secondary'
                      }`}
                    >
                      #{n.finding_index} {n.label}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <h3 className="text-sm font-heading text-text-primary mb-2">Edges</h3>
                <ul className="text-xs font-code text-text-secondary space-y-1">
                  {graphQuery.data.edges?.length ? (
                    graphQuery.data.edges.map((e, i) => (
                      <li key={i}>
                        {e.from} —[{e.kind}]→ {e.to}
                      </li>
                    ))
                  ) : (
                    <li>No shared-endpoint edges.</li>
                  )}
                </ul>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'runtime' && (
        <RuntimePanel accessToken={accessToken} />
      )}

      {tab === 'validation' && !hasEvidenceProfile && (
        <div className="space-y-3">
          {validationQuery.isLoading && <p className="text-text-secondary text-sm">Running checks…</p>}
          {validationQuery.data && (
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                {validationQuery.data.status === 'VERIFIED' ? (
                  <span className="text-success font-medium">✔ VERIFIED</span>
                ) : validationQuery.data.status === 'LIKELY' ? (
                  <span className="text-warning font-medium">◐ LIKELY (single signal)</span>
                ) : (
                  <span className="text-error font-medium">✘ NOT VERIFIED</span>
                )}
              </div>
              <p className="text-sm text-text-secondary">
                Reasons: {(validationQuery.data.reasons || []).join(', ') || '—'}
              </p>
              <pre className="text-xs font-code bg-shade/30 p-3 rounded-lg overflow-auto text-text-secondary">
                {JSON.stringify(validationQuery.data.replay || {}, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
    </GlassCard>
  );
}

function RuntimePanel({ accessToken }: { accessToken: string | null }) {
  const [pkg, setPkg] = useState('');
  const [script, setScript] = useState<'ssl_bypass' | 'webview_hook'>('ssl_bypass');
  const [logs, setLogs] = useState<string[]>([]);
  const wsRef = useRef<WebSocket | null>(null);

  const append = useCallback((line: string) => {
    setLogs((prev) => [...prev.slice(-500), line]);
  }, []);

  const stop = useCallback(() => {
    wsRef.current?.close();
    wsRef.current = null;
  }, []);

  const start = useCallback(() => {
    if (!accessToken) {
      append('No access token — log in to use runtime.');
      return;
    }
    stop();
    const url = getWebSocketUrl('/ws/workbench/runtime', accessToken);
    const ws = new WebSocket(url);
    wsRef.current = ws;
    setLogs([]);
    ws.onopen = () => {
      append('WebSocket connected');
      ws.send(JSON.stringify({ action: 'start', package: pkg || 'com.example.app', script }));
    };
    ws.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data as string);
        if (data.type === 'runtime_log' && data.line) {
          append(data.line);
        } else {
          append(typeof ev.data === 'string' ? ev.data : JSON.stringify(data));
        }
      } catch {
        append(String(ev.data));
      }
    };
    ws.onerror = () => append('WebSocket error');
    ws.onclose = () => append('WebSocket closed');
  }, [accessToken, pkg, script, append, stop]);

  return (
    <div className="space-y-3">
      <p className="text-xs text-text-secondary">
        Requires <code className="text-accent">frida</code> on the API host, device attached, and{' '}
        <code className="text-accent">mobile:device_test</code> permission with mobile dynamic testing enabled. Set{' '}
        <code className="text-accent">SIORF_FRIDA_DRY_RUN=1</code> for safe UI testing without spawning Frida.
      </p>
      <div className="flex flex-wrap gap-2 items-end">
        <label className="flex flex-col gap-1 text-xs text-text-secondary">
          Package
          <input
            className="bg-shade/40 border border-veil/10 rounded px-2 py-1 text-text-primary font-code text-sm min-w-[200px]"
            value={pkg}
            onChange={(e) => setPkg(e.target.value)}
            placeholder="Target application ID (authorized device/emulator)"
          />
        </label>
        <label className="flex flex-col gap-1 text-xs text-text-secondary">
          Script
          <select
            className="bg-shade/40 border border-veil/10 rounded px-2 py-1 text-text-primary text-sm"
            value={script}
            onChange={(e) => setScript(e.target.value as 'ssl_bypass' | 'webview_hook')}
          >
            <option value="ssl_bypass">ssl_bypass</option>
            <option value="webview_hook">webview_hook</option>
          </select>
        </label>
        <NeonButton size="sm" onClick={start}>
          Start runtime
        </NeonButton>
        <NeonButton variant="secondary" size="sm" onClick={stop}>
          Stop
        </NeonButton>
      </div>
      <pre className="text-xs font-code bg-shade/40 border border-veil/10 rounded-lg p-3 h-64 overflow-auto text-emerald-200/90">
        {logs.join('\n')}
      </pre>
    </div>
  );
}
