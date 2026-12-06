'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { use, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { Network, ArrowRight, Info, GitBranch } from 'lucide-react';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { ControlFlow3D } from '@/components/visualizations/ControlFlow3D';
import { Callout, Card, EmptyBlock, ErrorBlock, PanelSkeleton, StripCell, Tag, errMsg } from '@/components/features/analysis-kit';

/** Lightweight node-only function map (GET /{id}/graph) - no edges on the backend yet,
 * unlike the full CFG above. Kept as a simpler, filterable list view. */
function FunctionGraphPanel({ id }: { id: string }) {
  const [functionAddress, setFunctionAddress] = useState('');
  const parsedAddress = functionAddress.trim()
    ? parseInt(functionAddress.trim(), functionAddress.trim().toLowerCase().startsWith('0x') ? 16 : 10)
    : undefined;

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', id, 'graph', parsedAddress],
    queryFn: () => binaryAnalysisApi.getGraph(id, parsedAddress),
    retry: 1,
  });

  return (
    <Card
      title="Function graph (lite)"
      icon={GitBranch}
      sub="Node-only function map from GET /graph - filter to one function address, or leave blank for up to 100 functions."
    >
      <div className="an-row" style={{ marginBottom: 10 }}>
        <input
          value={functionAddress}
          onChange={(e) => setFunctionAddress(e.target.value)}
          placeholder="Function address, e.g. 0x401000 (optional)"
          className="tz-mono"
          style={{ minWidth: 240 }}
        />
      </div>
      {isLoading ? (
        <PanelSkeleton rows={3} title={false} />
      ) : error ? (
        <ErrorBlock title="Could not load function graph" message={errMsg(error, 'Request failed')} onRetry={() => refetch()} />
      ) : !data || data.nodes.length === 0 ? (
        <EmptyBlock icon={GitBranch} title="No nodes" text="No matching functions were found." />
      ) : (
        <div className="an-row" style={{ flexWrap: 'wrap', gap: 6 }}>
          {data.nodes.map((n) => (
            <Tag key={n.id} tone="accent" title={n.id}>{n.label}</Tag>
          ))}
        </div>
      )}
    </Card>
  );
}

export default function CFGPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const router = useRouter();

  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const { data: cfg, isLoading, error, isFetching, refetch } = useQuery({
    queryKey: ['binary-analysis', params.id, 'cfg'],
    queryFn: () => binaryAnalysisApi.getCFG(params.id),
    retry: 2,
    refetchOnWindowFocus: false,
    refetchInterval: (query) => {
      const status = analysis?.status;
      return status === 'running' || status === 'paused' ? 2000 : false;
    },
  });

  const nodeCount = cfg?.nodes?.length ?? 0;
  const edgeCount = cfg?.edges?.length ?? 0;
  const hasGraph = nodeCount > 0;
  const cfgApplicable = cfg?.applicable !== false;
  const cfgMessage =
    cfg?.message ||
    analysis?.analysis_applicability?.summary ||
    analysis?.analysis_summary_message ||
    null;
  const fmt = analysis?.format;
  const isApkLike =
    fmt === 'apk' ||
    fmt === 'jar' ||
    (analysis?.package_name != null && analysis.package_name.length > 0);

  const subtitleParts: string[] = ['Basic blocks and edges recovered from static disassembly'];
  if (hasGraph) {
    subtitleParts.push(`${nodeCount} nodes`);
    subtitleParts.push(`${edgeCount} edges`);
    if (cfg?.basic_blocks != null && cfg.basic_blocks !== nodeCount) {
      subtitleParts.push(`${cfg.basic_blocks} basic blocks (reported)`);
    }
  } else if (!isLoading && cfg) {
    subtitleParts.push('No graph nodes yet');
  }

  const running = analysis?.status === 'running' || analysis?.status === 'pending' || analysis?.status === 'paused';

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="cfg"
        analysis={analysis}
        crumb="Control Flow"
        title="Control Flow Graph"
        icon={Network}
        subtitle={subtitleParts.join(' · ')}
        actions={
          isFetching && !isLoading && !running ? <span className="tz-muted" style={{ fontSize: 12 }}>Refreshing...</span> : undefined
        }
        extraCells={
          <>
            <StripCell label="Nodes" sub="functions + blocks">{isLoading ? '-' : nodeCount.toLocaleString()}</StripCell>
            <StripCell label="Edges" sub="call / jump / return">{isLoading ? '-' : edgeCount.toLocaleString()}</StripCell>
          </>
        }
      />

      {isLoading ? (
        <PanelSkeleton rows={10} minHeight={420} />
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load CFG" message={errMsg(error, 'Request failed. Try again from the overview tab.')} onRetry={() => refetch()}>
            <Link href={`/binary-analysis/${params.id}/overview`} className="tz-btn">
              Back to overview
            </Link>
          </ErrorBlock>
        </section>
      ) : !cfg || !hasGraph ? (
        <section className="tz-card">
          <EmptyBlock
            icon={Network}
            title={
              running
                ? 'Control flow is still being built'
                : cfgApplicable
                  ? 'No control flow graph for this artifact'
                  : 'Control flow graph is not applicable'
            }
            text={
              running
                ? 'The engine builds the CFG after disassembly completes. This page refreshes automatically while the analysis is active.'
                : !cfgApplicable
                  ? cfgMessage
                  : 'CFG is generated from native code disassembly (e.g. PE / ELF / Mach-O). Container-only artifacts such as APKs often have no single native entry CFG here unless you analyze an embedded library from the pipeline.'
            }
          >
            {isApkLike && !running && cfgApplicable && (
              <div style={{ maxWidth: 520, marginTop: 8 }}>
                <Callout tone="amber" icon={Info}>
                  Android / JVM-heavy uploads may show overview and binary metadata first; native CFG appears when the
                  static stage extracts disassembly for a supported native binary.
                </Callout>
              </div>
            )}
            <div className="tz-group" style={{ marginTop: 10 }}>
              <Link href={`/binary-analysis/${params.id}/overview`} className="tz-btn">
                Overview
              </Link>
              <Link href={`/binary-analysis/${params.id}/disassembly`} className="tz-btn" data-tone="primary">
                Disassembly <ArrowRight />
              </Link>
            </div>
          </EmptyBlock>
        </section>
      ) : (
        <div className="min-h-[520px] h-[min(72vh,720px)] max-h-[900px]">
          <ControlFlow3D
            cfg={cfg}
            onNodeClick={(nodeId) => {
              const node = cfg.nodes.find((n) => n.id === nodeId);
              if (node && node.address != null) {
                router.push(`/binary-analysis/${params.id}/disassembly?address=${node.address.toString(16)}`);
              }
            }}
            height="100%"
          />
        </div>
      )}

      <FunctionGraphPanel id={params.id} />
    </div>
  );
}
