'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { useQuery } from '@tanstack/react-query';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { HexViewer } from '@/components/visualizations/HexViewer';
import { formatAddress, formatFileSize } from '@/lib/utils/formatters';
import { MemoryRegion } from '@/types';
import { use, useState } from 'react';
import { HardDrive, Info } from 'lucide-react';
import { Callout, EmptyBlock, ErrorBlock, StripCell, Tag, errMsg } from '@/components/features/analysis-kit';

function permTone(perm?: string): 'red' | 'amber' | 'green' | undefined {
  const p = perm || '';
  if (p.includes('w') && p.includes('x')) return 'red';
  if (p.includes('x')) return 'amber';
  if (p.includes('w')) return 'green';
  return undefined;
}

export default function MemoryPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [selectedRegion, setSelectedRegion] = useState<MemoryRegion | null>(null);
  const [memoryContent, setMemoryContent] = useState<Uint8Array | null>(null);
  const [loadingContent, setLoadingContent] = useState(false);

  // First get analysis status to determine if we should auto-refresh
  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const { data: dynamicAnalysis, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', params.id, 'dynamic'],
    queryFn: () => binaryAnalysisApi.getDynamic(params.id),
    retry: 2,
    refetchOnWindowFocus: false,
    // Auto-refresh every 2 seconds if analysis is still running
    refetchInterval: (query) => {
      const status = analysis?.status;
      return status === 'running' || status === 'paused' ? 2000 : false;
    },
  });

  // Dedicated GET /{id}/memory: always applicable-checked against the analysis's
  // own applicability (supports_dynamic_emulation) and includes a fallback memory
  // map even when no dynamic emulation run happened. Used when the /dynamic view
  // has nothing to show.
  const { data: memoryMap } = useQuery({
    queryKey: ['binary-analysis', params.id, 'memory'],
    queryFn: () => binaryAnalysisApi.getMemoryMap(params.id),
    enabled: !!dynamicAnalysis && (dynamicAnalysis.memory_map?.length ?? 0) === 0,
    retry: 1,
  });

  const memoryRegions =
    Array.isArray(dynamicAnalysis?.memory_map) && dynamicAnalysis.memory_map.length > 0
      ? dynamicAnalysis.memory_map
      : memoryMap?.memory?.regions ?? [];
  const dynamicApplicable = memoryMap ? memoryMap.applicable : dynamicAnalysis?.applicable !== false;
  const dynamicMessage =
    memoryMap?.message ||
    dynamicAnalysis?.message ||
    analysis?.analysis_applicability?.summary ||
    analysis?.analysis_summary_message ||
    'Dynamic memory mapping is not applicable for this artifact.';

  const handleRegionClick = async (region: MemoryRegion) => {
    setSelectedRegion(region);
    setMemoryContent(null);
    // hex-view reads the uploaded file: regions without a file offset (stack, emulated) have no bytes there.
    if (region.file_offset == null) return;
    setLoadingContent(true);
    try {
      const hexData = await binaryAnalysisApi.getHexView(
        params.id,
        region.file_offset,
        Math.min(region.size, 4096)
      );
      // Convert hex string to bytes for HexViewer
      const bytes = new Uint8Array(
        hexData.hex.match(/.{1,2}/g)?.map((byte) => parseInt(byte, 16)) || []
      );
      setMemoryContent(bytes);
    } catch (error) {
      console.error('Failed to load memory content:', error);
    } finally {
      setLoadingContent(false);
    }
  };

  const totalMapped = memoryRegions.reduce((n, r) => n + (r.size || 0), 0);
  const wx = memoryRegions.filter((r) => permTone(r.permissions) === 'red').length;

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="memory"
        analysis={analysis}
        icon={HardDrive}
        crumb="Memory"
        title="Memory Map"
        subtitle={
          dynamicApplicable
            ? `${memoryRegions.length} memory region(s) mapped`
            : 'Dynamic memory analysis is not applicable for this artifact'
        }
        extraCells={
          <>
            <StripCell label="Regions" sub={`${formatFileSize(totalMapped)} mapped`}>{isLoading ? '-' : memoryRegions.length}</StripCell>
            <StripCell label="W+X regions" sub="writable and executable">
              <span style={wx > 0 ? { color: 'var(--red)' } : undefined}>{isLoading ? '-' : wx}</span>
            </StripCell>
          </>
        }
      />

      {isLoading ? (
        <div className="an-split is-left-aside" aria-hidden>
          <section className="tz-card">
            <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {Array.from({ length: 8 }).map((_, i) => (
                <span key={i} className="tz-skel" style={{ width: `${50 + ((i * 17) % 45)}%`, height: 11 }} />
              ))}
            </div>
          </section>
          <section className="tz-card" style={{ minHeight: 260 }} />
        </div>
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load memory map" message={errMsg(error, 'Failed to load dynamic analysis')} onRetry={() => refetch()} />
        </section>
      ) : !dynamicApplicable ? (
        <Callout tone="amber" icon={Info}>
          <b>Memory map is not available here</b>
          <div style={{ marginTop: 4 }}>{dynamicMessage}</div>
        </Callout>
      ) : (
        <div className="an-split is-left-aside">
          {/* Memory Regions List */}
          <section className="tz-card">
            <header className="tz-card-head">
              <h2 className="tz-card-title">Regions</h2>
              <span className="tz-muted" style={{ fontSize: 12 }}>{memoryRegions.length} mapped</span>
            </header>
            {memoryRegions.length === 0 ? (
              <EmptyBlock icon={HardDrive} title="No memory regions" />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table">
                  <thead>
                    <tr>
                      <th>Address</th>
                      <th>Perm</th>
                      <th className="tz-num">Size</th>
                    </tr>
                  </thead>
                  <tbody>
                    {memoryRegions.map((region, index) => (
                      <tr
                        key={index}
                        className="tz-row"
                        tabIndex={0}
                        aria-selected={selectedRegion === region}
                        onClick={() => handleRegionClick(region)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') handleRegionClick(region);
                        }}
                      >
                        <td>
                          <span className="tz-mono" style={{ color: 'var(--accent)' }}>{formatAddress(region.address)}</span>
                          {(region.name || region.type) && (
                            <span className="tz-cell-sub" title={region.name || region.type}>{region.name || region.type}</span>
                          )}
                        </td>
                        <td>
                          <Tag tone={permTone(region.permissions)}>{region.permissions || '-'}</Tag>
                        </td>
                        <td className="tz-num">{formatFileSize(region.size)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Memory Content Viewer */}
          <div className="an-stack">
            {selectedRegion && (
              <div className="tz-strip" aria-label="Selected region">
                <div className="tz-strip-cell">
                  <div className="tz-strip-label">Region</div>
                  <div className="tz-strip-value is-sm tz-mono">{formatAddress(selectedRegion.address)}</div>
                </div>
                <div className="tz-strip-cell">
                  <div className="tz-strip-label">Size</div>
                  <div className="tz-strip-value is-sm">{formatFileSize(selectedRegion.size)}</div>
                </div>
                <div className="tz-strip-cell">
                  <div className="tz-strip-label">Permissions</div>
                  <div className="tz-strip-value is-sm">{selectedRegion.permissions || '-'}</div>
                </div>
                <div className="tz-strip-cell">
                  <div className="tz-strip-label">Type</div>
                  <div className="tz-strip-value is-sm">{selectedRegion.type || selectedRegion.name || '-'}</div>
                </div>
              </div>
            )}
            {selectedRegion ? (
              loadingContent ? (
                <section className="tz-card" aria-hidden>
                  <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                    {Array.from({ length: 10 }).map((_, i) => (
                      <span key={i} className="tz-skel" style={{ width: `${60 + ((i * 11) % 38)}%`, height: 10 }} />
                    ))}
                  </div>
                </section>
              ) : memoryContent ? (
                <HexViewer
                  data={memoryContent}
                  baseAddress={selectedRegion.address}
                  length={Math.min(selectedRegion.size, 4096)}
                  title={`Memory @ ${formatAddress(selectedRegion.address)}`}
                />
              ) : (
                <section className="tz-card">
                  {selectedRegion.file_offset == null ? (
                    <EmptyBlock icon={HardDrive} title="No file bytes for this region" text="This region exists only at run time, so there is nothing in the uploaded file to show." />
                  ) : (
                    <EmptyBlock icon={HardDrive} title="Could not read this region" text="Click the region again to retry loading its content." />
                  )}
                </section>
              )
            ) : (
              <section className="tz-card">
                <EmptyBlock icon={HardDrive} title="Select a memory region" text="Pick a region on the left to inspect its first 4 KiB as a hex dump." />
              </section>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
