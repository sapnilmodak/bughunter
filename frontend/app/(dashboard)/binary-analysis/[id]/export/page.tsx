'use client';

import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { useQuery } from '@tanstack/react-query';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { use, useState } from 'react';
import { Download, FileOutput } from 'lucide-react';
import { useUIStore } from '@/lib/store/uiStore';
import { Card, CopyButton, ErrorBlock, PanelSkeleton, errMsg } from '@/components/features/analysis-kit';

type ExportFormat = 'json' | 'pdf' | 'html';

export default function ExportPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const addToast = useUIStore((s) => s.addToast);
  const [format, setFormat] = useState<ExportFormat>('json');

  const { data: analysis } = useQuery({
    queryKey: ['binary-analysis', params.id],
    queryFn: () => binaryAnalysisApi.get(params.id),
  });

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['binary-analysis', params.id, 'export', format],
    queryFn: () => binaryAnalysisApi.exportAnalysis(params.id, format),
    retry: 1,
  });

  const handleDownloadFile = async () => {
    try {
      const blob = await binaryAnalysisApi.downloadReport(params.id, format === 'json' ? 'json' : format);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `binary-analysis-${params.id.slice(0, 8)}.${format}`;
      a.click();
      URL.revokeObjectURL(url);
      addToast('Download started', 'success');
    } catch (e) {
      addToast(errMsg(e, 'Download failed'), 'error');
    }
  };

  const bodyText =
    format === 'json'
      ? JSON.stringify(data?.data ?? {}, null, 2)
      : typeof data?.content === 'string'
        ? data.content
        : '';

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="export"
        analysis={analysis}
        icon={FileOutput}
        crumb="Export"
        title="Export"
        subtitle="Inline preview of the exported analysis record (JSON) or generated report (PDF/HTML)"
      />

      <Card
        title="Export format"
        icon={FileOutput}
        aside={
          <button type="button" className="tz-btn" data-tone="primary" onClick={handleDownloadFile}>
            <Download /> Download file
          </button>
        }
      >
        <div className="an-row">
          {(['json', 'html', 'pdf'] as ExportFormat[]).map((f) => (
            <button
              key={f}
              type="button"
              className="tz-btn"
              data-tone={format === f ? 'primary' : undefined}
              onClick={() => setFormat(f)}
            >
              {f.toUpperCase()}
            </button>
          ))}
        </div>
      </Card>

      <Card
        title={`Preview (${format.toUpperCase()})`}
        icon={FileOutput}
        aside={bodyText ? <CopyButton text={bodyText} /> : undefined}
      >
        {isLoading ? (
          <PanelSkeleton rows={8} title={false} />
        ) : error ? (
          <ErrorBlock title="Could not load export" message={errMsg(error, 'Failed to export analysis')} onRetry={() => refetch()} />
        ) : format === 'pdf' ? (
          <div className="tz-code">
            <pre>{data?.download_url ? `PDF content generated. Use "Download file" above, or fetch:\n${data.download_url}` : 'No content returned.'}</pre>
          </div>
        ) : format === 'html' ? (
          <div className="tz-code" style={{ maxHeight: 480, overflow: 'auto' }}>
            {/* Server-generated HTML report is rendered as text, never injected as live markup. */}
            <pre style={{ whiteSpace: 'pre-wrap' }}>{bodyText || 'No content returned.'}</pre>
          </div>
        ) : (
          <div className="tz-code" style={{ maxHeight: 480, overflow: 'auto' }}>
            <pre>{bodyText}</pre>
          </div>
        )}
      </Card>
    </div>
  );
}
