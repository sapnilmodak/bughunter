'use client';

import {
  BarChart,
  BarSeries,
  Bar,
  LinearXAxis,
  LinearXAxisTickSeries,
  LinearXAxisTickLabel,
  LinearYAxis,
  LinearYAxisTickSeries,
  GridlineSeries,
  Gridline,
} from 'reaviz';
import { Shield } from 'lucide-react';
import { SEVERITY_HEX } from '@/lib/theme/severity';

interface SeverityBreakdownProps {
  vectors: { id: string; type: string; severity: 'critical' | 'high' | 'medium' | 'low' }[];
  height?: number;
}

const SEVERITY_COLOR = SEVERITY_HEX;

/**
 * 2D replacement for the old Three.js AttackSurfaceMap — same input shape,
 * a ranked bar chart instead of a WebGL scene (no GPU context to lose).
 */
export function SeverityBreakdown({ vectors, height = 320 }: SeverityBreakdownProps) {
  const counts = vectors.reduce<Record<string, number>>((acc, v) => {
    acc[v.type] = (acc[v.type] || 0) + 1;
    return acc;
  }, {});

  const severityByType = vectors.reduce<Record<string, string>>((acc, v) => {
    if (!acc[v.type]) acc[v.type] = v.severity;
    return acc;
  }, {});

  const data = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([type, count]) => ({ key: type, data: count, severity: severityByType[type] }));

  if (data.length === 0) {
    return (
      <div className="flex h-full items-center justify-center text-text-secondary">
        <div className="text-center">
          <Shield className="mx-auto mb-2 h-8 w-8 opacity-40" aria-hidden />
          <p>No attack vectors detected</p>
        </div>
      </div>
    );
  }

  const chartHeight = height - 32;

  return (
    <div style={{ height }} className="flex flex-col">
      <div style={{ height: chartHeight }}>
        <BarChart
          height={chartHeight}
          data={data}
          series={
            <BarSeries
              colorScheme={(_, i) => SEVERITY_COLOR[data[i]?.severity] || '#2dd4bf'}
              bar={<Bar rx={4} ry={4} />}
              padding={0.3}
            />
          }
          gridlines={<GridlineSeries line={<Gridline strokeColor="rgba(255,255,255,0.06)" />} />}
          yAxis={<LinearYAxis type="value" tickSeries={<LinearYAxisTickSeries />} />}
          xAxis={
            <LinearXAxis
              type="category"
              tickSeries={
                <LinearXAxisTickSeries
                  tickSize={10}
                  label={
                    <LinearXAxisTickLabel
                      padding={6}
                      rotation={-30}
                      className="text-text-secondary text-xs font-medium"
                    />
                  }
                />
              }
            />
          }
        />
      </div>
      <div className="flex flex-wrap items-center justify-center gap-3 pt-2 text-xs text-text-muted">
        {Object.entries(SEVERITY_COLOR).map(([severity, color]) => (
          <span key={severity} className="flex items-center gap-1.5 capitalize">
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} aria-hidden />
            {severity}
          </span>
        ))}
      </div>
    </div>
  );
}
