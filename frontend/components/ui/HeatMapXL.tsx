'use client';

import React from 'react';
import { motion } from 'framer-motion';
import CountUp from 'react-countup';
import {
  Heatmap,
  HeatmapSeries,
  LinearYAxis,
  LinearYAxisTickSeries,
  LinearYAxisTickLabel,
  LinearXAxis,
  LinearXAxisTickSeries,
  LinearXAxisTickLabel,
  SequentialLegend,
  schemes,
  ChartNestedDataShape,
} from 'reaviz';
import { AlertTriangle, Clock, TrendingUp, TrendingDown, Shield } from 'lucide-react';

// TypeScript Interfaces
interface HeatmapPoint {
  key: string | number;
  data: number;
}

interface HeatmapRow {
  key: string | number;
  data: HeatmapPoint[];
}

type HeatmapData = HeatmapRow[];

interface StatItemProps {
  title: string;
  count: number;
  comparisonText: string;
  percentageChange: string;
  trend: 'up' | 'down';
}

interface MetricItem {
  id: string;
  icon: React.ReactNode;
  label: string;
  value: string;
  trendDirection: 'up' | 'down';
}

interface HeatMapXLProps {
  title?: string;
  data?: HeatmapData;
  statItems?: StatItemProps[];
  metrics?: MetricItem[];
  timeRange?: string;
  onTimeRangeChange?: (range: string) => void;
}

// No sample/placeholder data by default — an empty heatmap renders an
// explicit "no data yet" state instead of fabricated activity.
const DEFAULT_HEATMAP_DATA: HeatmapData = [];

// Validate and clean heatmap data - ensures data is always a number (never null)
const validateHeatmapData = (data: HeatmapData): HeatmapData => {
  return data.map(row => ({
    ...row,
    data: (row.data || []).map(item => ({
      ...item,
      data: typeof item.data === 'number' && !isNaN(item.data) ? item.data : 0,
    })),
  }));
};

const HEATMAP_COLOR_SCHEME = [
  { fill: '#7df0de' },
  { fill: '#2dd4bf' },
  { fill: '#f65466' },
];

const HEATMAP_LEGEND_SCHEME = ['#7df0de', '#2dd4bf', '#f65466'];

export const HeatMapXL: React.FC<HeatMapXLProps> = ({
  title = 'Attack Surface Heatmap',
  data = DEFAULT_HEATMAP_DATA,
  statItems = [
    { title: 'Critical Incidents', count: 321, comparisonText: 'Compared to 293 last week', percentageChange: '12%', trend: 'up' },
    { title: 'Total Incidents', count: 1120, comparisonText: 'Compared to 1.06k last week', percentageChange: '4%', trend: 'down' },
  ],
  metrics = [
    { id: 'mttr', icon: <AlertTriangle className="w-5 h-5" />, label: 'Mean Time to Respond', value: '6 Hours', trendDirection: 'up' },
    { id: 'irt', icon: <Clock className="w-5 h-5" />, label: 'Incident Response Time', value: '4 Hours', trendDirection: 'up' },
    { id: 'ier', icon: <Shield className="w-5 h-5" />, label: 'Incident Escalation Rate', value: '10%', trendDirection: 'down' },
  ],
  timeRange = 'last-30-days',
  onTimeRangeChange,
}) => {
  const validatedData = validateHeatmapData(data);

  const handleTimeRangeChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    if (onTimeRangeChange) {
      onTimeRangeChange(e.target.value);
    }
  };

  return (
    <div className="glass rounded-2xl border border-theme overflow-hidden w-full h-full flex flex-col">
      {/* Header */}
      <div className="flex justify-between items-center p-6 pb-4 border-b border-theme">
        <h3 className="text-2xl font-heading text-text-primary">
          {title}
        </h3>
        <select
          aria-label="Select time range"
          value={timeRange}
          onChange={handleTimeRangeChange}
          className="px-4 py-2 rounded-lg glass border border-theme text-text-primary bg-transparent
                     focus:outline-none focus:ring-2 focus:ring-accent focus:border-accent
                     transition-all cursor-pointer hover:border-theme-hover"
        >
          <option value="last-7-days">Last 7 Days</option>
          <option value="last-30-days">Last 30 Days</option>
          <option value="last-90-days">Last 90 Days</option>
        </select>
      </div>

      {/* Heatmap and Legend Container */}
      {validatedData.length === 0 ? (
        <div className="flex flex-1 items-center justify-center text-text-secondary">
          <p>No vulnerability trend data yet</p>
        </div>
      ) : (
      <div className="flex w-full flex-grow px-4 py-4 min-h-0">
        <div className="flex-grow h-full min-w-0">
          <div className="h-full w-full">
            <Heatmap
              data={validatedData as ChartNestedDataShape[]}
              yAxis={
                <LinearYAxis
                  type="category"
                  axisLine={null}
                  tickSeries={
                    <LinearYAxisTickSeries
                      line={null}
                      label={
                        <LinearYAxisTickLabel 
                          padding={10} 
                          className="text-text-secondary text-xs font-medium" 
                        />
                      }
                    />
                  }
                />
              }
              xAxis={
                <LinearXAxis
                  axisLine={null}
                  tickSeries={
                    <LinearXAxisTickSeries
                      line={null}
                      label={
                        <LinearXAxisTickLabel 
                          padding={10} 
                          rotation={-45} 
                          className="text-text-secondary text-xs font-medium" 
                        />
                      }
                      tickSize={10}
                    />
                  }
                />
              }
              series={
                <HeatmapSeries
                  colorScheme={HEATMAP_COLOR_SCHEME as any}
                  padding={0.12}
                />
              }
            />
          </div>
        </div>
        <SequentialLegend
          data={validatedData}
          colorScheme={HEATMAP_LEGEND_SCHEME}
          gradientClassName="!w-[20px]"
          className="pl-2 pr-2 mt-8 !h-[180px] text-text-secondary text-xs"
        />
      </div>
      )}

      {/* Stats Container */}
      <div className="flex w-full px-6 justify-between pb-4 pt-2 border-b border-theme">
        {statItems.map((item) => (
          <div key={item.title} className="flex flex-col gap-2 w-1/2 pr-4 first:pr-4 last:pl-4">
            <span className="text-lg text-text-secondary">{item.title}</span>
            <div className="flex items-center gap-3">
              <CountUp
                className="font-heading text-4xl font-bold text-accent"
                start={0}
                end={item.count}
                duration={2.5}
              />
              {item.percentageChange ? (
                <div
                  className={`flex p-1.5 px-3 items-center rounded-full border ${
                    item.trend === 'up'
                      ? 'bg-error/10 border-error/30 text-error'
                      : 'bg-success/10 border-success/30 text-success'
                  }`}
                >
                  {item.trend === 'up' ? (
                    <TrendingUp className="w-4 h-4 mr-1" />
                  ) : (
                    <TrendingDown className="w-4 h-4 mr-1" />
                  )}
                  <span className="text-sm font-medium">{item.percentageChange}</span>
                </div>
              ) : null}
            </div>
            <span className="text-text-muted text-sm">{item.comparisonText}</span>
          </div>
        ))}
      </div>

      {/* Metrics List */}
      <div className="flex flex-col px-6 py-4 divide-y divide-veil/10">
        {metrics.map((item, index) => (
          <motion.div
            key={item.id}
            initial={{ opacity: 0, x: -20 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: index * 0.1 }}
            className="flex w-full py-4 items-center gap-4 first:pt-0 last:pb-0"
          >
            <div className="flex flex-row gap-3 items-center text-base w-1/2 text-text-secondary">
              <span className="text-saffron">{item.icon}</span>
              <span className="truncate" title={item.label}>
                {item.label}
              </span>
            </div>
            <div className="flex gap-3 w-1/2 justify-end items-center">
              <span className="font-heading font-semibold text-xl text-text-primary">{item.value}</span>
              <div
                className={`flex p-1.5 px-3 items-center rounded-full border ${
                  item.trendDirection === 'up'
                    ? 'bg-saffron/20 border-saffron/30 text-saffron'
                    : 'bg-hindu-green/20 border-hindu-green/30 text-hindu-green'
                }`}
              >
                {item.trendDirection === 'up' ? (
                  <TrendingUp className="w-4 h-4" />
                ) : (
                  <TrendingDown className="w-4 h-4" />
                )}
              </div>
            </div>
          </motion.div>
        ))}
      </div>
    </div>
  );
};

export default HeatMapXL;

