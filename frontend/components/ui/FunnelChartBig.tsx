'use client';

import React from 'react';
import { motion } from 'framer-motion';
import CountUp from 'react-countup';
import {
  FunnelChart,
  FunnelSeries,
  FunnelArc,
  FunnelAxis,
  FunnelAxisLabel,
  FunnelAxisLine,
} from 'reaviz';
import { AlertTriangle, Clock, TrendingUp, TrendingDown } from 'lucide-react';

// TypeScript interface for FunnelChart data points
interface FunnelDataPoint {
  key: string;
  data: number;
}

interface FunnelChartBigProps {
  title?: string;
  data?: FunnelDataPoint[];
  criticalIncidents?: number;
  totalIncidents?: number;
  /** Omit when no real week-over-week figure exists — the comparison badge only renders when this is provided. */
  criticalChange?: number;
  /** Omit when no real week-over-week figure exists — the comparison badge only renders when this is provided. */
  totalChange?: number;
  metrics?: Array<{
    label: string;
    value: string;
    change: string;
    changeType: 'increase' | 'decrease';
  }>;
  timeRange?: string;
  onTimeRangeChange?: (range: string) => void;
}

// Sample data for FunnelChart
const DEFAULT_FUNNEL_DATA: FunnelDataPoint[] = [
  { key: 'Initial Alerts', data: 1250 },
  { key: 'Acknowledged', data: 1120 },
  { key: 'Triaged', data: 950 },
  { key: 'Critical Escalated', data: 321 },
  { key: 'Resolved', data: 280 },
  { key: 'Post-Mortem', data: 250 },
];

// Validate Funnel Chart Data
const validateFunnelData = (data: FunnelDataPoint[]): FunnelDataPoint[] => {
  return data.map((item) => {
    if (typeof item.data !== 'number' || isNaN(item.data)) {
      return { ...item, data: 0 };
    }
    if (typeof item.key !== 'string') {
      return { ...item, key: String(item.key || 'Unknown Stage') };
    }
    return item;
  });
};

export const FunnelChartBig: React.FC<FunnelChartBigProps> = ({
  title = 'Incident Report',
  data = DEFAULT_FUNNEL_DATA,
  criticalIncidents = 0,
  totalIncidents = 0,
  criticalChange,
  totalChange,
  metrics = [],
  timeRange = 'last-30-days',
  onTimeRangeChange,
}) => {
  const validatedData = validateFunnelData(data);
  
  const funnelAxisLineColor = 'rgba(255, 255, 255, 0.1)';
  const funnelColor = '#2dd4bf';
  const funnelGlowColor = '#2dd4bf';

  const handleTimeRangeChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    if (onTimeRangeChange) {
      onTimeRangeChange(e.target.value);
    }
  };

  return (
    <div className="glass rounded-2xl border border-theme overflow-hidden w-full h-full flex flex-col">
      {/* Header */}
      <div className="flex justify-between items-center p-6 pb-4 border-b border-theme">
        <h3 className="text-2xl font-heading text-text-primary">{title}</h3>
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

      {/* Funnel Chart */}
      <div className="h-[280px] w-full px-6 py-4 flex items-center justify-center">
        <div className="w-full h-full">
          <FunnelChart
            id="incidentFunnel"
            height={250}
            data={validatedData}
            series={
              <FunnelSeries
                arc={
                  <FunnelArc
                    colorScheme={[funnelColor]}
                    gradient={null}
                    glow={{
                      blur: 40,
                      color: funnelGlowColor,
                    }}
                  />
                }
                axis={
                  <FunnelAxis
                    label={
                      <FunnelAxisLabel className="font-medium text-xs text-text-secondary" />
                    }
                    line={<FunnelAxisLine strokeColor={funnelAxisLineColor} />}
                  />
                }
              />
            }
          />
        </div>
      </div>

      {/* Stats Section */}
      <div className="flex w-full px-6 justify-between pb-4 pt-2 border-b border-theme">
        <div className="flex flex-col gap-2 w-1/2 pr-4">
          <span className="text-lg text-text-secondary">Critical Incidents</span>
          <div className="flex items-center gap-3">
            <CountUp
              className="font-heading text-4xl font-bold text-error"
              start={0}
              end={criticalIncidents}
              duration={2.5}
            />
            {typeof criticalChange === 'number' && (
              <div className="flex bg-error/10 border border-error/30 p-1.5 px-3 items-center rounded-full text-error">
                <TrendingUp className="w-4 h-4 mr-1" />
                <span className="text-sm font-medium">{Math.abs(criticalChange)}%</span>
              </div>
            )}
          </div>
          {typeof criticalChange === 'number' && (
            <span className="text-text-muted text-sm">
              Compared to {Math.round(criticalIncidents * (1 - criticalChange / 100))} last week
            </span>
          )}
        </div>
        <div className="flex flex-col gap-2 w-1/2 pl-4">
          <span className="text-lg text-text-secondary">Total Incidents</span>
          <div className="flex items-center gap-3">
            <CountUp
              className="font-heading text-4xl font-bold text-accent"
              start={0}
              end={totalIncidents}
              duration={2.5}
            />
            {typeof totalChange === 'number' && (
              <div className="flex bg-accent/10 border border-accent/30 p-1.5 px-3 items-center rounded-full text-accent">
                <TrendingDown className="w-4 h-4 mr-1" />
                <span className="text-sm font-medium">{Math.abs(totalChange)}%</span>
              </div>
            )}
          </div>
          {typeof totalChange === 'number' && (
            <span className="text-text-muted text-sm">
              Compared to {Math.round(totalIncidents * (1 - totalChange / 100))} last week
            </span>
          )}
        </div>
      </div>

      {/* Metrics List */}
      <div className="flex flex-col px-6 py-4 divide-y divide-veil/10">
        {metrics.map((item, index) => (
          <motion.div
            key={item.label}
            initial={{ opacity: 0, x: -20 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: index * 0.1 }}
            className="flex w-full pb-4 pt-4 items-center gap-4 first:pt-0 last:pb-0"
          >
            <div className="flex flex-row gap-3 items-center text-base w-1/2 text-text-secondary">
              {index === 0 && <AlertTriangle className="w-5 h-5 text-saffron flex-shrink-0" />}
              {index === 1 && <Clock className="w-5 h-5 text-saffron flex-shrink-0" />}
              {index === 2 && <TrendingUp className="w-5 h-5 text-hindu-green flex-shrink-0" />}
              <span className="truncate" title={item.label}>
                {item.label}
              </span>
            </div>
            <div className="flex gap-3 w-1/2 justify-end items-center">
              <span className="font-heading font-semibold text-xl text-text-primary">{item.value}</span>
              <div
                className={`flex p-1.5 px-3 items-center rounded-full border ${
                  item.changeType === 'increase'
                    ? 'bg-saffron/20 border-saffron/30 text-saffron'
                    : 'bg-hindu-green/20 border-hindu-green/30 text-hindu-green'
                }`}
              >
                {/^[+-]?\d+%$/.test(item.change) ? (
                  item.changeType === 'increase' ? (
                    <TrendingUp className="w-4 h-4 mr-1" />
                  ) : (
                    <TrendingDown className="w-4 h-4 mr-1" />
                  )
                ) : null}
                <span className="text-sm font-medium">{item.change}</span>
              </div>
            </div>
          </motion.div>
        ))}
      </div>
    </div>
  );
};

export default FunnelChartBig;

