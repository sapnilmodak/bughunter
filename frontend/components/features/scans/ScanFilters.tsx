'use client';

import { ScanFilters as ScanFiltersType } from '@/types/scans';
import { X } from 'lucide-react';
import './triage.css';

interface ScanFiltersProps {
  filters: ScanFiltersType;
  onFiltersChange: (filters: ScanFiltersType) => void;
  onReset: () => void;
}

const STATUSES = ['pending', 'running', 'completed', 'paused', 'failed', 'cancelled'];

/** Inline filter controls for the scans list: status chips plus a created-date range. */
export function ScanFilters({ filters, onFiltersChange, onReset }: ScanFiltersProps) {
  const handleStatusChange = (status: string) => {
    const current = filters.status || [];
    const next = current.includes(status) ? current.filter((s) => s !== status) : [...current, status];
    onFiltersChange({ ...filters, status: next });
  };

  const active =
    (filters.status?.length ?? 0) > 0 || Boolean(filters.date_from) || Boolean(filters.date_to) || Boolean(filters.search);

  return (
    <>
      <div className="tz-group" role="group" aria-label="Filter by status">
        <span className="tz-group-label">Status</span>
        {STATUSES.map((status) => (
          <button
            key={status}
            type="button"
            className="tz-chip"
            data-st={status}
            aria-pressed={Boolean(filters.status?.includes(status))}
            onClick={() => handleStatusChange(status)}
          >
            <span className="tz-dot" />
            {status}
          </button>
        ))}
      </div>
      <div className="tz-group" role="group" aria-label="Filter by created date">
        <span className="tz-group-label">Created</span>
        <input
          type="date"
          aria-label="Created from"
          value={filters.date_from || ''}
          onChange={(e) => onFiltersChange({ ...filters, date_from: e.target.value || undefined })}
          style={{ height: 28, width: 132, fontSize: 12 }}
        />
        <span className="tz-muted">to</span>
        <input
          type="date"
          aria-label="Created to"
          value={filters.date_to || ''}
          onChange={(e) => onFiltersChange({ ...filters, date_to: e.target.value || undefined })}
          style={{ height: 28, width: 132, fontSize: 12 }}
        />
      </div>
      {active && (
        <button type="button" className="tz-btn" onClick={onReset} style={{ height: 28 }}>
          <X /> Clear filters
        </button>
      )}
    </>
  );
}
