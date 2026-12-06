import { format, formatDistanceToNow } from 'date-fns';

function normalizeDateValue(date: Date | string | number): Date {
  if (date instanceof Date) {
    return date;
  }

  if (typeof date === 'number') {
    return new Date(date < 1e12 ? date * 1000 : date);
  }

  const trimmed = date.trim();
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const numeric = Number(trimmed);
    return new Date(numeric < 1e12 ? numeric * 1000 : numeric);
  }

  return new Date(trimmed);
}

/** Shown for dates the API left out or sent in a shape date-fns cannot parse. */
const NO_DATE = '—';

function toValidDate(date: Date | string | number | null | undefined): Date | null {
  if (date === null || date === undefined || date === '') return null;
  if (typeof date !== 'string' && typeof date !== 'number' && !(date instanceof Date)) return null;
  const dateObj = normalizeDateValue(date);
  return Number.isNaN(dateObj.getTime()) ? null : dateObj;
}

/**
 * Format date to readable string
 */
export function formatDate(date: Date | string | number | null | undefined, formatStr: string = 'PPp'): string {
  const dateObj = toValidDate(date);
  return dateObj ? format(dateObj, formatStr) : NO_DATE;
}

/**
 * Format relative time (e.g., "2 hours ago")
 */
export function formatRelativeTime(date: Date | string | number | null | undefined): string {
  const dateObj = toValidDate(date);
  return dateObj ? formatDistanceToNow(dateObj, { addSuffix: true }) : NO_DATE;
}

/**
 * Coerce an arbitrary backend value (string, number, array, or a
 * loosely-shaped object like { url, method } / { message } / { name } /
 * { label }) into a safely renderable string, falling back to `fallback`
 * for null/undefined/empty values.
 *
 * Previously duplicated near-identically across 7 components (dashboard,
 * scans/[id], EndpointRiskBars, EndpointConsole, ScanProgressCard,
 * AttackSurfaceMap, LogViewer) with slightly different field-check
 * orderings across copies (some checked `record.target`/`record.endpoint`,
 * others didn't) — any future fix had to be applied in every copy, and it
 * was easy to miss one and reintroduce a rendering bug. This is the union
 * of every field check across all 7 copies.
 */
export function renderText(value: unknown, fallback = ''): string {
  if (value === null || value === undefined || value === '') return fallback;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return value.map((item) => renderText(item)).filter(Boolean).join(', ') || fallback;
  if (typeof value === 'object') {
    const record = value as Record<string, any>;
    if (record.url) return `${record.method ? `${record.method} ` : ''}${record.url}`;
    if (record.target) return renderText(record.target, fallback);
    if (record.endpoint) return renderText(record.endpoint, fallback);
    if (record.message) return renderText(record.message, fallback);
    if (record.name) return renderText(record.name, fallback);
    if (record.label) return renderText(record.label, fallback);
    return JSON.stringify(record);
  }
  return fallback;
}

/**
 * Format file size
 */
export function formatFileSize(bytes: number): string {
  if (bytes === 0) return '0 Bytes';
  const k = 1024;
  const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return Math.round(bytes / Math.pow(k, i) * 100) / 100 + ' ' + sizes[i];
}

/**
 * Format number with commas
 */
export function formatNumber(num: number): string {
  return num.toLocaleString();
}

/**
 * Format percentage
 */
export function formatPercentage(value: number, decimals: number = 1): string {
  return `${value.toFixed(decimals)}%`;
}

/**
 * Format duration (seconds to human readable)
 */
export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  return `${hours}h ${minutes}m ${secs}s`;
}

/**
 * Format address (hex)
 */
export function formatAddress(address: number, prefix: string = '0x'): string {
  return `${prefix}${address.toString(16).toUpperCase().padStart(8, '0')}`;
}

/**
 * Truncate text with ellipsis
 */
export function truncate(text: string, maxLength: number): string {
  if (text.length <= maxLength) return text;
  return text.slice(0, maxLength - 3) + '...';
}

