/**
 * Third-party security report import (/api/v1/finding-imports). Every call acts in one team
 * workspace, sent as the `workspace_id` query parameter.
 *
 * Everything the server returns here is derived from an uploaded report, so responses are
 * normalised before a page sees them and all text is treated as untrusted plain text.
 */
import { apiClient } from './client';

const BASE = '/finding-imports';

export const MAX_IMPORT_BYTES = 50 * 1024 * 1024;
export const MAX_PROJECT_LENGTH = 120;
export const DEFAULT_PROJECT = 'default';
export const INGESTION_POLL_MS = 3000;

export const IMPORT_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const;
export type ImportSeverity = (typeof IMPORT_SEVERITIES)[number];
export type SeverityTotals = Record<ImportSeverity, number>;

export type ImportStatus = 'completed' | 'partial' | 'failed' | 'unknown';

export interface ImportFormat {
  format_id: string;
  label: string;
  extensions: string[];
}

export interface IngestionError {
  source_id: string;
  error: string;
}

export interface ImportIngestion {
  batch_id: string;
  status: string;
  counts: Record<string, number>;
  errors: IngestionError[];
}

export interface FindingImport {
  import_id: string;
  filename: string;
  /** Groups re-imports of the same codebase so their findings merge. */
  project: string;
  format_id: string;
  tool: string;
  status: ImportStatus;
  finding_count: number;
  skipped_count: number;
  severity_counts: SeverityTotals;
  warnings: string[];
  ingestion: ImportIngestion | null;
  created_by: string;
  created_at: number | null;
}

export interface ImportedFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  finding_id: string;
  title: string;
  severity: ImportSeverity;
  target: string;
  target_kind: string;
  rule_id: string;
  description: string;
  remediation: string;
  cves: string[];
  cwes: string[];
  cvss_score: number | null;
  location: string;
  evidence: string;
}

export interface ImportPage<T> {
  items: T[];
  total: number;
}

/* ------------------------------------------------------------------ */
/* response normalisation                                              */
/* ------------------------------------------------------------------ */

const BAD_RESPONSE = 'The server returned a response this page cannot read.';

type Raw = Record<string, unknown>;

function isRecord(value: unknown): value is Raw {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Any value as display text; objects become JSON so "[object Object]" never reaches the page. */
function text(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return '';
  }
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}

function textList(value: unknown): string[] {
  return Array.isArray(value) ? value.map(text).filter(Boolean) : [];
}

function severity(value: unknown): ImportSeverity {
  const s = typeof value === 'string' ? value.toLowerCase() : '';
  return (IMPORT_SEVERITIES as readonly string[]).includes(s) ? (s as ImportSeverity) : 'unknown';
}

function importStatus(value: unknown): ImportStatus {
  return value === 'completed' || value === 'partial' || value === 'failed' ? value : 'unknown';
}

function severityTotals(value: unknown): SeverityTotals {
  const raw = isRecord(value) ? value : {};
  return Object.fromEntries(IMPORT_SEVERITIES.map((s) => [s, count(raw[s])])) as SeverityTotals;
}

function ingestion(value: unknown): ImportIngestion | null {
  if (!isRecord(value)) return null;
  const counts = isRecord(value.counts) ? value.counts : {};
  const errors = Array.isArray(value.errors) ? value.errors : [];
  return {
    batch_id: text(value.batch_id),
    status: text(value.status).toLowerCase() || 'unknown',
    counts: Object.fromEntries(
      Object.entries(counts).filter((e): e is [string, number] => typeof e[1] === 'number' && Number.isFinite(e[1]))
    ),
    errors: errors.map((e) =>
      isRecord(e) ? { source_id: text(e.source_id), error: text(e.error) } : { source_id: '', error: text(e) }
    ),
  };
}

export function parseImport(value: unknown): FindingImport {
  if (!isRecord(value) || typeof value.import_id !== 'string' || !value.import_id) throw new Error(BAD_RESPONSE);
  return {
    import_id: value.import_id,
    filename: text(value.filename) || value.import_id,
    project: text(value.project) || DEFAULT_PROJECT,
    format_id: text(value.format_id),
    tool: text(value.tool),
    status: importStatus(value.status),
    finding_count: count(value.finding_count),
    skipped_count: count(value.skipped_count),
    severity_counts: severityTotals(value.severity_counts),
    warnings: textList(value.warnings),
    ingestion: ingestion(value.ingestion),
    created_by: text(value.created_by),
    created_at: typeof value.created_at === 'number' && Number.isFinite(value.created_at) ? value.created_at : null,
  };
}

function parseFinding(value: Raw, key: string): ImportedFinding {
  return {
    finding_id: text(value.finding_id) || key,
    title: text(value.title) || '(untitled finding)',
    severity: severity(value.severity),
    target: text(value.target),
    target_kind: text(value.target_kind),
    rule_id: text(value.rule_id),
    description: text(value.description),
    remediation: text(value.remediation),
    cves: textList(value.cves),
    cwes: textList(value.cwes),
    cvss_score: typeof value.cvss_score === 'number' && Number.isFinite(value.cvss_score) ? value.cvss_score : null,
    location: text(value.location),
    evidence: text(value.evidence),
  };
}

/** A response without an `items` array is an error, never an empty list. */
function rawItems(value: unknown): unknown[] {
  if (!isRecord(value) || !Array.isArray(value.items)) throw new Error(BAD_RESPONSE);
  return value.items;
}

function pageTotal(value: unknown, fallback: number): number {
  const total = isRecord(value) ? value.total : undefined;
  return typeof total === 'number' && Number.isFinite(total) && total >= 0 ? total : fallback;
}

export function parseImportPage(value: unknown, offset = 0): ImportPage<FindingImport> {
  const raw = rawItems(value);
  const items = raw.filter((r) => isRecord(r) && typeof r.import_id === 'string' && r.import_id).map(parseImport);
  if (raw.length > 0 && items.length === 0) throw new Error(BAD_RESPONSE);
  return { items, total: pageTotal(value, offset + raw.length) };
}

export function parseFindingPage(value: unknown, offset = 0): ImportPage<ImportedFinding> {
  const raw = rawItems(value);
  const items = raw.filter(isRecord).map((r, i) => parseFinding(r, `row-${offset + i}`));
  if (raw.length > 0 && items.length === 0) throw new Error(BAD_RESPONSE);
  return { items, total: pageTotal(value, offset + raw.length) };
}

export function parseFormats(value: unknown): ImportFormat[] {
  return rawItems(value)
    .filter(isRecord)
    .filter((r) => typeof r.format_id === 'string' && r.format_id && r.format_id !== 'auto')
    .map((r) => ({
      format_id: r.format_id as string,
      label: text(r.label) || (r.format_id as string),
      extensions: textList(r.extensions).map((e) => (e.startsWith('.') ? e : `.${e}`)),
    }));
}

/** Ingestion runs in the background; the import is polled while this is true. */
export function isIngesting(record: FindingImport | null | undefined): boolean {
  return record?.ingestion?.status === 'running';
}

/* ------------------------------------------------------------------ */
/* errors                                                              */
/* ------------------------------------------------------------------ */

/** The shared client rejects with `{ message }` (the server's `detail`), not an Error instance. */
export function importErrorMessage(error: unknown, fallback: string): string {
  const message = isRecord(error) || error instanceof Error ? (error as { message?: unknown }).message : undefined;
  if (typeof message !== 'string' || !message) return fallback;
  // A proxy can reject an oversized body without a `detail`.
  if (/status code 413/i.test(message)) return 'The file is too large. The limit is 50 MB.';
  return message;
}

export function isImportNotFound(error: unknown): boolean {
  return /not found|status code 404/i.test(importErrorMessage(error, ''));
}

/* ------------------------------------------------------------------ */
/* calls                                                               */
/* ------------------------------------------------------------------ */

const ws = (workspaceId: string, params: Record<string, unknown> = {}) => ({
  params: { ...params, workspace_id: workspaceId },
});

const path = (importId: string) => `${BASE}/${encodeURIComponent(importId)}`;

export const findingImportsApi = {
  async formats(workspaceId: string): Promise<ImportFormat[]> {
    return parseFormats(await apiClient.get<unknown>(`${BASE}/formats`, ws(workspaceId)));
  },

  async upload(
    workspaceId: string,
    file: File,
    options: { format: string; project: string },
    onProgress?: (progress: number) => void
  ): Promise<FindingImport> {
    const url = `${BASE}?workspace_id=${encodeURIComponent(workspaceId)}`;
    const fields = { format: options.format, project: options.project.trim() || DEFAULT_PROJECT };
    return parseImport(await apiClient.upload<unknown>(url, file, onProgress, 10 * 60 * 1000, fields));
  },

  async list(workspaceId: string, page: { limit: number; offset: number }): Promise<ImportPage<FindingImport>> {
    return parseImportPage(await apiClient.get<unknown>(BASE, ws(workspaceId, page)), page.offset);
  },

  async get(workspaceId: string, importId: string): Promise<FindingImport> {
    return parseImport(await apiClient.get<unknown>(path(importId), ws(workspaceId)));
  },

  async findings(
    workspaceId: string,
    importId: string,
    query: { limit: number; offset: number; severity?: ImportSeverity }
  ): Promise<ImportPage<ImportedFinding>> {
    return parseFindingPage(
      await apiClient.get<unknown>(`${path(importId)}/findings`, ws(workspaceId, query)),
      query.offset
    );
  },

  async remove(workspaceId: string, importId: string): Promise<void> {
    await apiClient.delete(path(importId), ws(workspaceId));
  },

  /** Starts (or retries) the background feed into the Intelligence Core. 409 while one is running. */
  async ingest(workspaceId: string, importId: string): Promise<FindingImport> {
    return parseImport(
      await apiClient.post<unknown>(`${path(importId)}/ingest`, {}, { ...ws(workspaceId), timeout: 5 * 60 * 1000 })
    );
  },
};
