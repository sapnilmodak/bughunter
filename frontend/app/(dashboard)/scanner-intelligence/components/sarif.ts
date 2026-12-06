/** Read-only parsing of an uploaded SARIF document. Every value is untrusted text. */

export interface SarifRow {
  tool: string;
  ruleId: string;
  level: string;
  message: string;
  location: string;
}

export interface SarifSummary {
  tools: string[];
  total: number;
  rows: SarifRow[];
}

type Obj = Record<string, unknown>;

const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {});
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const text = (v: unknown): string => (typeof v === 'string' || typeof v === 'number' ? String(v) : '');

/** Returns an error message, or null when the server can accept the document. */
export function sarifProblem(doc: unknown): string | null {
  const runs = obj(doc).runs;
  if (!Array.isArray(runs)) return 'Not a SARIF document: a top-level "runs" array is required.';
  if (runs.some((r) => !r || typeof r !== 'object' || Array.isArray(r))) return 'Every entry in "runs" must be an object.';
  return null;
}

export function summarizeSarif(doc: unknown, limit = 200): SarifSummary {
  const tools: string[] = [];
  const rows: SarifRow[] = [];
  let total = 0;
  for (const raw of list(obj(doc).runs)) {
    const run = obj(raw);
    const tool = text(obj(obj(run.tool).driver).name) || 'external-sarif';
    if (!tools.includes(tool)) tools.push(tool);
    for (const item of list(run.results)) {
      total += 1;
      if (rows.length >= limit) continue;
      const result = obj(item);
      const physical = obj(obj(list(result.locations)[0]).physicalLocation);
      const uri = text(obj(physical.artifactLocation).uri);
      const line = text(obj(physical.region).startLine);
      rows.push({
        tool,
        ruleId: text(result.ruleId) || '-',
        level: text(result.level) || 'unspecified',
        message: text(obj(result.message).text),
        location: uri ? (line ? `${uri}:${line}` : uri) : '-',
      });
    }
  }
  return { tools, total, rows };
}
