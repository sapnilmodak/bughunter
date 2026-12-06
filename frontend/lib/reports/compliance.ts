import type { ComplianceMapping } from '@/lib/api/reports';

interface MappableFinding {
  vulnerability: string;
  severity: string;
  description?: string | null;
  evidence?: unknown;
}

/** The mapper reads id, title/description, category (or evidence.category) and severity. */
export function complianceInput(finding: MappableFinding, id: string): Record<string, unknown> {
  const evidence = finding.evidence && typeof finding.evidence === 'object' ? (finding.evidence as Record<string, unknown>) : {};
  const own = (finding as unknown as Record<string, unknown>).category ?? evidence.category;
  return {
    id,
    title: finding.description ? `${finding.vulnerability}: ${finding.description}` : finding.vulnerability,
    category: own || finding.vulnerability,
    severity: finding.severity,
  };
}

/** CSV cell, neutralising spreadsheet formulas in scanner-supplied text. */
function cell(value: unknown): string {
  let text = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

export function mappingCsv(mapping: ComplianceMapping): string {
  const lines = ['finding_id,title,pack,control_id,control_title'];
  for (const f of mapping.findings_mapped) {
    if (!f.controls.length) lines.push([f.finding_id, f.title, '', '', ''].map(cell).join(','));
    for (const c of f.controls) lines.push([f.finding_id, f.title, c.pack_id, c.control_id, c.control_title].map(cell).join(','));
  }
  return lines.join('\n');
}
