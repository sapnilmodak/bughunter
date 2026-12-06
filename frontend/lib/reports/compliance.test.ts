import { describe, expect, it } from 'vitest';
import { complianceInput, mappingCsv } from './compliance';

describe('compliance mapping helpers', () => {
  it('prefers the evidence category over the vulnerability type', () => {
    const base = { vulnerability: 'xss', severity: 'high' };
    expect(complianceInput(base, 's_0').category).toBe('xss');
    expect(complianceInput({ ...base, evidence: { category: 'injection' } }, 's_0').category).toBe('injection');
  });

  it('neutralises spreadsheet formulas in the export', () => {
    const csv = mappingCsv({ findings_mapped: [{ finding_id: 's_0', title: '=HYPERLINK("x")', controls: [] }], control_hit_counts: {} });
    expect(csv.split('\n')[1]).toContain(`"'=HYPERLINK(""x"")"`);
  });
});
