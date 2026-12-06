import { describe, expect, it } from 'vitest';
import { sarifProblem, summarizeSarif } from './sarif';

describe('sarif parsing', () => {
  it('rejects documents the server would refuse or crash on', () => {
    expect(sarifProblem({})).toMatch(/runs/);
    expect(sarifProblem({ runs: ['x'] })).toMatch(/object/);
    expect(sarifProblem({ runs: [] })).toBeNull();
  });

  it('summarises results and tolerates missing fields', () => {
    const summary = summarizeSarif({
      runs: [
        {
          tool: { driver: { name: 'semgrep' } },
          results: [
            {
              ruleId: 'r1',
              level: 'error',
              message: { text: 'bad' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'a.py' }, region: { startLine: 3 } } }],
            },
            {},
          ],
        },
      ],
    });
    expect(summary.tools).toEqual(['semgrep']);
    expect(summary.total).toBe(2);
    expect(summary.rows[0].location).toBe('a.py:3');
    expect(summary.rows[1]).toMatchObject({ ruleId: '-', level: 'unspecified', location: '-' });
  });

  it('counts beyond the row limit', () => {
    const summary = summarizeSarif({ runs: [{ results: [{}, {}, {}] }] }, 1);
    expect(summary.total).toBe(3);
    expect(summary.rows).toHaveLength(1);
  });
});
