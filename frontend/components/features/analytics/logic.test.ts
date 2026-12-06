import { describe, expect, it } from 'vitest';
import { aggregateEdges, can, errorText, flowLayout, formatDuration, heatMatrix, rank, timelineByDay, unclassified, OTHER } from './logic';

describe('analytics logic', () => {
  it('reads the apiClient error shape', () => {
    expect(errorText({ message: 'Insufficient permissions' })).toBe('Insufficient permissions');
    expect(errorText(undefined, 'x')).toBe('x');
  });

  it('gates on permissions but leaves unknown permissions to the server', () => {
    expect(can(null, 'scans:update')).toBe(false);
    expect(can({ role: 'viewer', permissions: ['findings:read'] }, 'scans:update')).toBe(false);
    expect(can({ role: 'operator', permissions: ['scans:update'] }, 'scans:update')).toBe(true);
    expect(can({ role: 'admin', permissions: [] }, 'scans:delete')).toBe(true);
    expect(can({ role: 'operator', permissions: [] }, 'scans:delete')).toBe(true);
  });

  it('ranks counts', () => {
    expect(rank({ b: 1, a: 1, c: 5 }).map((r) => r.label)).toEqual(['c', 'a', 'b']);
    expect(rank(undefined)).toEqual([]);
  });

  it('builds a heat matrix with severity order and reports hidden cells', () => {
    const m = heatMatrix(
      [
        { x: 'xss', y: 'low', value: 9 },
        { x: 'sqli', y: 'critical', value: 2 },
        { x: 'ssrf', y: 'low', value: 1 },
      ],
      2,
    );
    expect(m.rows).toEqual(['critical', 'low']);
    expect(m.columns).toEqual(['xss', 'sqli']);
    expect(m.values).toEqual([[0, 2], [9, 0]]);
    expect(m.max).toBe(9);
    expect(m.hidden).toBe(1);
  });

  it('folds small flow nodes into Other without losing volume', () => {
    const flow = flowLayout(
      [
        { source: 'a', target: 'http://x:8080/1', value: 5 },
        { source: 'b', target: 'http://x:8080/2', value: 3 },
        { source: 'c', target: 'http://x:8080/3', value: 1 },
      ],
      1,
    );
    expect(flow.total).toBe(9);
    expect(flow.sources.map((s) => s.label)).toEqual(['a', OTHER]);
    expect(flow.targets[0].label).toBe('http://x:8080/1');
    expect(flow.links.reduce((s, l) => s + l.value, 0)).toBe(9);
  });

  it('aggregates duplicate network edges and tolerates null endpoints', () => {
    expect(
      aggregateEdges([
        { from: '/a', to: 'xss', value: 1 },
        { from: '/a', to: 'xss', value: 1 },
        { from: null, to: 'xss' },
      ]),
    ).toEqual([
      { source: '/a', target: 'xss', value: 2 },
      { source: 'unknown', target: 'xss', value: 1 },
    ]);
  });

  it('stacks timeline rows per day and keeps unclassified findings', () => {
    const days = timelineByDay([
      { date: '2026-01-02T10:00:00', vulnerabilities: 3, high: 1 },
      { date: '2026-01-02T12:00:00', vulnerabilities: 1, critical: 1 },
      { date: '2026-01-01T00:00:00', vulnerabilities: 0 },
    ]);
    expect(days.map((d) => d.day)).toEqual(['2026-01-01', '2026-01-02']);
    expect(days[1].total).toBe(4);
    expect(days[1].parts).toMatchObject({ critical: 1, high: 1, other: 2 });
  });

  it('counts unclassified statuses and formats durations', () => {
    expect(unclassified(10, { open: 6, fixed: 1 })).toBe(3);
    expect(formatDuration(5)).toBe('5.0s');
    expect(formatDuration(125)).toBe('2m 5s');
    expect(formatDuration(7260)).toBe('2h 1m');
  });
});
