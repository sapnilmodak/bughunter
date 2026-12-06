import { describe, expect, it } from 'vitest';
import {
  buildFilterCriteria,
  parseFindingId,
  permissionGate,
  reconnectDelay,
  runSequentially,
  toFindingPage,
} from './workflow';

describe('findings workflow helpers', () => {
  it('splits a finding id at the last underscore', () => {
    expect(parseFindingId('scan_2026_x_12')).toEqual({ scanId: 'scan_2026_x', index: 12 });
    expect(parseFindingId('scan-12')).toBeNull();
    expect(parseFindingId('_3')).toBeNull();
  });

  it('pages the bare array without inventing a total', () => {
    expect(toFindingPage([1, 2], 2, 4)).toMatchObject({ total: 6, has_more: true });
    expect(toFindingPage([1], 2, 0)).toMatchObject({ total: 1, has_more: false });
    expect(() => toFindingPage({ error: 'x' }, 2, 0)).toThrow();
  });

  it('builds saved filter criteria and rejects bad confidence', () => {
    expect(buildFilterCriteria({ severity: ['high', 'low'], owner: ' a ', status: [], confidenceMin: '80' })).toEqual({
      severity: 'high,low',
      owner: 'a',
      confidence_min: 0.8,
    });
    expect(() => buildFilterCriteria({ confidenceMin: '120' })).toThrow();
  });

  it('disables only when permissions are known and missing', () => {
    expect(permissionGate({ permissions: [] }, 'findings:update')).toBeNull();
    expect(permissionGate({ permissions: ['system:admin'] }, 'findings:delete')).toBeNull();
    expect(permissionGate({ permissions: ['findings:read'] }, 'findings:update')).toMatch('findings:update');
  });

  it('reports per-item failures in a batch', async () => {
    const out = await runSequentially(['a', 'b'], async (id) => {
      if (id === 'b') throw { message: 'Finding not found' };
    });
    expect(out).toEqual({ ok: ['a'], failed: [{ id: 'b', message: 'Finding not found' }] });
  });

  it('caps reconnect backoff', () => {
    expect([0, 1, 10].map(reconnectDelay)).toEqual([1000, 2000, 30000]);
  });

});
