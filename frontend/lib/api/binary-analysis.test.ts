import { describe, expect, it, vi } from 'vitest';

const getMock = vi.fn();
vi.mock('./client', () => ({
  apiClient: {
    get: (...args: unknown[]) => getMock(...args),
  },
}));

import { binaryAnalysisApi } from '@/lib/api/binary-analysis';

describe('binaryAnalysisApi.getExecutionTrace', () => {
  it('normalizes a well-formed response', async () => {
    getMock.mockResolvedValueOnce({ analysis_id: 'a1', trace: [{ address: 1 }], count: 1 });
    const result = await binaryAnalysisApi.getExecutionTrace('a1');
    expect(result).toEqual({ analysis_id: 'a1', trace: [{ address: 1 }], count: 1 });
  });

  it('falls back to an empty trace when the server omits or malforms it', async () => {
    getMock.mockResolvedValueOnce({ analysis_id: 'a1', trace: null });
    const result = await binaryAnalysisApi.getExecutionTrace('a1');
    expect(result.trace).toEqual([]);
    expect(result.count).toBe(0);
  });

  it('falls back to the requested id when the server omits analysis_id', async () => {
    getMock.mockResolvedValueOnce({ trace: [] });
    const result = await binaryAnalysisApi.getExecutionTrace('fallback-id');
    expect(result.analysis_id).toBe('fallback-id');
  });
});

describe('binaryAnalysisApi.getMemoryMap', () => {
  it('normalizes regions and mapped_regions from a well-formed response', async () => {
    getMock.mockResolvedValueOnce({
      analysis_id: 'a1',
      memory: { regions: [{ address: 0, size: 10 }], mapped_regions: 1 },
      applicable: true,
      message: null,
    });
    const result = await binaryAnalysisApi.getMemoryMap('a1');
    expect(result.memory.regions).toHaveLength(1);
    expect(result.memory.mapped_regions).toBe(1);
    expect(result.applicable).toBe(true);
  });

  it('defaults applicable to true and regions to [] when the server shape is malformed', async () => {
    getMock.mockResolvedValueOnce({ analysis_id: 'a1', memory: {} });
    const result = await binaryAnalysisApi.getMemoryMap('a1');
    expect(result.memory.regions).toEqual([]);
    expect(result.memory.mapped_regions).toBe(0);
    expect(result.applicable).toBe(true);
    expect(result.message).toBeNull();
  });

  it('propagates applicable:false and the server message unchanged', async () => {
    getMock.mockResolvedValueOnce({
      analysis_id: 'a1',
      memory: { regions: [], mapped_regions: 0 },
      applicable: false,
      message: 'Memory map is not applicable for this artifact.',
    });
    const result = await binaryAnalysisApi.getMemoryMap('a1');
    expect(result.applicable).toBe(false);
    expect(result.message).toBe('Memory map is not applicable for this artifact.');
  });
});
