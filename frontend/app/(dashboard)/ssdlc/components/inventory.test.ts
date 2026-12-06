import { describe, expect, it } from 'vitest';
import { addSuggestions, emptyRow, inventoryProblems, isSha256, toRows } from './inventory';

describe('AI/ML inventory form', () => {
  it('requires a row and a framework name', () => {
    expect(inventoryProblems([])).toHaveLength(1);
    expect(inventoryProblems([emptyRow()])[0]).toMatch(/framework/);
  });

  it('rejects a 64 character value that is not a hash', () => {
    expect(isSha256('z'.repeat(64))).toBe(false);
    expect(inventoryProblems([{ ...emptyRow(), framework: 'ONNX', artifact_sha256: 'z'.repeat(64) }])).toHaveLength(1);
    expect(inventoryProblems([{ ...emptyRow(), framework: 'ONNX', artifact_sha256: 'a'.repeat(64) }])).toEqual([]);
  });

  it('adds detected frameworks without touching rows that hold a hash', () => {
    const stored = toRows([{ framework: 'PyTorch', artifact_sha256: 'a'.repeat(64) }]);
    const merged = addSuggestions(stored, [{ framework: 'pytorch' }, { framework: 'ONNX' }]);
    expect(merged.map((r) => r.framework)).toEqual(['PyTorch', 'ONNX']);
    expect(merged[0].artifact_sha256).toBe('a'.repeat(64));
    expect(addSuggestions([{ ...emptyRow() } as (typeof stored)[number]], [{ framework: 'ONNX' }])).toHaveLength(1);
  });

  it('prefills stored items without dropping extra keys', () => {
    const [row] = toRows([{ name: 'Keras', license: 'MIT' }]);
    expect(row.framework).toBe('Keras');
    expect(row.license).toBe('MIT');
    expect(row.drift_monitoring).toBe(false);
  });
});
