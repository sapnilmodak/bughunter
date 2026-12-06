import { describe, expect, it } from 'vitest';
import { asArray } from '@/lib/utils/asArray';

describe('asArray', () => {
  it('returns arrays unchanged', () => {
    const rows = [{ id: 1 }];
    expect(asArray(rows)).toBe(rows);
  });

  it('unwraps an explicit key before the common wrapper keys', () => {
    expect(asArray({ users: [1], items: [2] }, 'users')).toEqual([1]);
  });

  it('unwraps common wrapper keys', () => {
    expect(asArray({ items: [1, 2] })).toEqual([1, 2]);
    expect(asArray({ data: ['a'] })).toEqual(['a']);
  });

  it('falls back to an empty array for anything else', () => {
    expect(asArray(undefined)).toEqual([]);
    expect(asArray(null)).toEqual([]);
    expect(asArray({ detail: 'boom' })).toEqual([]);
    expect(asArray('nope')).toEqual([]);
  });
});
