import { describe, expect, it } from 'vitest';
import { draftFrom, sameDraft, shouldApply, storedToLocal } from './preferences';

const local = { theme: 'light' as const, itemsPerPage: 30, compactMode: true, sidebarCollapsed: false };

describe('ui preferences', () => {
  it('applies only valid stored fields', () => {
    expect(storedToLocal({ theme: 'neon', items_per_page: 5000, compact_mode: false })).toEqual({ itemsPerPage: 100, compactMode: false });
    expect(storedToLocal({})).toEqual({});
  });

  it('never applies server defaults over local choices', () => {
    const defaults = { user_id: 'u', saved: false, updated_at: 5, preferences: { theme: 'dark', items_per_page: 50, compact_mode: false } };
    expect(shouldApply(defaults, null)).toBe(false);
    expect(draftFrom(defaults, local)).toMatchObject({ items_per_page: 30, compact_mode: true });
  });

  it('applies a stored record once per change', () => {
    const stored = { user_id: 'u', saved: true, updated_at: 5, preferences: { compact_mode: false } };
    expect(shouldApply(stored, null)).toBe(true);
    expect(shouldApply(stored, '5')).toBe(false);
    expect(shouldApply({ ...stored, updated_at: 6 }, '5')).toBe(true);
    expect(draftFrom(stored, local).compact_mode).toBe(false);
  });

  it('compares drafts', () => {
    const a = draftFrom(undefined, local);
    expect(sameDraft(a, { ...a })).toBe(true);
    expect(sameDraft(a, { ...a, timezone: 'Asia/Kolkata' })).toBe(false);
  });
});
