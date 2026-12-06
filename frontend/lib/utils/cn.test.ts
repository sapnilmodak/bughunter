import { describe, expect, it } from 'vitest';
import { cn } from '@/lib/utils/cn';

describe('cn', () => {
  it('merges class names and resolves tailwind conflicts', () => {
    expect(cn('px-2', 'px-4', 'text-sm')).toBe('px-4 text-sm');
  });

  it('ignores falsy values', () => {
    expect(cn('btn', false && 'hidden', null, undefined, 'active')).toBe('btn active');
  });
});
