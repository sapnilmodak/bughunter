import { describe, expect, it } from 'vitest';
import { clsx } from 'clsx';

describe('frontend unit smoke', () => {
  it('merges class names via clsx', () => {
    expect(clsx('a', false && 'b', 'c')).toBe('a c');
  });

  it('resolves API base URL shape', () => {
    const base = (process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000').replace(/\/$/, '');
    expect(base.endsWith('/')).toBe(false);
    expect(`${base}/api/v1/auth/oidc/login`).toContain('/api/v1/auth/oidc/login');
  });
});
