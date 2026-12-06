import { describe, expect, it } from 'vitest';
import { blockedTarget, targetToAuthorize } from './authorize';

describe('authorizing a blocked target', () => {
  it('adds the host, never a wider pattern', () => {
    expect(targetToAuthorize('https://App.Example.com:8443/a?b=1')).toBe('app.example.com');
    expect(targetToAuthorize(' example.com ')).toBe('example.com');
    expect(targetToAuthorize('10.0.1.0/24')).toBe('10.0.1.0/24');
  });

  it('finds the target in the server refusals only', () => {
    expect(blockedTarget('https://a.test is not an authorized target. Add it to authorized targets first.')).toBe('https://a.test');
    expect(blockedTarget('10.0.0.0/30 is not fully contained in an authorized IP/CIDR range.')).toBe('10.0.0.0/30');
    expect(blockedTarget('Target a.test is not in Authorized Targets. An administrator must add it first.')).toBe('a.test');
    expect(blockedTarget('Recon: Domain is required')).toBeNull();
  });
});
