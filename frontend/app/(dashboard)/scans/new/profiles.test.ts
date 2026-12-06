import { describe, expect, it } from 'vitest';
import { PROFILE_NAMES, isProfileOffered, profileAuthProblem, profileLimits } from './profiles';

const profile = (name: string) => ({ name, description: '', active_testing: true, authenticated: false, deep: false });

describe('scan profiles', () => {
  it('only uncaps the deep profiles', () => {
    expect(PROFILE_NAMES.filter((n) => profileLimits(n).max_endpoints === null)).toEqual(['deep', 'owasp-full']);
    expect(profileLimits('active-safe')).toEqual({ max_endpoints: 60, max_parameters: 10, max_yaml_tests: 50 });
  });

  it('mirrors the server auth rules', () => {
    expect(profileAuthProblem('passive', false, true)).toMatch(/passive/);
    expect(profileAuthProblem('passive', false, false)).toBeNull();
    expect(profileAuthProblem('authenticated', false, true)).toMatch(/needs a login/);
    expect(profileAuthProblem('authenticated', true, true)).toBeNull();
    expect(profileAuthProblem('quick', false, false)).toBeNull();
  });

  it('only hides a card when the server answered without it', () => {
    expect(isProfileOffered('deep', undefined)).toBe(true);
    expect(isProfileOffered('deep', [profile('quick')])).toBe(false);
    expect(isProfileOffered('quick', [profile('quick')])).toBe(true);
  });
});
