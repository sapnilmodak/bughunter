import type { ScanProfile } from '@/lib/api/scans';

/** Mirrors SCAN_PROFILES in siorf/controller/scan_profiles.py. */
export const PROFILE_NAMES = [
  'passive',
  'active-safe',
  'quick',
  'balanced',
  'authenticated',
  'comprehensive',
  'deep',
  'owasp-full',
] as const;

export type ProfileName = (typeof PROFILE_NAMES)[number];

/** Endpoint / parameter / YAML caps sent with a scan; null means uncapped. */
export function profileLimits(profile: ProfileName) {
  const limits: Record<ProfileName, [number, number, number] | null> = {
    passive: [60, 10, 50],
    'active-safe': [60, 10, 50],
    quick: [25, 5, 50],
    balanced: [60, 10, 150],
    authenticated: [60, 10, 150],
    comprehensive: [500, 50, 1300],
    deep: null,
    'owasp-full': null,
  };
  const [max_endpoints, max_parameters, max_yaml_tests] = limits[profile] ?? [null, null, null];
  return { max_endpoints, max_parameters, max_yaml_tests };
}

/** Why the server would refuse this profile with these auth settings, or null. */
export function profileAuthProblem(profile: ProfileName, hasLogin: boolean, hasAnyAuth: boolean): string | null {
  if (profile === 'passive' && hasAnyAuth) {
    return 'The passive profile sends no login requests. Turn off authentication and role headers, or pick another profile.';
  }
  if (profile === 'authenticated' && !hasLogin) {
    return 'The authenticated profile needs a login: enable automatic or browser login, or provide login steps.';
  }
  return null;
}

/** A card is unavailable only when the server answered and does not list it. */
export function isProfileOffered(name: string, profiles?: ScanProfile[]): boolean {
  return !profiles?.length || profiles.some((p) => p.name === name);
}
