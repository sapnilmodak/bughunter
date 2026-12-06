import { describe, expect, it } from 'vitest';
import { isTechniqueId, queryableVersions, safeUrl } from './logic';

describe('attack browser logic', () => {
  it('only links http(s) URLs', () => {
    expect(safeUrl('https://attack.mitre.org/techniques/T1059')).toBe('https://attack.mitre.org/techniques/T1059');
    expect(safeUrl('javascript:alert(1)')).toBeNull();
    expect(safeUrl('data:text/html,x')).toBeNull();
    expect(safeUrl(null)).toBeNull();
  });

  it('tells technique ids from entity ids', () => {
    expect(isTechniqueId('T1059')).toBe(true);
    expect(isTechniqueId('T1059.001')).toBe(true);
    expect(isTechniqueId('G0007')).toBe(false);
  });

  it('lists only queryable versions of one domain, newest first numerically', () => {
    const rows = [
      { domain: 'enterprise-attack', version: '9.0', status: 'superseded' },
      { domain: 'enterprise-attack', version: '17.1', status: 'active' },
      { domain: 'enterprise-attack', version: '17.1', status: 'superseded' },
      { domain: 'enterprise-attack', version: '18.0', status: 'failed' },
      { domain: 'ics-attack', version: '16.0', status: 'active' },
    ];
    expect(queryableVersions(rows, 'enterprise-attack')).toEqual([{ version: '17.1', active: true }, { version: '9.0', active: false }]);
  });
});
