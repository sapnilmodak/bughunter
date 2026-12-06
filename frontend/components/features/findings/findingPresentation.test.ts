import { describe, expect, it } from 'vitest';
import { describeFinding, humanizeVulnerability, isIncompleteCheck, splitEvidence } from './findingPresentation';

describe('finding presentation', () => {
  it('turns scanner type ids into titles and keeps sentences', () => {
    expect(humanizeVulnerability('security_misconfiguration')).toBe('Security misconfiguration');
    expect(humanizeVulnerability('sql_injection')).toBe('SQL injection');
    expect(humanizeVulnerability('HSTS is missing')).toBe('HSTS is missing');
  });

  it('replaces the generic PoC sentence with the observed headers', () => {
    const text = describeFinding(
      { vulnerability: 'security_misconfiguration', endpoint: 'http://t/login', description: 'SECURITY_MISCONFIGURATION vulnerability detected in http://t/login at the endpoint level (no specific parameter)' },
      { missing_headers: ['Content-Security-Policy', 'Referrer-Policy'] },
    );
    expect(text).toBe('The response from http://t/login does not set these 2 security headers: Content-Security-Policy, Referrer-Policy.');
  });

  it('keeps a real description', () => {
    expect(describeFinding({ vulnerability: 'x', description: 'The id parameter is concatenated.' }, {})).toBe('The id parameter is concatenated.');
  });

  it('explains a finding whose description only repeats its title', () => {
    const text = describeFinding({ vulnerability: 'HSTS is missing', description: 'HSTS is missing', endpoint: 'http://t' }, { header: 'strict-transport-security' });
    expect(text).toBe('The response from http://t does not set this security header: strict-transport-security.');
  });

  it('flags checks that errored, but not ordinary findings', () => {
    expect(isIncompleteCheck('TLS connection failed', { error: 'refused' })).toBe(true);
    expect(isIncompleteCheck('HSTS is missing', { header: 'Strict-Transport-Security' })).toBe(false);
  });

  it('separates scanner internals from triage evidence', () => {
    const { main, internal } = splitEvidence({ issue: 'missing_security_headers', attack_proof: { a: 1 }, headers: { Server: 'x' } });
    expect(main.map(([k]) => k)).toEqual(['issue']);
    expect(Object.keys(internal)).toEqual(['attack_proof']);
  });
});
