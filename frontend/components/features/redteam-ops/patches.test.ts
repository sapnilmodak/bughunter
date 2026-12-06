import { describe, expect, it } from 'vitest';
import type { Controller, Endpoint } from '@/lib/api/redteam-ops';
import { controllerPatch, endpointPatch, toLocalInput, ttlOptions } from './patches';

const c = { row_version: 3, controller_name: 'c1', version: null, endpoint_reference: null, certificate_reference: 'ref', config: { a: 1 } } as unknown as Controller;
const cf = { controller_name: 'c1', version: '', endpoint_reference: '', certificate_reference: 'ref', config: '{ "a": 1 }' };
const e = { row_version: 7, allowed_networks: ['10.0.0.0/24'], enrollment_policy: {}, connection_limit: 100, certificate_reference: null, expires_at: 1_900_000_030 } as unknown as Endpoint;
const ef = { allowed_networks: '10.0.0.0/24', enrollment_policy: '{}', connection_limit: '100', certificate_reference: '', expires_at: toLocalInput(1_900_000_030) };

describe('controllerPatch', () => {
  it('sends nothing when nothing changed', () => expect(controllerPatch(c, cf)).toEqual({ body: null, error: '' }));
  it('sends only the changed fields with the version read, clearing with null', () =>
    expect(controllerPatch(c, { ...cf, certificate_reference: '', version: '2' }).body).toEqual({ version: '2', certificate_reference: null, expected_version: 3 }));
  it('rejects a non-object configuration', () => expect(controllerPatch(c, { ...cf, config: '[]' }).error).toMatch(/JSON object/));
});

describe('ttlOptions', () => {
  it('does not offer more than the endpoint policy allows', () => expect(ttlOptions(3600).map(([s]) => s)).toEqual([900, 3600]));
  it('offers 24 hours only when the policy allows it', () => expect(ttlOptions(86400).map(([s]) => s)).toEqual([900, 3600, 86400]));
  it('offers the maximum itself when it is below every preset', () => expect(ttlOptions(600).map(([s]) => s)).toEqual([600]));
});

describe('endpointPatch', () => {
  it('does not resend an unchanged expiry that the input rounded to a minute', () => expect(endpointPatch(e, ef)).toEqual({ body: null, error: '' }));
  it('clears the expiry and the networks explicitly', () =>
    expect(endpointPatch(e, { ...ef, expires_at: '', allowed_networks: '' }).body).toEqual({ allowed_networks: [], expires_at: null, expected_version: 7 }));
  it('bounds the connection limit', () => expect(endpointPatch(e, { ...ef, connection_limit: '0' }).error).toMatch(/1 to 10000/));
});
