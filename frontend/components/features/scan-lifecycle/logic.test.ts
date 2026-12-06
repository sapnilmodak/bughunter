import { describe, expect, it } from 'vitest';
import { canDeleteScans, isLiveStatus, progressPercent, serverMessage } from './logic';

describe('scan lifecycle logic', () => {
  it('treats only in-flight statuses as live', () => {
    expect(isLiveStatus('running')).toBe(true);
    expect(isLiveStatus('Pending')).toBe(true);
    expect(isLiveStatus('completed')).toBe(false);
    expect(isLiveStatus('failed')).toBe(false);
    expect(isLiveStatus(undefined)).toBe(false);
  });

  it('allows delete for admin and operator only', () => {
    expect(canDeleteScans('admin')).toBe(true);
    expect(canDeleteScans('operator')).toBe(true);
    expect(canDeleteScans('auditor')).toBe(false);
    expect(canDeleteScans('viewer')).toBe(false);
    expect(canDeleteScans(undefined)).toBe(false);
  });

  it('never invents a percentage', () => {
    expect(progressPercent(undefined)).toBeNull();
    expect(progressPercent({})).toBeNull();
    expect(progressPercent({ percentage: '40' })).toBeNull();
    expect(progressPercent({ percentage: 40.4 })).toBe(40);
    expect(progressPercent({ percentage: 180 })).toBe(100);
  });

  it('prefers the server message', () => {
    expect(serverMessage({ message: 'Scan not found' }, 'x')).toBe('Scan not found');
    expect(serverMessage(null, 'x')).toBe('x');
  });
});
