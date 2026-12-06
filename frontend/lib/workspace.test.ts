import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getSelectedWorkspace, selectWorkspace, setPlanEnforcement, workspaceHeaderFor, workspaceQuery } from './workspace';

function memoryStorage() {
  const values = new Map<string, string>();
  return {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => void values.set(key, value),
  };
}

describe('selected workspace', () => {
  beforeEach(() => {
    vi.stubGlobal('window', {
      sessionStorage: memoryStorage(),
      localStorage: memoryStorage(),
      dispatchEvent: () => true,
    });
    selectWorkspace('ws-1');
    setPlanEnforcement(true);
  });

  afterEach(() => {
    setPlanEnforcement(false);
    vi.unstubAllGlobals();
  });

  it('is remembered and sent with write requests', () => {
    expect(getSelectedWorkspace()).toBe('ws-1');
    for (const method of ['post', 'PUT', 'patch']) {
      expect(workspaceHeaderFor({ method, url: '/scans', data: { target: 'x' } })).toBe('ws-1');
    }
    expect(workspaceQuery()).toBe('&workspace_id=ws-1');
  });

  it('is not added to reads or deletes', () => {
    expect(workspaceHeaderFor({ method: 'get', url: '/scans' })).toBeNull();
    expect(workspaceHeaderFor({ url: '/scans' })).toBeNull();
    expect(workspaceHeaderFor({ method: 'delete', url: '/scans/1' })).toBeNull();
  });

  it('never overrides a workspace the request already names', () => {
    expect(workspaceHeaderFor({ method: 'post', headers: { 'X-Workspace-Id': 'other' } })).toBeNull();
    expect(workspaceHeaderFor({ method: 'post', url: '/x?workspace_id=other' })).toBeNull();
    expect(workspaceHeaderFor({ method: 'post', params: { workspace_id: 'other' } })).toBeNull();
    expect(workspaceHeaderFor({ method: 'post', data: { workspace_id: 'other' } })).toBeNull();
    const form = new FormData();
    form.append('workspace_id', 'other');
    expect(workspaceHeaderFor({ method: 'post', data: form })).toBeNull();
  });

  it('changes nothing while plan limits are not enforced', () => {
    setPlanEnforcement(false);
    expect(workspaceHeaderFor({ method: 'post', url: '/scans' })).toBeNull();
    expect(workspaceQuery()).toBe('');
  });
});
