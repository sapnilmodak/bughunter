import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Workspace {
  workspace_id: string;
  name: string;
  description?: string;
  purpose?: string | null;
  created_at: number;
}

export interface WorkspaceCreate {
  name: string;
  description?: string;
  purpose?: string | null;
}

// Mirrors siorf/api/routers/workspaces.py WORKSPACE_PURPOSES. Grouped for the dropdown;
// value is what's stored/sent, label is display text.
export const WORKSPACE_PURPOSE_GROUPS: { group: string; options: { value: string; label: string }[] }[] = [
  {
    group: 'Engagement',
    options: [
      { value: 'bug_bounty', label: 'Bug Bounty Program' },
      { value: 'client_pentest', label: 'Client Pentest Engagement' },
      { value: 'internal_review', label: 'Internal Security Review' },
      { value: 'red_team', label: 'Red/Purple Team Exercise' },
      { value: 'other', label: 'Other / General' },
    ],
  },
  {
    group: 'Intelligence',
    options: [
      { value: 'platform_intelligence', label: 'Platform Intelligence' },
      { value: 'intelligence_core', label: 'Intelligence Core' },
      { value: 'identity_intelligence', label: 'Identity Intelligence' },
      { value: 'attack_path_reasoning', label: 'Attack Path Reasoning' },
      { value: 'evidence_intelligence', label: 'Evidence Intelligence' },
      { value: 'malware_blast_radius', label: 'Malware Blast Radius' },
      { value: 'c2_operations', label: 'C2 Operations' },
      { value: 'agent_fleet', label: 'Agent Fleet' },
    ],
  },
  {
    group: 'Code Audit',
    options: [
      { value: 'code_audit', label: 'Code Audit' },
      { value: 'sast', label: 'SAST' },
      { value: 'secrets', label: 'Secrets Scanning' },
      { value: 'sca', label: 'SCA (Dependencies)' },
      { value: 'container_iac', label: 'Container / IaC' },
      { value: 'cspm', label: 'CSPM' },
      { value: 'mobile', label: 'Mobile' },
      { value: 'binary_analysis', label: 'Binary Analysis' },
    ],
  },
];

// How each module is actually started, verified against its own upload/new page and API call.
export const WORKSPACE_PURPOSE_HINTS: Record<string, string> = {
  bug_bounty: 'No single input here — set scope, then run whichever scanners fit as you go.',
  client_pentest: 'No single input here — set scope/campaign, then run whichever scanners fit as you go.',
  internal_review: 'No single input here — set scope, then run whichever scanners fit as you go.',
  red_team: 'Set up a campaign, then C2 Operations/Agent Fleet administration — agents enroll themselves via an issued token, nothing is uploaded here.',
  other: 'No fixed input — pick whichever module fits once the workspace exists.',
  platform_intelligence: 'Self-audit (no input), a public Git URL, a .zip of a project folder, or a server folder path.',
  intelligence_core: 'No direct input — ingests records already produced by other modules via its Data Sources panel.',
  identity_intelligence: 'Create a connector, then paste or upload a provider-export JSON document (import mode, not live collection).',
  attack_path_reasoning: 'No upload — pick an existing asset/identity id already in the graph and run reasoning from it.',
  evidence_intelligence: 'No input — it is an explorer over evidence already produced by other modules.',
  malware_blast_radius: 'No direct input — correlate an existing completed Binary Analysis with an asset, started from that analysis’ own page.',
  c2_operations: 'No file upload — administrative setup (controllers/endpoints); agents enroll themselves via issued tokens.',
  agent_fleet: 'No file upload — issue a one-time enrollment token; the agent installs itself and redeems it.',
  code_audit: 'Upload a .zip codebase or .xlsx workbook, or give a Git repo URL.',
  sast: 'Upload a .zip codebase, or give a Git repo URL.',
  secrets: 'Upload a .zip (include .git for history), or give a Git repo URL.',
  sca: 'Upload a dependency manifest file (requirements.txt, package.json, etc.) or a .zip of several — no Git URL option.',
  container_iac: 'Upload the matching file (Dockerfile, image tar, K8s manifest, Compose, config), or give a Git repo URL.',
  cspm: 'Upload the matching IaC file/.zip (Terraform, CloudFormation, Helm), or give a Git repo URL.',
  mobile: 'Upload an APK or IPA file — no Git/URL option.',
  binary_analysis: 'Upload a binary/executable or archive file — no Git/URL option.',
};

export function workspacePurposeHint(value?: string | null): string | null {
  if (!value) return null;
  return WORKSPACE_PURPOSE_HINTS[value] ?? null;
}

export function workspacePurposeLabel(value?: string | null): string | null {
  if (!value) return null;
  for (const g of WORKSPACE_PURPOSE_GROUPS) {
    const hit = g.options.find((o) => o.value === value);
    if (hit) return hit.label;
  }
  return value;
}

export interface WorkspaceInvite {
  user_id: string;
  role: string;
}

export interface WorkspaceMember {
  user_id: string;
  username: string;
  role: string;
  joined_at: number;
}

export interface SharedItem {
  item_id: string;
  item_type: string;
  item_reference: string;
  shared_by: string;
  shared_at: number;
  /** True when the caller may withdraw this share. */
  can_revoke?: boolean;
}

export const workspacesApi = {
  /**
   * List workspaces
   */
  async list(): Promise<{ workspaces: Workspace[]; count: number }> {
    return apiClient.get<{ workspaces: Workspace[]; count: number }>('/workspaces');
  },

  /**
   * Create workspace
   */
  async create(data: WorkspaceCreate): Promise<Workspace> {
    return apiClient.post<Workspace>('/workspaces', data);
  },

  /**
   * Delete a workspace. Only the workspace owner or a platform admin can do
   * this. Never deletes the underlying scan/finding data — only the
   * workspace, its membership and any Intelligence Core source ownership it
   * held (released so another workspace can ingest the same data).
   */
  async remove(workspaceId: string): Promise<{ status: string; workspace_id: string; message: string }> {
    return apiClient.delete(`/workspaces/${workspaceId}`);
  },

  /**
   * Get workspace members
   */
  async getMembers(workspaceId: string): Promise<WorkspaceMember[]> {
    return apiClient.get<unknown>(`/workspaces/${workspaceId}/members`).then((res) => asArray<WorkspaceMember>(res, 'members'));
  },

  /**
   * Invite user to workspace
   */
  async invite(workspaceId: string, data: WorkspaceInvite): Promise<void> {
    return apiClient.post(`/workspaces/${workspaceId}/invite`, data);
  },

  /**
   * Get shared items
   */
  async getSharedItems(workspaceId?: string): Promise<SharedItem[]> {
    return apiClient
      .get<unknown>('/workspaces/shared-items', { params: workspaceId ? { workspace_id: workspaceId } : {} })
      .then((res) => asArray<SharedItem>(res, 'items'));
  },

  /**
   * Share item
   */
  async shareItem(data: { item_type: string; item_reference: string; workspace_id?: string; shared_with_user_id?: string }): Promise<{ item_id: string; message: string }> {
    return apiClient.post('/workspaces/shared-items', data);
  },

  /** Withdraw a share. The server needs scans:update plus being the sharer, a workspace manager or a platform admin. */
  async unshareItem(itemId: string): Promise<{ item_id: string; message: string }> {
    return apiClient.delete(`/workspaces/shared-items/${encodeURIComponent(itemId)}`);
  },
};
