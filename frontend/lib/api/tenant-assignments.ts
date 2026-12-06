import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export type AssignableType =
  | 'intake' | 'ssdlc' | 'discovery_job' | 'threat_model' | 'mobile_scan'
  | 'sast_scan' | 'sca_scan' | 'secrets_scan' | 'container_scan' | 'cspm_scan' | 'code_audit'
  | 'network_discovery' | 'platform_audit';

export interface RecordRef {
  type: AssignableType;
  id: string;
}

/** A record with no workspace that the signed-in user may assign to the selected one. */
export interface UnassignedRecord extends RecordRef {
  name: string;
  created_by: string | null;
  created_at: number | null;
  /** Records that move together with this one. */
  linked: RecordRef[];
}

export interface UnassignedList {
  workspace_id: string;
  bulk_allowed: boolean;
  total: number;
  records: UnassignedRecord[];
}

export const tenantAssignmentsApi = {
  async list(workspaceId: string): Promise<UnassignedList> {
    const res = await apiClient.get<UnassignedList>('/tenant-assignments', { params: { workspace_id: workspaceId } });
    return { ...res, records: asArray<UnassignedRecord>(res?.records).map((r) => ({ ...r, linked: asArray<RecordRef>(r.linked) })) };
  },

  async assign(workspaceId: string, records: RecordRef[]): Promise<{ workspace_id: string; assigned: RecordRef[] }> {
    return apiClient.post(
      '/tenant-assignments',
      { records: records.map(({ type, id }) => ({ type, id })) },
      { params: { workspace_id: workspaceId } },
    );
  },
};
