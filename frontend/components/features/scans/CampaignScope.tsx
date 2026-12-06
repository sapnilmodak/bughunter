'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { campaignsApi } from '@/lib/api/campaigns';
import { WorkspaceSelect, errMsg, useWorkspace } from '@/components/features/campaigns/common';

/**
 * Optional campaign authorization for a target-facing run. `selection` is null
 * until a campaign is picked; send its workspaceId as X-Workspace-Id and its
 * campaignId with the request.
 */
export function useCampaignScope() {
  const workspace = useWorkspace();
  const [picked, setPicked] = useState({ ws: '', id: '' });
  const campaigns = useQuery({
    queryKey: ['scan-campaigns', workspace.ws],
    queryFn: () => campaignsApi.list(workspace.ws, 'active'),
    enabled: !!workspace.ws,
    retry: false,
  });
  // A campaign picked in another workspace no longer applies.
  const campaignId = picked.ws === workspace.ws ? picked.id : '';
  return {
    workspace,
    campaigns,
    campaignId,
    setCampaignId: (id: string) => setPicked({ ws: workspace.ws, id }),
    selection: campaignId ? { workspaceId: workspace.ws, campaignId } : null,
  };
}

export function CampaignScope({ scope }: { scope: ReturnType<typeof useCampaignScope> }) {
  const { workspace, campaigns, campaignId, setCampaignId } = scope;
  if (workspace.error) {
    return <p className="text-xs text-text-secondary">Campaigns unavailable: {errMsg(workspace.error)}</p>;
  }
  if (!workspace.list.length) {
    return (
      <p className="text-xs text-text-secondary">
        {workspace.isLoading ? 'Loading workspaces...' : 'No workspace available, so no campaign can be selected.'}
      </p>
    );
  }
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-3">
        <WorkspaceSelect ws={workspace.ws} setWs={workspace.setWs} list={workspace.list} />
        <label className="flex items-center gap-2 text-xs text-text-secondary">
          Campaign
          <select
            aria-label="Campaign"
            value={campaignId}
            onChange={(e) => setCampaignId(e.target.value)}
            className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
          >
            <option value="">No campaign</option>
            {campaigns.data?.items.map((c) => (
              <option key={c.campaign_id} value={c.campaign_id}>
                {c.name}
              </option>
            ))}
          </select>
        </label>
      </div>
      <p className="text-xs text-text-secondary">
        {campaigns.error
          ? `Could not load campaigns: ${errMsg(campaigns.error)}`
          : 'Required when this server enforces campaigns. Only active campaigns are listed.'}
      </p>
    </div>
  );
}
