'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity as ActivityIcon } from 'lucide-react';
import { CodeBlock, EmptyBlock, RelTime, Tag, pretty } from '@/components/features/scans/TriageKit';
import { OffsetPager, QueryError } from '@/components/features/findings/workflow/shared';
import { activityApi } from '@/lib/api/activity';
import { Drawer } from '@/app/(dashboard)/_ops/ops';

const PAGE = 25;

export function UserActivityDrawer({ user, onClose }: { user: { id: string; name: string } | null; onClose: () => void }) {
  const [offset, setOffset] = useState(0);
  useEffect(() => setOffset(0), [user?.id]);
  const feed = useQuery({
    queryKey: ['activity', 'user', user?.id, offset],
    queryFn: () => activityApi.forUser(user!.id, PAGE, offset),
    enabled: Boolean(user),
    retry: false,
  });
  const rows = feed.data || [];
  return (
    <Drawer open={Boolean(user)} onClose={onClose} title={`Activity: ${user?.name || ''}`} sub={user?.id} width={620}>
      {feed.isError ? (
        <QueryError title="Unable to load this user's activity" error={feed.error} onRetry={() => void feed.refetch()} />
      ) : feed.isLoading ? (
        <span className="tz-skel" style={{ width: '70%' }} />
      ) : (
        <>
          {rows.length === 0 ? (
            <EmptyBlock icon={ActivityIcon} title={offset ? 'No older activity' : 'No recorded activity'} />
          ) : (
            <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 12 }}>
              {rows.map((a) => (
                <li key={a.activity_id}>
                  <div className="tz-group" style={{ flexWrap: 'wrap' }}>
                    <strong>{a.action}</strong>
                    <Tag>{a.type}</Tag>
                    {a.entity_type && <Tag>{a.entity_type}</Tag>}
                    <RelTime value={a.created_at} seconds />
                  </div>
                  {a.entity_id && <div className="tz-muted tz-mono" style={{ fontSize: 12 }}>{a.entity_id}</div>}
                  {a.metadata && Object.keys(a.metadata).length > 0 && (
                    <details>
                      <summary className="tz-muted" style={{ fontSize: 12, cursor: 'pointer' }}>Metadata</summary>
                      <CodeBlock code={pretty(a.metadata)} maxHeight={180} />
                    </details>
                  )}
                </li>
              ))}
            </ul>
          )}
          <OffsetPager offset={offset} limit={PAGE} count={rows.length} hasMore={rows.length >= PAGE} onChange={setOffset} />
        </>
      )}
    </Drawer>
  );
}
