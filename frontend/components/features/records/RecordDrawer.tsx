'use client';

import { useQuery } from '@tanstack/react-query';
import { ReactNode } from 'react';
import { Btn, Drawer, ErrorBlock, LoadingBlock } from '@/components/admin/AdminKit';
import { errorText } from '@/lib/admin/areaLogic';

export interface RecordRow {
  label: string;
  value: ReactNode;
  mono?: boolean;
}

/** Read-only detail drawer: fetches one record fresh from the API and lists its fields as plain text. */
export function RecordDrawer<T>({
  id,
  queryKey,
  fetcher,
  title,
  rows,
  onClose,
  actions,
  children,
}: {
  id: string | number | null;
  queryKey: string;
  fetcher: () => Promise<T>;
  title: string;
  rows: (record: T) => RecordRow[];
  onClose: () => void;
  actions?: (record: T) => ReactNode;
  children?: (record: T) => ReactNode;
}) {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: [queryKey, 'record', id],
    queryFn: fetcher,
    enabled: id !== null,
    retry: false,
  });

  return (
    <Drawer
      open={id !== null}
      onClose={onClose}
      width={560}
      title={title}
      subtitle={id !== null ? String(id) : undefined}
      footer={
        <>
          {data && actions ? actions(data) : null}
          <Btn onClick={onClose}>Close</Btn>
        </>
      }
    >
      {isLoading ? (
        <LoadingBlock cells={0} rows={5} cols={2} />
      ) : isError ? (
        <ErrorBlock title="Could not load this record" error={errorText(error)} onRetry={() => refetch()} />
      ) : data ? (
        <div style={{ display: 'grid', gap: 16 }}>
          <dl className="tz-kv" style={{ gridTemplateColumns: '130px minmax(0, 1fr)' }}>
            {rows(data).map((row) => (
              <div key={row.label} style={{ display: 'contents' }}>
                <dt>{row.label}</dt>
                <dd className={row.mono ? 'tz-mono' : undefined} style={{ overflowWrap: 'anywhere' }}>{row.value}</dd>
              </div>
            ))}
          </dl>
          {children ? children(data) : null}
        </div>
      ) : null}
    </Drawer>
  );
}

export const when = (seconds?: number | null) => (seconds ? new Date(seconds * 1000).toLocaleString() : 'Never');
