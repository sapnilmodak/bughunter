'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Drawer } from '@/components/admin/AdminKit';

type FeedEntry = {
  id: string;
  title: string;
  platform: string;
  published: string;
  author: string | null;
  sizeBytes: number | null;
  updated: string | null;
};

export function PayloadReferenceFeed() {
  const [selected, setSelected] = useState<FeedEntry | null>(null);
  const { data, isPending, isError, isFetching, refetch } = useQuery({
    queryKey: ['payload-reference-feed'],
    queryFn: async ({ signal }): Promise<{ entries: FeedEntry[] }> => {
      const response = await fetch('/payloads/reference-feed', { signal });
      if (!response.ok || response.redirected) throw new Error('Feed unavailable');
      return response.json();
    },
    staleTime: 15 * 60 * 1000,
    refetchInterval: 15 * 60 * 1000,
    retry: 1,
  });

  return (
    <section className="tz-card" aria-labelledby="payload-reference-feed">
      <div className="tz-toolbar">
        <h2 id="payload-reference-feed">Exploit-DB reference feed</h2>
        <button type="button" className="tz-btn" disabled={isFetching} onClick={() => void refetch()}>
          Refresh feed
        </button>
      </div>
      {isPending && <p className="p-4" role="status">Loading feed…</p>}
      {isError && <p className="p-4" role="status">Couldn’t refresh the Exploit-DB feed.</p>}
      {data?.entries.length === 0 && <p className="p-4">No entries in the feed.</p>}
      {data && data.entries.length > 0 && (
        <div className="overflow-x-auto">
          <table className="tz-table ops-table">
            <thead>
              <tr><th>Title</th><th>Platform</th><th>Published</th></tr>
            </thead>
            <tbody>
              {data.entries.map((entry) => (
                <tr key={entry.id}>
                  <td>
                    <button
                      type="button"
                      className="text-left underline underline-offset-2"
                      aria-haspopup="dialog"
                      onClick={() => setSelected(entry)}
                    >
                      {entry.title}
                    </button>
                  </td>
                  <td>{entry.platform}</td>
                  <td><time dateTime={entry.published}>{entry.published}</time></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected && (
        <Drawer
          open
          title="Exploit-DB entry details"
          subtitle={`EDB-ID ${selected.id}`}
          onClose={() => setSelected(null)}
        >
          <h3 className="mb-4 break-words text-base font-semibold">{selected.title}</h3>
          <dl className="tz-kv">
            <dt>Platform</dt>
            <dd>{selected.platform}</dd>
            <dt>Author</dt>
            <dd>{selected.author ?? 'Unknown'}</dd>
            <dt>Published</dt>
            <dd><time dateTime={selected.published}>{selected.published}</time></dd>
            {selected.updated && (
              <>
                <dt>Updated</dt>
                <dd><time dateTime={selected.updated}>{selected.updated}</time></dd>
              </>
            )}
            {selected.sizeBytes !== null && (
              <>
                <dt>Size</dt>
                <dd>{selected.sizeBytes} bytes</dd>
              </>
            )}
          </dl>
        </Drawer>
      )}
    </section>
  );
}
