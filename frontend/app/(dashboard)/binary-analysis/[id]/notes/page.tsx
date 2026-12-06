'use client';

import { use, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bookmark, MessageSquare, Plus, StickyNote } from 'lucide-react';
import { BinaryDetailHead } from '@/components/features/binary-analysis/BinaryDetail';
import { hexAddr, parseAddress } from '@/components/features/binary-analysis/binary-utils';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { DetailTabs, EmptyBlock, ErrorBlock, RelTime, SearchBox, StripCell, TableSkeleton, Tag, errMsg } from '@/components/features/analysis-kit';

type Mode = 'comments' | 'bookmarks' | 'annotations';
type AnnType = 'note' | 'warning' | 'info';

export default function NotesPage({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const qc = useQueryClient();
  const sp = useSearchParams();
  const addrParam = sp.get('address');
  const [mode, setMode] = useState<Mode>('comments');
  const [address, setAddress] = useState(addrParam ?? '');
  const [text, setText] = useState('');
  const [annType, setAnnType] = useState<AnnType>('note');
  const [filterAddr, setFilterAddr] = useState('');
  const [msg, setMsg] = useState<{ tone: 'green' | 'red'; text: string } | null>(null);

  useEffect(() => {
    if (addrParam) {
      setAddress(addrParam);
      setFilterAddr(addrParam);
    }
  }, [addrParam]);

  const { data: analysis } = useQuery({ queryKey: ['binary-analysis', params.id], queryFn: () => binaryAnalysisApi.get(params.id) });
  const filterN = parseAddress(filterAddr);
  const comments = useQuery({
    queryKey: ['binary-analysis', params.id, 'comments', filterN],
    queryFn: () => binaryAnalysisApi.getComments(params.id, filterN ?? undefined),
    refetchOnWindowFocus: false,
  });
  const bookmarks = useQuery({ queryKey: ['binary-analysis', params.id, 'bookmarks'], queryFn: () => binaryAnalysisApi.getBookmarks(params.id), refetchOnWindowFocus: false });
  const annotations = useQuery({
    queryKey: ['binary-analysis', params.id, 'annotations', filterN],
    queryFn: () => binaryAnalysisApi.getAnnotations(params.id, filterN ?? undefined),
    refetchOnWindowFocus: false,
  });

  const addrN = parseAddress(address);
  const needsText = mode !== 'bookmarks';
  const canSubmit = addrN != null && (!needsText || text.trim().length > 0);

  const save = useMutation({
    mutationFn: async () => {
      if (addrN == null) throw new Error('Enter a valid address.');
      if (mode === 'comments') return binaryAnalysisApi.addComment(params.id, addrN, text.trim());
      if (mode === 'bookmarks') return binaryAnalysisApi.addBookmark(params.id, addrN, text.trim() || undefined);
      return binaryAnalysisApi.annotate(params.id, addrN, text.trim(), annType);
    },
    onSuccess: () => {
      setMsg({ tone: 'green', text: mode === 'comments' ? 'Comment added.' : mode === 'bookmarks' ? 'Bookmark saved.' : 'Annotation added.' });
      setText('');
      if (mode === 'comments') qc.invalidateQueries({ queryKey: ['binary-analysis', params.id, 'comments'] });
      if (mode === 'bookmarks') qc.invalidateQueries({ queryKey: ['binary-analysis', params.id, 'bookmarks'] });
      if (mode === 'annotations') qc.invalidateQueries({ queryKey: ['binary-analysis', params.id, 'annotations'] });
    },
    onError: (e) => setMsg({ tone: 'red', text: errMsg(e, 'Could not save.') }),
  });

  const label = mode === 'comments' ? 'Comment' : mode === 'bookmarks' ? 'Label (optional)' : 'Annotation';

  return (
    <div className="console-stack">
      <BinaryDetailHead
        id={params.id}
        active="notes"
        analysis={analysis}
        icon={StickyNote}
        crumb="Notes"
        title="Analyst notes"
        subtitle="Comments, bookmarks and annotations attached to addresses"
        extraCells={
          <>
            <StripCell label="Comments">{comments.isLoading ? '-' : (comments.data?.count ?? 0).toLocaleString()}</StripCell>
            <StripCell label="Bookmarks" sub="yours">{bookmarks.isLoading ? '-' : (bookmarks.data?.count ?? 0).toLocaleString()}</StripCell>
            <StripCell label="Annotations">{annotations.isLoading ? '-' : (annotations.data?.count ?? 0).toLocaleString()}</StripCell>
          </>
        }
      />

      <section className="tz-card">
        <DetailTabs
          ariaLabel="Note types"
          value={mode}
          onChange={(m) => {
            setMode(m as Mode);
            setMsg(null);
          }}
          tabs={[
            { id: 'comments', label: 'Comments', count: comments.data?.count },
            { id: 'bookmarks', label: 'Bookmarks', count: bookmarks.data?.count },
            { id: 'annotations', label: 'Annotations', count: annotations.data?.count },
          ]}
        />
        <div className="tz-card-body">
          <form
            className="an-form"
            onSubmit={(e) => {
              e.preventDefault();
              setMsg(null);
              if (canSubmit) save.mutate();
            }}
          >
            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0,180px) minmax(0,1fr)', gap: 12 }} className="notes-form-grid">
              <label className="tz-field">
                <span>Address</span>
                <input type="text" className="tz-mono" value={address} onChange={(e) => setAddress(e.target.value)} placeholder="0x401000" aria-invalid={address.trim() !== '' && addrN == null} />
              </label>
              {mode === 'annotations' && (
                <label className="tz-field">
                  <span>Type</span>
                  <select value={annType} onChange={(e) => setAnnType(e.target.value as AnnType)}>
                    <option value="note">Note</option>
                    <option value="info">Info</option>
                    <option value="warning">Warning</option>
                  </select>
                </label>
              )}
            </div>
            <label className="tz-field">
              <span>{label}</span>
              {mode === 'bookmarks' ? (
                <input type="text" value={text} onChange={(e) => setText(e.target.value)} placeholder="e.g. suspected parser entry" maxLength={120} />
              ) : (
                <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder={mode === 'comments' ? 'What did you find here?' : 'Note attached to this instruction'} rows={3} />
              )}
            </label>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
              <button type="submit" className="tz-btn" data-tone="primary" disabled={!canSubmit || save.isPending}>
                <Plus /> {save.isPending ? 'Saving...' : mode === 'comments' ? 'Add comment' : mode === 'bookmarks' ? 'Save bookmark' : 'Add annotation'}
              </button>
              {msg && <span role="status" style={{ fontSize: 12.5, color: msg.tone === 'green' ? 'var(--green)' : 'var(--red)' }}>{msg.text}</span>}
            </div>
          </form>
        </div>
      </section>

      {mode === 'comments' && (
        <section className="tz-card">
          <div className="tz-toolbar">
            <SearchBox value={filterAddr} onChange={setFilterAddr} placeholder="Filter by address (0x...)" ariaLabel="Filter comments by address" />
            <span className="tz-spacer" />
            <span className="tz-muted" style={{ fontSize: 12 }}>{filterN != null ? `Comments at ${hexAddr(filterN)}` : 'All comments'}</span>
          </div>
          {comments.isLoading ? (
            <TableSkeleton rows={4} cols={3} />
          ) : comments.error ? (
            <ErrorBlock title="Could not load comments" message={errMsg(comments.error, 'Failed to load')} onRetry={() => comments.refetch()} />
          ) : (comments.data?.comments.length ?? 0) === 0 ? (
            <EmptyBlock icon={MessageSquare} title="No comments yet" text="Add the first comment above to start annotating this binary." />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead><tr><th>Address</th><th>Comment</th><th>Author</th><th>When</th></tr></thead>
                <tbody>
                  {comments.data!.comments.map((c) => (
                    <tr key={c.comment_id} className="tz-row-static">
                      <td className="tz-mono"><Link href={`/binary-analysis/${params.id}/disassembly?address=${c.address.replace(/^0x/, '')}`} className="an-link">{c.address}</Link></td>
                      <td style={{ whiteSpace: 'pre-wrap', maxWidth: 520 }}>{c.comment}</td>
                      <td className="tz-muted tz-mono">{c.user_id}</td>
                      <td className="tz-muted"><RelTime value={c.created_at * 1000} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {mode === 'bookmarks' && (
        <section className="tz-card">
          {bookmarks.isLoading ? (
            <TableSkeleton rows={4} cols={3} />
          ) : bookmarks.error ? (
            <ErrorBlock title="Could not load bookmarks" message={errMsg(bookmarks.error, 'Failed to load')} onRetry={() => bookmarks.refetch()} />
          ) : (bookmarks.data?.bookmarks.length ?? 0) === 0 ? (
            <EmptyBlock icon={Bookmark} title="No bookmarks yet" text="Bookmark an address to jump back to it later. Bookmarks are private to you." />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead><tr><th>Address</th><th>Label</th><th>Saved</th></tr></thead>
                <tbody>
                  {bookmarks.data!.bookmarks.map((b) => (
                    <tr key={b.bookmark_id} className="tz-row-static">
                      <td className="tz-mono"><Link href={`/binary-analysis/${params.id}/disassembly?address=${b.address.replace(/^0x/, '')}`} className="an-link">{b.address}</Link></td>
                      <td>{b.label}</td>
                      <td className="tz-muted"><RelTime value={b.created_at * 1000} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {mode === 'annotations' && (
        <section className="tz-card">
          {annotations.isLoading ? (
            <TableSkeleton rows={4} cols={4} />
          ) : annotations.error ? (
            <ErrorBlock title="Could not load annotations" message={errMsg(annotations.error, 'Failed to load')} onRetry={() => annotations.refetch()} />
          ) : (annotations.data?.annotations.length ?? 0) === 0 ? (
            <EmptyBlock icon={StickyNote} title="No annotations yet" text="Annotate an instruction above. It is saved on the server and visible to every analyst who opens this binary." />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead><tr><th>Address</th><th>Type</th><th>Annotation</th><th>Author</th><th>Added</th></tr></thead>
                <tbody>
                  {annotations.data!.annotations.map((a) => (
                    <tr key={a.annotation_id} className="tz-row-static">
                      <td className="tz-mono"><Link href={`/binary-analysis/${params.id}/disassembly?address=${a.address.replace(/^0x/, '')}`} className="an-link">{a.address}</Link></td>
                      <td><Tag tone={a.annotation_type === 'warning' ? 'amber' : a.annotation_type === 'info' ? 'blue' : 'accent'}>{a.annotation_type}</Tag></td>
                      <td style={{ whiteSpace: 'pre-wrap', maxWidth: 520 }}>{a.annotation}</td>
                      <td className="tz-muted tz-mono">{a.user_id}</td>
                      <td className="tz-muted"><RelTime value={a.created_at * 1000} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
