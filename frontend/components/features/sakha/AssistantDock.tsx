'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import { Link2, Loader2, Send, Sparkles, SquarePen, X } from 'lucide-react';
import { assistantApi, type SakhaEvidence, type SakhaHistoryTurn } from '@/lib/api/assistant';
import './sakha.css';

type Msg = {
  role: 'user' | 'assistant';
  content: string;
  citations?: { id: string }[];
  suggestions?: string[];
  pending?: boolean;
};

const SAKHA = 'Anaveshak Sakha';
const MAX_BUNDLE = 16;
const ITEM_LIMIT = 4000;
const STORAGE_KEY = 'sakha.chat.v1';

/** Snapshot the current page's React Query cache as id-bearing evidence. */
function collectPageBundle(entries: { queryKey: unknown; state: { status: string; data: unknown; dataUpdatedAt: number } }[]): SakhaEvidence[] {
  const usable = entries
    .filter((e) => e.state.status === 'success' && e.state.data != null)
    .sort((a, b) => b.state.dataUpdatedAt - a.state.dataUpdatedAt)
    .slice(0, MAX_BUNDLE);

  return usable.map((e) => {
    const key = Array.isArray(e.queryKey)
      ? e.queryKey.filter((k) => typeof k !== 'object').map(String).join(' / ')
      : String(e.queryKey);
    let data: unknown = e.state.data;
    try {
      const s = JSON.stringify(e.state.data);
      if (s.length > ITEM_LIMIT) data = `${s.slice(0, ITEM_LIMIT)}…(truncated)`;
    } catch {
      data = String(e.state.data);
    }
    return { key, title: key, data };
  });
}

export function AssistantDock() {
  const [open, setOpen] = useState(false);
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [online, setOnline] = useState<boolean | null>(null);
  const pathname = usePathname();
  const qc = useQueryClient();
  const router = useRouter();
  const streamRef = useRef<HTMLDivElement>(null);
  const checked = useRef(false);

  const loaded = useRef(false);

  // A cited id deep-links to global search, which resolves it across the project.
  const openCitation = (id: string) => router.push(`/search?q=${encodeURIComponent(id)}`);

  // Start a fresh conversation (the greeting re-seeds on the next render).
  const newChat = () => {
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      /* ignore */
    }
    setBusy(false);
    setInput('');
    setMessages([]);
  };

  // Restore the previous conversation once, so it continues across reloads and navigation.
  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const saved = JSON.parse(raw) as Msg[];
        if (Array.isArray(saved) && saved.length) setMessages(saved);
      }
    } catch {
      /* ignore */
    }
    loaded.current = true;
  }, []);

  // Persist the conversation (finished turns only) whenever it changes.
  useEffect(() => {
    if (!loaded.current) return;
    try {
      const keep = messages.filter((m) => !m.pending);
      if (keep.length) window.localStorage.setItem(STORAGE_KEY, JSON.stringify(keep));
    } catch {
      /* ignore */
    }
  }, [messages]);

  // Greet once, the first time the panel is opened with no history.
  useEffect(() => {
    if (open && messages.length === 0) {
      setMessages([
        {
          role: 'assistant',
          content:
            `Hi! I'm ${SAKHA}, your security companion. Ask me anything about this page — “explain this”, “what should I fix first?”, “can we ship?” — and I'll answer from what's on your screen.`,
          suggestions: ['Explain this page', 'What should I look at first?'],
        },
      ]);
    }
  }, [open, messages.length]);

  // Check the local model once, lazily.
  useEffect(() => {
    if (!open || checked.current) return;
    checked.current = true;
    assistantApi
      .status()
      .then((s) => setOnline(Boolean(s.reachable && s.model_available)))
      .catch(() => setOnline(false));
  }, [open]);

  useEffect(() => {
    streamRef.current?.scrollTo({ top: streamRef.current.scrollHeight, behavior: 'smooth' });
  }, [messages]);

  const send = useCallback(
    async (text: string) => {
      const message = text.trim();
      if (!message || busy) return;
      setInput('');
      setBusy(true);

      const prior = messages.filter((m) => !m.pending);
      const history: SakhaHistoryTurn[] = prior.map((m) => ({ role: m.role, content: m.content }));
      setMessages((prev) => [...prev, { role: 'user', content: message }, { role: 'assistant', content: '', pending: true }]);

      let bundle: SakhaEvidence[] = [];
      try {
        bundle = collectPageBundle(qc.getQueryCache().getAll() as never);
      } catch {
        bundle = [];
      }
      const page_context = { route: pathname, title: typeof document !== 'undefined' ? document.title : undefined };

      const setLast = (patch: Partial<Msg>) =>
        setMessages((prev) => {
          const next = [...prev];
          const base: Msg = next[next.length - 1] ?? { role: 'assistant', content: '' };
          next[next.length - 1] = { ...base, role: 'assistant', ...patch, pending: false };
          return next;
        });

      // Strip the model's trailing "NEXT:" line while streaming so it never flashes.
      const visibleOf = (raw: string) => raw.split(/\nNEXT:/i)[0];

      try {
        let acc = '';
        await assistantApi.chatStream(
          { message, page_context, context_bundle: bundle, history },
          {
            onToken: (t) => {
              acc += t;
              setLast({ content: visibleOf(acc) });
            },
            onDone: (reply) => {
              if (reply.available === false) setOnline(false);
              else if (reply.available) setOnline(true);
              setLast({
                content: (reply.answer ?? visibleOf(acc)).trim() || visibleOf(acc),
                citations: reply.citations,
                suggestions: reply.suggestions,
              });
            },
          },
        );
      } catch {
        // Fall back to the non-streaming endpoint, then to an error line.
        try {
          const reply = await assistantApi.chat({ message, page_context, context_bundle: bundle, history });
          setOnline(reply.available);
          setLast({ content: reply.answer, citations: reply.citations, suggestions: reply.suggestions });
        } catch {
          setLast({ content: "Sorry — I couldn't answer just now. Please try again in a moment." });
        }
      } finally {
        setBusy(false);
      }
    },
    [busy, messages, pathname, qc],
  );

  const onKey = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      send(input);
    }
  };

  return (
    <div className="sakha">
      {!open && (
        <button type="button" className="sakha-fab" onClick={() => setOpen(true)} aria-label={`Open ${SAKHA}`}>
          <Sparkles aria-hidden />
          <span className="sakha-fab-label">Sakha</span>
          {online !== null && <span className="sakha-fab-dot" data-off={!online} aria-hidden />}
        </button>
      )}

      {open && (
        <section className="sakha-panel" role="dialog" aria-label={SAKHA}>
          <header className="sakha-head">
            <span className="sakha-avatar"><Sparkles aria-hidden /></span>
            <div className="sakha-head-title">
              <strong>{SAKHA}</strong>
              <small>
                <i data-off={online === false} aria-hidden />
                {online === false ? 'Local model offline' : online ? 'Ready · on-device' : 'your security companion'}
              </small>
            </div>
            <button type="button" className="sakha-x" onClick={newChat} aria-label="New chat" title="New chat">
              <SquarePen aria-hidden />
            </button>
            <button type="button" className="sakha-x" onClick={() => setOpen(false)} aria-label="Close">
              <X aria-hidden />
            </button>
          </header>

          <div className="sakha-stream" ref={streamRef}>
            {messages.map((m, i) => (
              <div key={i} className="sakha-msg" data-role={m.role}>
                {m.role === 'assistant' && <span className="sakha-msg-ava"><Sparkles aria-hidden /></span>}
                <div style={{ minWidth: 0 }}>
                  <div className="sakha-bubble">
                    {m.pending ? (
                      <span className="sakha-typing" aria-label="Sakha soch raha hai"><i /><i /><i /></span>
                    ) : (
                      m.content
                    )}
                  </div>
                  {!!m.citations?.length && (
                    <div className="sakha-cites">
                      {m.citations.map((c) => (
                        <button key={c.id} type="button" className="sakha-cite" title={`Find ${c.id} across the project`} onClick={() => openCitation(c.id)}><Link2 aria-hidden />{c.id}</button>
                      ))}
                    </div>
                  )}
                  {!!m.suggestions?.length && (
                    <div className="sakha-suggs">
                      {m.suggestions.map((s) => (
                        <button key={s} type="button" className="sakha-sugg" onClick={() => send(s)} disabled={busy}>{s}</button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>

          <div className="sakha-compose">
            <textarea
              className="sakha-input"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={onKey}
              rows={1}
              placeholder="Ask Sakha…"
              aria-label="Message Anaveshak Sakha"
            />
            <button type="button" className="sakha-send" onClick={() => send(input)} disabled={busy || !input.trim()} aria-label="Send">
              {busy ? <Loader2 className="animate-spin" aria-hidden /> : <Send aria-hidden />}
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
