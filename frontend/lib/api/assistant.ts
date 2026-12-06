import { apiClient } from './client';
import { getApiBaseUrl } from './runtime';

/** Anaveshak Sakha — friendly, read-only in-product assistant. */

export type SakhaCitation = { id: string };

export type SakhaReply = {
  name: string;
  available: boolean;
  refused: boolean;
  answer: string;
  citations: SakhaCitation[];
  suggestions: string[];
  model?: string;
  message?: string;
};

export type SakhaEvidence = { key?: string; title?: string; data: unknown };
export type SakhaHistoryTurn = { role: 'user' | 'assistant'; content: string };

export type SakhaChatRequest = {
  message: string;
  page_context?: Record<string, unknown>;
  context_bundle?: SakhaEvidence[];
  history?: SakhaHistoryTurn[];
};

export type SakhaStatus = {
  name: string;
  reachable?: boolean;
  model_available?: boolean;
  model?: string;
  message?: string;
};

export type SakhaStreamHandlers = {
  onToken: (text: string) => void;
  onDone: (reply: Partial<SakhaReply>) => void;
};

/**
 * Stream a reply token-by-token over SSE. Auth rides on the httpOnly cookies
 * (credentials: 'include'), so no token handling is needed here.
 */
export async function chatStream(body: SakhaChatRequest, handlers: SakhaStreamHandlers, signal?: AbortSignal): Promise<void> {
  const res = await fetch(`${getApiBaseUrl()}/assistant/chat/stream`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });
  if (!res.ok || !res.body) throw new Error(`assistant stream failed (${res.status})`);

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const frames = buffer.split('\n\n');
    buffer = frames.pop() ?? '';
    for (const frame of frames) {
      const dataLine = frame.split('\n').find((l) => l.startsWith('data:'));
      if (!dataLine) continue;
      const payload = dataLine.slice(5).trim();
      if (!payload) continue;
      let ev: { type?: string; text?: string } & Partial<SakhaReply>;
      try {
        ev = JSON.parse(payload);
      } catch {
        continue;
      }
      if (ev.type === 'token') handlers.onToken(ev.text ?? '');
      else if (ev.type === 'done') handlers.onDone(ev);
    }
  }
}

export const assistantApi = {
  status: () => apiClient.get<SakhaStatus>('/assistant/status'),
  chat: (body: SakhaChatRequest) => apiClient.post<SakhaReply>('/assistant/chat', body),
  chatStream,
};
