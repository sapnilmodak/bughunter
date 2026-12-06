'use client';

import { Badge } from '@/components/features/platform-audit/shared';
import { Drawer, Json } from '@/components/features/validation/ui';
import { Field, Pager, ReasonAction, Table, btn, btnDanger, errMsg, inputCls } from '@/components/features/redteam-ops/ui';

export { Drawer, Json, Field, Pager, ReasonAction, Table, btn, btnDanger, errMsg, inputCls };

const G = 'text-emerald-700 dark:text-emerald-300 border-emerald-400/40', A = 'text-amber-700 dark:text-amber-300 border-amber-400/40', R = 'text-red-700 dark:text-red-300 border-red-400/40';
const C = 'text-cyan-700 dark:text-cyan-300 border-cyan-400/40', S = 'text-slate-600 dark:text-slate-300 border-slate-400/40';
export const TONE: Record<string, string> = {
  VERIFIED: G, VALIDATED: G, anchored: G, done: G, active: G, retained: G, true: G, ok: G, success: G,
  TAMPER_DETECTED: R, MISSING: R, SIGNATURE_INVALID: R, CUSTODY_CHAIN_BROKEN: R, VERIFICATION_FAILED: R, DISPROVEN: R, failed: R, failure: R, denied: R, CHECKPOINT_MISMATCH: R, ANCHOR_MISMATCH: R, CHECKPOINT_TAMPERED: R, CHECKPOINT_MISSING: R,
  STORAGE_POLICY_UNVERIFIED: A, ANCHOR_UNVERIFIED: A, UNANCHORED: A, INFERRED: A, INCONCLUSIVE: A, queued: A, running: A, expired: A, on_hold: A,
  OBSERVED: C, NO_CHECKPOINTS: S, NEVER_VERIFIED: S, HYPOTHETICAL: S, none: S, deleted: S, unanchored: S,
};
export const St = ({ v }: { v?: string | boolean | null }) => (v === null || v === undefined ? <span className="text-text-secondary">-</span> : <Badge tone={TONE[String(v)]}>{String(v).replace(/_/g, ' ').toLowerCase()}</Badge>);

export const bytes = (n?: number | null) => (n === null || n === undefined ? '-' : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`);
export const short = (s?: string | null, n = 12) => (s ? s.slice(0, n) : '-');

/** The checks of one verification: every mandatory check shown with its own result. `-` means the check did not run, which can never count as a pass. */
export function Checks({ checks }: { checks: Record<string, { ok: boolean | null; [k: string]: any }> }) {
  return (
    <ul className="space-y-1 text-sm">
      {Object.entries(checks).map(([k, c]) => (
        <li key={k}>
          <span className="inline-block w-44 text-text-secondary">{k.replace(/_/g, ' ')}</span>
          {c.ok === null ? <span className="text-amber-700 dark:text-amber-300">not run</span> : <St v={c.ok ? 'ok' : 'failed'} />}
          {c.problems?.length ? <span className="ml-2 text-xs text-text-secondary">{c.problems.slice(0, 2).join('; ')}</span> : null}
          {typeof c.detail === 'string' ? <span className="ml-2 text-xs text-text-secondary">{c.detail}</span> : null}
          {c.status ? <span className="ml-2 text-xs text-text-secondary">{c.status}</span> : null}
        </li>
      ))}
    </ul>
  );
}

/** Save a Blob the browser fetched with the user's session (downloads are authenticated and expire; a plain link would not carry the session). */
export function saveBlob(b: Blob, filename: string) {
  const url = URL.createObjectURL(b);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
