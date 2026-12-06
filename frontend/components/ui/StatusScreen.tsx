import type { ReactNode } from 'react';
import { Logo } from './Logo';

/**
 * Full-page or in-shell message for errors and missing pages: a large kanji
 * brushed behind the card, the ensō mark, a short title and the actions.
 */
export function StatusScreen({
  kanji,
  eyebrow,
  title,
  message,
  actions,
  inShell = false,
}: {
  kanji: string;
  eyebrow: string;
  title: string;
  message?: ReactNode;
  actions?: ReactNode;
  /** Inside the dashboard shell: no full-viewport height or background. */
  inShell?: boolean;
}) {
  return (
    <div className={`status-screen ${inShell ? 'in-shell' : ''}`}>
      <div className="status-kanji" aria-hidden="true" lang="ja">
        {kanji}
      </div>
      <div className="status-card">
        <Logo size={44} title="" />
        <p className="status-eyebrow">{eyebrow}</p>
        <h1 className="status-title">{title}</h1>
        {message ? <p className="status-message">{message}</p> : null}
        {actions ? <div className="status-actions">{actions}</div> : null}
      </div>
    </div>
  );
}
