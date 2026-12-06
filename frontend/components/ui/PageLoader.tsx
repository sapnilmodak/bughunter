import { Logo } from './Logo';

/** Route-level loading screen: the ensō mark breathing over sumi/washi, no media. */
export function PageLoader({ label = 'Preparing your console' }: { label?: string }) {
  return (
    <div className="loader-screen" role="status" aria-live="polite">
      <div className="loader-mark">
        <Logo size={64} title="" />
      </div>
      <p className="loader-word" lang="ja">
        探求
      </p>
      <div className="loader-bar" aria-hidden="true">
        <i />
      </div>
      <p className="loader-label">{label}…</p>
    </div>
  );
}
