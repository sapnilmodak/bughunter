'use client';

import { useMemo } from 'react';

/** Deterministic pseudo-random so petals don't jump between renders. */
function rnd(seed: number) {
  const x = Math.sin(seed * 9301 + 49297) * 233280;
  return x - Math.floor(x);
}

/** Sakura petals drifting down behind hero content (decorative, aria-hidden). */
export function Petals({ count = 14, subtle = false }: { count?: number; subtle?: boolean }) {
  const petals = useMemo(
    () =>
      Array.from({ length: count }, (_, i) => ({
        left: `${Math.round(rnd(i + 1) * 100)}%`,
        size: 10 + Math.round(rnd(i + 11) * 16),
        delay: `${(rnd(i + 21) * -14).toFixed(2)}s`,
        dur: `${(9 + rnd(i + 31) * 8).toFixed(2)}s`,
        sway: `${(rnd(i + 41) * 90 - 45).toFixed(0)}px`,
        opacity: subtle ? 0.2 + rnd(i + 51) * 0.25 : 0.5 + rnd(i + 51) * 0.4,
      })),
    [count, subtle]
  );
  return (
    <div className="petals" aria-hidden="true">
      {petals.map((p, i) => (
        <svg
          key={i}
          className="petal"
          viewBox="0 0 24 24"
          style={
            {
              left: p.left,
              width: p.size,
              height: p.size,
              animationDelay: p.delay,
              animationDuration: p.dur,
              opacity: p.opacity,
              ['--sway' as string]: p.sway,
            } as React.CSSProperties
          }
        >
          <path d="M12 1c3 3 6 6.2 5.4 10.4C16.9 15.6 14.4 19 12 23c-2.4-4-4.9-7.4-5.4-11.6C6 7.2 9 4 12 1Z" fill="currentColor" />
          <path d="M12 1v9" stroke="rgba(255,255,255,.35)" strokeWidth=".8" fill="none" />
        </svg>
      ))}
    </div>
  );
}
