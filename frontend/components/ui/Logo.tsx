'use client';

import { useId } from 'react';
import { cn } from '@/lib/utils';

/** Brush ensō (円相) outline, generated once from a tapered centreline. */
export const ENSO_PATH =
  "M47.05 12.73L46.30 11.84L45.50 10.97L44.64 10.15L43.73 9.38L42.75 8.68L41.73 8.04L40.66 7.48L39.55 6.99L38.42 6.55L37.25 6.18L36.07 5.85L34.87 5.60L33.65 5.42L32.42 5.34L31.19 5.36L29.96 5.47L28.74 5.67L27.54 5.94L26.37 6.27L25.21 6.65L24.06 7.05L22.93 7.48L21.81 7.93L20.70 8.41L19.60 8.93L18.53 9.49L17.49 10.12L16.49 10.81L15.53 11.56L14.63 12.37L13.77 13.22L12.96 14.12L12.17 15.03L11.41 15.97L10.67 16.92L9.96 17.90L9.28 18.91L8.65 19.95L8.09 21.03L7.60 22.14L7.20 23.29L6.88 24.46L6.64 25.65L6.47 26.85L6.35 28.05L6.26 29.25L6.21 30.45L6.19 31.64L6.20 32.83L6.27 34.03L6.39 35.21L6.59 36.39L6.86 37.55L7.20 38.69L7.61 39.81L8.08 40.90L8.57 41.97L9.10 43.02L9.63 44.07L10.19 45.10L10.77 46.13L11.38 47.14L12.04 48.13L12.76 49.08L13.53 49.99L14.37 50.84L15.26 51.63L16.20 52.37L17.17 53.07L18.16 53.72L19.17 54.35L20.20 54.96L21.25 55.53L22.33 56.06L23.43 56.55L24.56 56.96L25.72 57.30L26.89 57.55L28.09 57.72L29.29 57.81L30.49 57.83L31.68 57.81L32.88 57.76L34.07 57.68L35.25 57.58L36.44 57.44L37.62 57.25L38.79 57.00L39.95 56.67L41.08 56.28L42.18 55.80L43.25 55.26L44.28 54.67L45.29 54.03L46.28 53.37L47.24 52.67L48.19 51.95L49.11 51.20L49.99 50.41L50.84 49.56L51.62 48.67L52.34 47.72L52.99 46.72L53.57 45.69L54.08 44.62L54.53 43.53L54.94 42.43L55.29 41.32L55.61 40.20L55.87 39.07L56.08 37.94L56.23 36.80L56.32 35.66L56.35 34.52L56.30 33.38L56.20 32.25L56.05 31.14L55.85 30.04L55.61 28.95L55.32 27.89L54.78 27.98L54.83 29.06L54.82 30.12L54.75 31.19L54.62 32.24L54.44 33.27L54.22 34.30L53.96 35.30L53.66 36.29L53.33 37.26L52.95 38.21L52.54 39.13L52.07 40.03L51.55 40.89L50.99 41.72L50.39 42.51L49.77 43.27L49.12 44.01L48.46 44.72L47.80 45.42L47.12 46.10L46.44 46.77L45.72 47.40L44.98 48.01L44.21 48.56L43.40 49.06L42.55 49.50L41.69 49.88L40.81 50.21L39.92 50.51L39.02 50.79L38.13 51.04L37.24 51.27L36.34 51.49L35.43 51.66L34.52 51.79L33.60 51.86L32.68 51.86L31.76 51.79L30.85 51.65L29.95 51.47L29.07 51.25L28.20 51.02L27.34 50.77L26.48 50.52L25.62 50.27L24.77 49.98L23.93 49.67L23.11 49.31L22.31 48.89L21.54 48.42L20.80 47.90L20.10 47.34L19.42 46.76L18.76 46.15L18.11 45.53L17.46 44.91L16.83 44.26L16.21 43.60L15.62 42.90L15.07 42.17L14.58 41.40L14.16 40.59L13.80 39.74L13.51 38.88L13.27 38.00L13.06 37.11L12.88 36.22L12.72 35.33L12.57 34.44L12.45 33.54L12.36 32.63L12.32 31.73L12.34 30.81L12.42 29.91L12.57 29.01L12.77 28.12L13.02 27.25L13.30 26.39L13.59 25.54L13.89 24.68L14.20 23.83L14.53 22.98L14.88 22.13L15.26 21.30L15.70 20.48L16.19 19.69L16.74 18.95L17.35 18.24L18.00 17.58L18.68 16.94L19.38 16.34L20.11 15.75L20.84 15.18L21.60 14.62L22.38 14.09L23.18 13.60L24.02 13.16L24.89 12.79L25.79 12.49L26.71 12.26L27.64 12.10L28.58 12.00L29.52 11.93L30.45 11.89L31.39 11.87L32.32 11.86L33.25 11.86L34.19 11.86L35.13 11.88L36.08 11.94L37.03 12.04L37.98 12.19L38.93 12.37L39.88 12.59L40.84 12.83L41.80 13.09L42.78 13.37L43.75 13.69L44.73 14.05L45.70 14.47Z";

interface LogoProps {
  className?: string;
  size?: number;
  title?: string;
}

/**
 * ANAVESHAK mark: a single-stroke ensō — the open circle of Zen calligraphy —
 * around a seeker's reticle with a hinomaru sun at its centre. The reticle uses
 * currentColor (set from --logo-ink) so it reads in both sumi and washi themes.
 */
export function Logo({ className, size = 40, title = 'ANAVESHAK' }: LogoProps) {
  // Unique per instance: a duplicate id inside a hidden copy (e.g. the desktop
  // rail while the mobile drawer is open) leaves url(#id) unresolved.
  const gradId = `anv-enso-${useId().replace(/:/g, '')}`;

  return (
    <svg
      viewBox="0 0 64 64"
      width={size}
      height={size}
      className={cn('anv-logo shrink-0', className)}
      role="img"
      aria-label={title || undefined}
      aria-hidden={title ? undefined : true}
    >
      {title ? <title>{title}</title> : null}
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#f6955f" />
          <stop offset="55%" stopColor="#25b8a6" />
          <stop offset="100%" stopColor="#1fb5a3" />
        </linearGradient>
      </defs>
      <path d={ENSO_PATH} fill={`url(#${gradId})`} />
      <path
        d="M32 14.5V20M32 44v5.5M14.5 32H20M44 32h5.5"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        fill="none"
        opacity="0.9"
      />
      <circle cx="32" cy="32" r="7" fill="#f65466" />
    </svg>
  );
}

/**
 * Product lockup: the ensō mark with the ANAVESHAK name. `sub` is the small
 * line under the name; pass null to hide it.
 */
export function BrandLockup({
  size = 30,
  sub = 'アナヴェシャク',
  className,
}: {
  size?: number;
  sub?: string | null;
  className?: string;
}) {
  return (
    <span className={cn('inline-flex items-center gap-[10px]', className)}>
      <span className="brand-mark">
        <Logo size={size} />
      </span>
      <span className="brand-text">
        <span className="brand-name block" style={{ fontSize: Math.max(15, Math.round(size * 0.5)) }}>
          ANAVESHAK
        </span>
        {sub ? <span className="brand-sub block">{sub}</span> : null}
      </span>
    </span>
  );
}
