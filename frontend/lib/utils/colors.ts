import { SEVERITY_HEX } from '@/lib/theme/severity';

/**
 * Concrete colour values for code that cannot use CSS tokens (inline styles,
 * canvas, three.js). Mirrors the sumi/washi palette in app/globals.css — dark
 * theme values, since these are used for accents that sit on dark surfaces.
 */
export const colors = {
  // Legacy field names kept for existing call sites; they all map to the brand palette.
  neonCyan: '#2dd4bf', // 朱柿 shu-kaki accent
  electricBlue: '#34d399', // 若竹 wakatake
  neonPurple: '#2dd4bf',
  hotPink: '#f65466', // 朱 shu

  // Surfaces (sumi)
  deepSpace: '#050911',
  darkNavy: '#0b121f',
  glassSurface: '#0b121f',

  // Text (washi on sumi)
  textPrimary: '#e4ecf7',
  textSecondary: '#a0b0c7',
  textMuted: '#687a94',

  // Status
  success: '#34d399',
  warning: '#f7b540',
  error: '#f65466',
  info: '#60a5fa',

  // Severity — single source in lib/theme/severity.ts
  critical: SEVERITY_HEX.critical,
  high: SEVERITY_HEX.high,
  medium: SEVERITY_HEX.medium,
  low: SEVERITY_HEX.low,
  infoSeverity: SEVERITY_HEX.info,
} as const;

export const severityColors = {
  critical: colors.critical,
  high: colors.high,
  medium: colors.medium,
  low: colors.low,
  info: colors.infoSeverity,
} as const;

export const statusColors = {
  running: colors.neonCyan,
  completed: colors.success,
  paused: colors.warning,
  failed: colors.error,
  pending: colors.textSecondary,
} as const;

export type Severity = keyof typeof severityColors;
export type Status = keyof typeof statusColors;

/**
 * Get color by severity
 */
export function getSeverityColor(severity: Severity): string {
  return severityColors[severity];
}

/**
 * Get color by status
 */
export function getStatusColor(status: Status): string {
  return statusColors[status];
}

/**
 * Glassmorphism utility function
 */
export function getGlassStyle(opacity: number = 0.6): string {
  return `rgba(24, 21, 19, ${opacity})`;
}

