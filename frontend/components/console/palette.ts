/**
 * Shared CSS-variable color tokens for the console kit. Using the theme vars
 * (not raw hex) keeps every chart/tile consistent across light & dark modes.
 */
export const CONSOLE_COLOR = {
  accent: 'var(--accent)',
  accentStrong: 'var(--accent-strong)',
  green: 'var(--green)',
  amber: 'var(--amber)',
  red: 'var(--red)',
  blue: 'var(--blue)',
  violet: 'var(--violet)',
  gold: 'var(--gold)',
  muted: 'var(--muted)',
} as const;

/** Ordered palette for categorical series that have no inherent color. */
export const CONSOLE_SERIES: string[] = [
  CONSOLE_COLOR.accent,
  CONSOLE_COLOR.blue,
  CONSOLE_COLOR.green,
  CONSOLE_COLOR.violet,
  CONSOLE_COLOR.amber,
  CONSOLE_COLOR.red,
  CONSOLE_COLOR.gold,
];

export function seriesColor(index: number): string {
  return CONSOLE_SERIES[index % CONSOLE_SERIES.length];
}
