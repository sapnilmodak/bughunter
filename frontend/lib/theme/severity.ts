/**
 * Severity colours for charts and 3D scenes that need concrete hex values
 * (Tailwind classes cover everything else via the critical/high/medium/low tokens).
 * Traditional Japanese hues, tuned to read on both sumi and washi backgrounds.
 */
export const SEVERITY_HEX: Record<string, string> = {
  critical: '#F65466',
  high: '#FB923C',
  medium: '#F7B540',
  low: '#34D399',
  info: '#60A5FA',
};
