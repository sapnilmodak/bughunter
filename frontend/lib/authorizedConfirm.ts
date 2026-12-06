/**
 * Consent gate for offensive, authorized-use-only actions (exploit/shellcode
 * generation, running a target in the sandbox, launching an attack). Returns
 * true only if the operator explicitly confirms authorization. Keep this on
 * every action that compiles/runs a target or produces an exploit artifact.
 */
export function confirmAuthorizedUse(action: string): boolean {
  if (typeof window === 'undefined') return false;
  return window.confirm(
    'Authorized use only.\n\n' +
    action +
    '\n\nConfirm you have explicit authorization for this target or engagement. ' +
    'Running this against systems you are not authorized to test may be illegal.'
  );
}

/**
 * Stronger two-step gate for the sharpest actions (exploit/shellcode
 * generation, running a target). Step 1 is an acknowledgement; step 2 requires
 * typing AUTHORIZED, so it cannot be dismissed by a single reflexive click.
 */
export function confirmAuthorizedStrict(action: string): boolean {
  if (typeof window === 'undefined') return false;
  const step1 = window.confirm(
    'Authorized use only — step 1 of 2.\n\n' +
    action +
    '\n\nConfirm you have explicit, documented authorization for this target or engagement.'
  );
  if (!step1) return false;
  const typed = window.prompt(
    'Step 2 of 2: type AUTHORIZED (in capitals) to run this offensive action.'
  );
  return (typed ?? '').trim() === 'AUTHORIZED';
}
