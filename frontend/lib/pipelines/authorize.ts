/** Node types whose single target can be checked (and authorized) on its own. */
export const TARGET_TYPES = ['recon', 'asm', 'network_discovery', 'web_scan'];

/** The allow-list entry for a target: an IP range stays as written, a URL becomes its host name. */
export function targetToAuthorize(target: string): string {
  const text = target.trim();
  if (/^[\d.]+\/\d+$/.test(text) || /^[0-9a-f:]+\/\d+$/i.test(text)) return text;
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `http://${text}`).hostname || text;
  } catch {
    return text;
  }
}

/** The target named by a server message that refused it for not being authorized. */
export function blockedTarget(message: string): string | null {
  const match = /^(\S+) is not (?:an authorized target|fully contained)/.exec(message)
    ?? /^Target (\S+) is not in Authorized Targets/.exec(message);
  return match ? match[1] : null;
}
