/** Pure helpers that turn raw scanner records into readable text for the finding detail page. */

type Rec = Record<string, any>;

const ACRONYMS: Record<string, string> = {
  xss: 'XSS', sqli: 'SQL injection', sql: 'SQL', csrf: 'CSRF', ssrf: 'SSRF', idor: 'IDOR', xxe: 'XXE', rce: 'RCE',
  lfi: 'LFI', rfi: 'RFI', ssti: 'SSTI', jwt: 'JWT', tls: 'TLS', ssl: 'SSL', cors: 'CORS', http: 'HTTP', api: 'API',
  ddos: 'DDoS', dos: 'DoS', hsts: 'HSTS', graphql: 'GraphQL',
};

/** What each response header protects against, and a safe starting value. */
export const HEADER_GUIDE: Record<string, { why: string; value: string }> = {
  'strict-transport-security': { why: 'Without it a browser may use plain HTTP, which can be intercepted.', value: 'max-age=31536000; includeSubDomains' },
  'content-security-policy': { why: 'Limits where scripts and other content load from, reducing the impact of XSS.', value: "default-src 'self'" },
  'x-content-type-options': { why: 'Stops the browser guessing a file type different from the declared one.', value: 'nosniff' },
  'x-frame-options': { why: 'Stops other sites framing the page (clickjacking).', value: 'DENY' },
  'referrer-policy': { why: 'Controls how much of the URL is sent to other sites.', value: 'strict-origin-when-cross-origin' },
  'permissions-policy': { why: 'Turns off browser features the page does not need.', value: 'camera=(), microphone=(), geolocation=()' },
};

/** "security_misconfiguration" -> "Security misconfiguration". Titles that are already sentences are left alone. */
export function humanizeVulnerability(name: string): string {
  const raw = String(name || '').trim();
  if (!raw) return 'Unnamed finding';
  if (/\s/.test(raw)) return raw;
  const words = raw.split(/[_-]+/).filter(Boolean).map((w) => ACRONYMS[w.toLowerCase()] ?? w.toLowerCase());
  const text = words.join(' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** PoCBuilder's fallback sentence only repeats the type and URL; it explains nothing. */
export function isGenericDescription(text?: string | null): boolean {
  return !text || /vulnerability detected in .+ (at the endpoint level|at parameter)/i.test(text);
}

export function missingHeaders(evidence: Rec): string[] {
  if (Array.isArray(evidence.missing_headers)) return evidence.missing_headers.map(String);
  return typeof evidence.header === 'string' && evidence.header ? [evidence.header] : [];
}

/** A check that errored (host unreachable, handshake failed) observed nothing about the target's security. */
export function isIncompleteCheck(vulnerability: string, evidence: Rec): boolean {
  return Boolean(evidence.error) && /(failed|not reachable|unreachable|timed? ?out)/i.test(vulnerability);
}

export function describeFinding(finding: { vulnerability: string; description?: string; endpoint?: string }, evidence: Rec): string {
  // Some modules store the title again as the description, which explains nothing.
  const repeatsTitle = finding.description?.trim() === finding.vulnerability;
  if (!repeatsTitle && !isGenericDescription(finding.description)) return String(finding.description);
  const where = finding.endpoint || 'the target';
  const headers = missingHeaders(evidence);
  if (headers.length) {
    return `The response from ${where} does not set ${headers.length === 1 ? 'this security header' : `these ${headers.length} security headers`}: ${headers.join(', ')}.`;
  }
  const detail = evidence.detail || evidence.error || evidence.message;
  if (typeof detail === 'string' && detail) return `${where}: ${detail}`;
  if (typeof evidence.issue === 'string' && evidence.issue) return `${where}: ${evidence.issue.replace(/_/g, ' ')}.`;
  return `The scanner reported ${humanizeVulnerability(finding.vulnerability).toLowerCase()} on ${where}. It recorded no further explanation, so check the evidence below.`;
}

/** Scanner bookkeeping: useful for debugging, noise when triaging. */
const INTERNAL_EVIDENCE = new Set([
  'attack_proof', 'exploitdb_guided_verification', 'waf_fingerprint', 'rate_limited',
  'ai_selected_exploitdb_candidate', 'raw_finding_id', 'module_id',
]);
/** Shown elsewhere on the page. */
const SHOWN_ELSEWHERE = new Set([
  'cwe', 'owasp', 'confidence', 'version_match', 'llm_verdict', 'llm_reason', 'llm_confidence', 'poc',
  'headers', 'status_code', 'response_status', 'body_sample', 'missing_headers', 'remediation',
]);

export function splitEvidence(evidence: Rec): { main: [string, unknown][]; internal: Rec } {
  const present = Object.entries(evidence).filter(([, v]) => v !== null && v !== undefined && v !== '');
  return {
    main: present.filter(([k]) => !INTERNAL_EVIDENCE.has(k) && !SHOWN_ELSEWHERE.has(k)),
    internal: Object.fromEntries(present.filter(([k]) => INTERNAL_EVIDENCE.has(k))),
  };
}

export function headerLines(headers: unknown): string {
  if (!headers || typeof headers !== 'object') return '';
  return Object.entries(headers as Rec).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join('\n');
}
