const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

function isLocalHostname(hostname: string): boolean {
  return LOCAL_HOSTS.has(hostname);
}

function parseUrl(value?: string | null): URL | null {
  if (!value) return null;

  try {
    return new URL(value);
  } catch {
    return null;
  }
}

// Direct mode: the browser calls the API host in NEXT_PUBLIC_API_URL
// directly instead of going through this Next.js origin's /api rewrite.
// Enable it (NEXT_PUBLIC_API_DIRECT=true, baked at build time) when the API
// port is published and reachable from the browser — it avoids streaming
// large uploads (e.g. code-audit zips) through the Next proxy, which cut them
// off, and lets WebSockets connect straight to the API. The API must allow
// this origin in CORS with credentials (see CORS_ORIGINS).
function isDirectApiMode(): boolean {
  return process.env.NEXT_PUBLIC_API_DIRECT === 'true';
}

export function getBrowserApiOrigin(): string {
  if (typeof window === 'undefined') {
    return '';
  }

  const configuredUrl = parseUrl(process.env.NEXT_PUBLIC_API_URL);
  const browserUrl = new URL(window.location.origin);

  if (!configuredUrl) {
    return browserUrl.origin;
  }

  // In direct mode the configured API origin is reachable from the browser,
  // so use it as-is (even for localhost) rather than the Next.js proxy.
  if (isDirectApiMode()) {
    return configuredUrl.origin;
  }

  // Local API URLs are only valid inside the host/container that built the
  // frontend. Route browser traffic through this Next.js origin instead; the
  // /api rewrite forwards it to API_INTERNAL_URL from inside Docker.
  if (isLocalHostname(configuredUrl.hostname)) {
    return browserUrl.origin;
  }

  return configuredUrl.origin;
}

function trimTrailingSlash(url: string): string {
  return url.replace(/\/$/, '');
}

/**
 * Server-side calls must reach the API container directly (e.g. Docker `http://api:8000`),
 * not the Next.js port. Browser calls use same-origin `/api/v1` (rewritten by Next).
 */
export function getApiBaseUrl(): string {
  if (typeof window !== 'undefined') {
    return `${getBrowserApiOrigin()}/api/v1`;
  }

  const internal = process.env.API_INTERNAL_URL;
  if (internal && internal.trim()) {
    return `${trimTrailingSlash(internal.trim())}/api/v1`;
  }
  const publicUrl = process.env.NEXT_PUBLIC_API_URL;
  if (publicUrl && publicUrl.trim()) {
    return `${trimTrailingSlash(publicUrl.trim())}/api/v1`;
  }
  return 'http://127.0.0.1:8000/api/v1';
}

export function getWebSocketBaseUrl(): string {
  if (typeof window !== 'undefined') {
    const browserOrigin = getBrowserApiOrigin();
    return browserOrigin.replace('http://', 'ws://').replace('https://', 'wss://');
  }

  const internal = process.env.API_INTERNAL_URL;
  if (internal && internal.trim()) {
    const u = trimTrailingSlash(internal.trim());
    return u.replace('http://', 'ws://').replace('https://', 'wss://');
  }
  const ws = process.env.NEXT_PUBLIC_WS_URL;
  if (ws && ws.trim()) {
    return ws.trim().replace('http://', 'ws://').replace('https://', 'wss://');
  }
  return 'ws://127.0.0.1:8000';
}
