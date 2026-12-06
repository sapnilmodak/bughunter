import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

/**
 * Gate dashboard routes behind the httpOnly access_token cookie set by the API
 * on login/refresh. E2E bypass is only allowed when NEXT_PUBLIC_E2E_AUTH_BYPASS=true
 * (set by frontend/playwright.config.ts webServer.env for smoke/module specs).
 * Never enable that flag in production builds.
 */
export function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  if (process.env.NEXT_PUBLIC_E2E_AUTH_BYPASS === 'true') {
    return NextResponse.next();
  }

  const accessToken = request.cookies.get('access_token')?.value;
  if (!accessToken) {
    const loginUrl = request.nextUrl.clone();
    loginUrl.pathname = '/login';
    loginUrl.searchParams.set('next', pathname);
    return NextResponse.redirect(loginUrl);
  }

  return NextResponse.next();
}

export const config = {
  matcher: [
    '/dashboard/:path*',
    '/scans/:path*',
    '/findings/:path*',
    '/reports/:path*',
    '/analytics/:path*',
    '/settings/:path*',
    '/users/:path*',
    '/integrations/:path*',
    '/authorized-targets/:path*',
    '/recon/:path*',
    '/sast/:path*',
    '/sca/:path*',
    '/secrets/:path*',
    '/cspm/:path*',
    '/container/:path*',
    '/mobile/:path*',
    '/binary-analysis/:path*',
    '/code-audit/:path*',
    '/asm/:path*',
    '/status/:path*',
    '/system/:path*',
    '/workspaces/:path*',
    '/webhooks/:path*',
    '/api-keys/:path*',
    '/sessions/:path*',
    '/files/:path*',
    '/backup/:path*',
    '/archive/:path*',
    '/retention/:path*',
    '/extensions/:path*',
    '/audits/:path*',
    '/activity/:path*',
    '/realtime/:path*',
    '/export/:path*',
    '/tools/:path*',
    '/templates/:path*',
    '/payloads/:path*',
    '/rules/:path*',
    '/schedules/:path*',
    '/analysis/:path*',
    '/saas-intake/:path*',
    '/ssdlc/:path*',
    '/scanner-intelligence/:path*',
    '/benchmarks/:path*',
    '/fp-tracking/:path*',
    '/purple-team/:path*',
    '/exploitdb/:path*',
    '/exploit-intel/:path*',
    '/poc/:path*',
    '/cve-templates/:path*',
    '/network-discovery/:path*',
    '/attack-graph/:path*',
    '/remediation/:path*',
    '/authz-diff/:path*',
    '/repo-review/:path*',
    '/notifications/:path*',
    '/search/:path*',
    '/saas-threat-models/:path*',
    '/scan-diff/:path*',
    '/oob/:path*',
    '/blast-radius/:path*',
    '/billing/:path*',
    '/platform-audit/:path*',
    '/intelligence/:path*',
    '/identity/:path*',
    '/identity-policy/:path*',
    '/reasoning/:path*',
    '/campaigns/:path*',
    '/evidence/:path*',
    '/evidence-intel/:path*',
    '/agents/:path*',
    '/redteam-ops/:path*',
    '/agent-fleet/:path*',
    '/validation/:path*',
    '/purple-ops/:path*',
    '/attack-intelligence/:path*',
    '/digital-twin/:path*',
  ],
};
