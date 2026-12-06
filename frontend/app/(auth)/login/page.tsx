'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Bug, Eye, EyeOff, Fingerprint, Radar, ShieldCheck, Workflow } from 'lucide-react';
import { useAuth } from '@/lib/hooks/useAuth';
import { BrandLockup, Logo } from '@/components/ui/Logo';
import { HimitsuLogo } from '@/components/ui/HimitsuLogo';
import { Petals } from '@/components/ui/Petals';
import { getApiBaseUrl } from '@/lib/api/runtime';
import { authApi, LoginResponse, MfaChallenge } from '@/lib/api/auth';
import { MfaLoginStep } from '@/components/features/auth/MfaLoginStep';

const loginSchema = z.object({
  username: z.string().min(1, 'Username is required'),
  password: z.string().min(1, 'Password is required'),
});

type LoginForm = z.infer<typeof loginSchema>;

type OidcProbe = 'checking' | 'available' | 'unavailable';

export default function LoginPage() {
  const router = useRouter();
  const { login, completeLogin, isLoading, error } = useAuth();
  const [loginError, setLoginError] = useState<string | null>(null);
  const [challenge, setChallenge] = useState<MfaChallenge | null>(null);
  const [samlAvailable, setSamlAvailable] = useState(false);
  const [showPw, setShowPw] = useState(false);
  const [oidcState, setOidcState] = useState<OidcProbe>('checking');
  const [oidcDetail, setOidcDetail] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginForm>({
    resolver: zodResolver(loginSchema),
  });

  useEffect(() => {
    let cancelled = false;
    const probe = async () => {
      try {
        const base = getApiBaseUrl().replace(/\/$/, '');
        const res = await fetch(`${base}/auth/oidc/login`, {
          method: 'GET',
          redirect: 'manual',
          credentials: 'include',
        });
        if (cancelled) return;
        // 302/303 → IdP redirect means OIDC is configured.
        if (res.status === 302 || res.status === 303 || res.type === 'opaqueredirect') {
          setOidcState('available');
          return;
        }
        if (res.status === 503) {
          let detail = 'SSO is not configured on this instance';
          try {
            const body = await res.json();
            detail = body?.detail || body?.message || detail;
          } catch {
            /* ignore */
          }
          setOidcDetail(typeof detail === 'string' ? detail : 'SSO unavailable');
          setOidcState('unavailable');
          return;
        }
        // Other success-ish responses: treat as available if not an error page.
        if (res.ok || res.status === 307 || res.status === 308) {
          setOidcState('available');
          return;
        }
        setOidcDetail(`SSO probe returned HTTP ${res.status}`);
        setOidcState('unavailable');
      } catch {
        if (!cancelled) {
          setOidcDetail('Could not reach SSO endpoint');
          setOidcState('unavailable');
        }
      }
    };
    void probe();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    authApi
      .samlStatus()
      .then((status) => setSamlAvailable(status.available))
      .catch(() => setSamlAvailable(false));

    // Back from the SAML identity provider: the API set the session cookies.
    if (new URLSearchParams(window.location.search).get('sso') !== 'saml') return;
    const finish = async () => {
      try {
        const { access_token } = await authApi.refreshToken();
        const user = await authApi.getCurrentUser();
        completeLogin({ ...user, access_token, refresh_token: '', token_type: 'bearer' });
        router.push('/dashboard');
      } catch (err: any) {
        setLoginError(err.message || 'SAML sign-in failed');
      }
    };
    void finish();
  }, [completeLogin, router]);

  const signedIn = (response: LoginResponse) => {
    completeLogin(response);
    router.push('/dashboard');
  };

  const onSubmit = async (data: LoginForm) => {
    setLoginError(null);
    try {
      const next = await login(data.username, data.password);
      if (next) {
        setChallenge(next);
        return;
      }
      router.push('/dashboard');
    } catch (err: any) {
      setLoginError(err.message || 'Login failed');
    }
  };

  // getApiBaseUrl() already ends in /api/v1.
  const oidcLoginHref = `${getApiBaseUrl().replace(/\/$/, '')}/auth/oidc/login`;
  const samlLoginHref = `${getApiBaseUrl().replace(/\/$/, '')}/auth/saml/login`;
  const shownError = loginError || error;

  return (
    <>
      <div className="auth-layout">
        <section className="auth-hero">
          <Petals count={9} subtle />
          <div className="enso-watermark" aria-hidden="true">
            <Logo size={460} title="" />
          </div>
          <div className="kanji-watermark" aria-hidden="true" lang="ja">
            探
          </div>
          <div>
            <BrandLockup size={52} sub="アナヴェシャク · Security Intelligence" />
          </div>
          <div>
            <h1>
              <span className="jp" lang="ja">
                静かに、探る。
              </span>
              See every exposure before an attacker does.
            </h1>
            <p>
              Scanning, proof-backed findings and remediation for your whole attack surface — run and
              reviewed from a single console.
            </p>
            <div className="auth-points">
              <div className="auth-point">
                <Radar size={18} /> DAST, SAST, SCA, secrets, containers and cloud posture in one place
              </div>
              <div className="auth-point">
                <ShieldCheck size={18} /> Findings carry request/response proof, so triage starts from evidence
              </div>
              <div className="auth-point">
                <Bug size={18} /> Exploit-DB enrichment and controlled PoC runs against authorised targets only
              </div>
              <div className="auth-point">
                <Workflow size={18} /> Attack graphs, purple-team runs and guided remediation
              </div>
            </div>
          </div>
          <div className="auth-maker">
            <span>A product of</span>
            <HimitsuLogo height={34} />
            <span style={{ marginLeft: 'auto' }}>© {new Date().getFullYear()} Himitsu Lab</span>
          </div>
        </section>

        <section className="auth-panel">
          <div className="auth-card">
            <div className="auth-mobile-brand">
              <BrandLockup size={38} />
            </div>
            {challenge ? (
              <MfaLoginStep challenge={challenge} onSignedIn={signedIn} onCancel={() => setChallenge(null)} />
            ) : (
            <form onSubmit={handleSubmit(onSubmit)} noValidate>
              <div className="row-hanko" style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 6 }}>
                <span className="hanko" lang="ja" aria-hidden="true">
                  探
                </span>
                <h2 style={{ margin: 0 }}>Sign in to ANAVESHAK</h2>
              </div>
              <p className="lead">Welcome back. Enter your credentials to continue.</p>

              <div className="field">
                <label htmlFor="username">Username</label>
                <input
                  id="username"
                  type="text"
                  className="input"
                  autoComplete="username"
                  autoFocus
                  {...register('username')}
                />
                {errors.username ? <span className="error">{errors.username.message}</span> : null}
              </div>

              <div className="field">
                <label htmlFor="password">Password</label>
                <div className="input-wrap">
                  <input
                    id="password"
                    type={showPw ? 'text' : 'password'}
                    className="input"
                    autoComplete="current-password"
                    style={{ paddingLeft: 12, paddingRight: 40 }}
                    {...register('password')}
                  />
                  <span className="adorn">
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm btn-icon"
                      onClick={() => setShowPw((s) => !s)}
                      title={showPw ? 'Hide characters' : 'Reveal characters'}
                      aria-pressed={showPw}
                    >
                      {showPw ? <EyeOff size={15} /> : <Eye size={15} />}
                      <span className="sr-only">{showPw ? 'Hide' : 'Reveal'}</span>
                    </button>
                  </span>
                </div>
                {errors.password ? <span className="error">{errors.password.message}</span> : null}
              </div>

              {shownError ? (
                <div className="callout danger" role="alert" style={{ marginBottom: 14 }}>
                  {shownError}
                </div>
              ) : null}

              <button type="submit" className="btn btn-primary btn-block" disabled={isLoading}>
                {isLoading ? <span className="spinner" /> : null}
                {isLoading ? 'Signing in…' : 'Sign in'}
              </button>

              <div className="divider" />

              {oidcState === 'checking' ? (
                <p className="text-center text-[12px] text-text-muted">Checking SSO availability…</p>
              ) : null}
              {oidcState === 'available' ? (
                <a href={oidcLoginHref} className="btn btn-secondary" style={{ width: '100%' }}>
                  <Fingerprint size={15} /> Continue with SSO
                </a>
              ) : null}
              {oidcState === 'unavailable' ? (
                <div role="status" className="callout" style={{ justifyContent: 'center', fontSize: 12 }}>
                  <span className="text-text-muted">
                    SSO unavailable{oidcDetail ? `: ${oidcDetail}` : ''}
                  </span>
                </div>
              ) : null}
              {samlAvailable ? (
                <a href={samlLoginHref} className="btn btn-secondary" style={{ width: '100%', marginTop: 8 }}>
                  <Fingerprint size={15} /> Continue with SAML
                </a>
              ) : null}
            </form>
            )}
          </div>
        </section>
      </div>
    </>
  );
}
