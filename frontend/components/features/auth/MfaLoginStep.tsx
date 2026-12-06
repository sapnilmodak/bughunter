'use client';

import { FormEvent, useEffect, useState } from 'react';
import { LoginResponse, MfaChallenge, MfaEnrollment, mfaApi } from '@/lib/api/auth';

const message = (err: unknown) => (err as { message?: string } | null)?.message || 'Verification failed';

/** Second sign-in step: enter a code, or enrol an authenticator first when the role requires it. */
export function MfaLoginStep({
  challenge,
  onSignedIn,
  onCancel,
}: {
  challenge: MfaChallenge;
  onSignedIn: (response: LoginResponse) => void;
  onCancel: () => void;
}) {
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
  // After enrolment the session is held back until the recovery codes have been shown.
  const [finished, setFinished] = useState<(LoginResponse & { recovery_codes: string[] }) | null>(null);

  useEffect(() => {
    if (!challenge.enrollment_required) return;
    let cancelled = false;
    mfaApi
      .enrollStart(challenge.mfa_token)
      .then((data) => {
        if (!cancelled) setEnrollment(data);
      })
      .catch((err) => {
        if (!cancelled) setError(message(err));
      });
    return () => {
      cancelled = true;
    };
  }, [challenge]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (challenge.enrollment_required) {
        setFinished(await mfaApi.enrollConfirm(challenge.mfa_token, code.trim()));
      } else {
        onSignedIn(await mfaApi.verify(challenge.mfa_token, code.trim()));
      }
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  if (finished) {
    return (
      <div>
        <h2 style={{ marginTop: 0 }}>Save your recovery codes</h2>
        <p className="lead">Each code works once if you lose your authenticator. They are not shown again.</p>
        <pre className="callout" style={{ display: 'block', userSelect: 'all', marginBottom: 14 }}>
          {finished.recovery_codes.join('\n')}
        </pre>
        <button type="button" className="btn btn-primary btn-block" onClick={() => onSignedIn(finished)}>
          I saved them - continue
        </button>
      </div>
    );
  }

  return (
    <form onSubmit={submit} noValidate>
      <h2 style={{ marginTop: 0 }}>
        {challenge.enrollment_required ? 'Set up two-step sign-in' : 'Two-step sign-in'}
      </h2>
      <p className="lead">
        {challenge.enrollment_required
          ? 'Your role requires it. Add this key to an authenticator app, then enter the 6-digit code.'
          : 'Enter the 6-digit code from your authenticator app, or a recovery code.'}
      </p>
      {enrollment ? (
        <div className="callout" style={{ display: 'block', marginBottom: 14, wordBreak: 'break-all' }}>
          <div>
            Setup key: <code style={{ userSelect: 'all' }}>{enrollment.secret}</code>
          </div>
          <a href={enrollment.otpauth_uri}>Open in authenticator app</a>
        </div>
      ) : null}
      <div className="field">
        <label htmlFor="mfa-code">Code</label>
        <input
          id="mfa-code"
          className="input"
          autoComplete="one-time-code"
          autoFocus
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
      </div>
      {error ? (
        <div className="callout danger" role="alert" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}
      <button type="submit" className="btn btn-primary btn-block" disabled={busy || code.trim().length < 6}>
        {busy ? <span className="spinner" /> : null}
        Verify
      </button>
      <button type="button" className="btn btn-ghost btn-block" onClick={onCancel} style={{ marginTop: 8 }}>
        Back to sign in
      </button>
    </form>
  );
}
