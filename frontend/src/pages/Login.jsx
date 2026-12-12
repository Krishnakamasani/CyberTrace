import { useRef, useState } from 'react';
import { Navigate, useNavigate, useSearchParams } from 'react-router-dom';
import { Eye, EyeOff, KeyRound, Shield } from 'lucide-react';
import { env } from '../config/env';
import { ROUTES } from '../config/routes';
import { useAuth } from '../context/AuthContext';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { DemoBadge } from '../components/badges';
import { Spinner } from '../components/common';

const DEMO_USERS = [
  { role: 'ADMIN', email: 'admin@threatnexus.demo', pass: 'Admin#Demo1', desc: 'Full console + API settings + audit log' },
  { role: 'ANALYST', email: 'analyst@threatnexus.demo', pass: 'Analyst#Demo1', desc: 'Investigations, lifecycle transitions, reports' },
  { role: 'RESPONDER', email: 'responder@threatnexus.demo', pass: 'Responder#Demo1', desc: 'Containment actions & evidence custody' },
  { role: 'VIEWER', email: 'viewer@threatnexus.demo', pass: 'Viewer#Demo1', desc: 'Read-only SOC visibility' },
];

export default function Login() {
  useDocumentTitle('Sign In');
  const { isAuthenticated, login } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [email, setEmail] = useState(env.useDemoData ? 'analyst@threatnexus.demo' : '');
  const [password, setPassword] = useState(env.useDemoData ? 'Analyst#Demo1' : '');
  const [showPassword, setShowPassword] = useState(false);
  const [errors, setErrors] = useState({});
  const [authError, setAuthError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const emailRef = useRef(null);
  const passwordRef = useRef(null);

  if (isAuthenticated) {
    const nextRaw = searchParams.get('next');
    const target = nextRaw && nextRaw.startsWith('/') ? nextRaw : ROUTES.DASHBOARD;
    return <Navigate to={target} replace />;
  }

  const reasonExpired = searchParams.get('reason') === 'expired';

  const validate = () => {
    const nextErrors = {};
    const trimmedEmail = email.trim();
    if (!trimmedEmail) {
      nextErrors.email = 'Email address or username is required.';
    }

    if (!password) {
      nextErrors.password = 'Password is required.';
    } else if (password.length < 8) {
      nextErrors.password = 'Password must be at least 8 characters.';
    }

    setErrors(nextErrors);
    if (nextErrors.email) {
      emailRef.current?.focus();
      return false;
    }
    if (nextErrors.password) {
      passwordRef.current?.focus();
      return false;
    }
    return true;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setAuthError('');
    if (!validate()) return;

    setSubmitting(true);
    try {
      await login({ email: email.trim(), password });
      const nextRaw = searchParams.get('next');
      const target = nextRaw && nextRaw.startsWith('/') ? nextRaw : ROUTES.DASHBOARD;
      navigate(target, { replace: true });
    } catch (err) {
      setAuthError(err?.message || 'Invalid credentials.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-bg-base px-4 py-8 text-text-primary">
      <div className="w-full max-w-md rounded-lg border border-border bg-bg-card p-6 shadow-2xl">
        <div className="mb-5 flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-accent-primary/40 bg-accent-primary/15 text-accent-primary">
              <Shield size={20} aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-text-primary">ThreatNexus SOC</h1>
              <p className="text-xs text-text-secondary">IOC Detection • Investigation • Digital Forensics</p>
            </div>
          </div>
          {env.useDemoData && <DemoBadge />}
        </div>

        {reasonExpired && (
          <div className="mb-4 rounded border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning" role="status">
            Your session expired. Sign in again to continue.
          </div>
        )}

        {authError && (
          <div className="mb-4 rounded border border-critical/40 bg-critical/10 px-3 py-2 text-xs text-critical" role="alert">
            {authError}
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate className="space-y-4">
          <div>
            <label htmlFor="login-email" className="mb-1 block text-xs font-medium text-text-primary">
              Email or Username
            </label>
            <input
              ref={emailRef}
              id="login-email"
              type="text"
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@threatnexus.local"
              aria-invalid={Boolean(errors.email)}
              aria-describedby={errors.email ? 'login-email-err' : undefined}
              className="w-full rounded-md border border-border bg-bg-surface px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            />
            {errors.email && (
              <p id="login-email-err" className="mt-1 text-[11px] text-critical">
                {errors.email}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="login-password" className="mb-1 block text-xs font-medium text-text-primary">
              Password
            </label>
            <div className="relative">
              <input
                ref={passwordRef}
                id="login-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-invalid={Boolean(errors.password)}
                aria-describedby={errors.password ? 'login-pass-err' : undefined}
                className="w-full rounded-md border border-border bg-bg-surface py-2 pr-9 pl-3 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((s) => !s)}
                aria-pressed={showPassword}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-1 text-text-secondary hover:text-text-primary"
              >
                {showPassword ? <EyeOff size={14} aria-hidden="true" /> : <Eye size={14} aria-hidden="true" />}
              </button>
            </div>
            {errors.password && (
              <p id="login-pass-err" className="mt-1 text-[11px] text-critical">
                {errors.password}
              </p>
            )}
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="flex w-full items-center justify-center gap-2 rounded-md border border-accent-primary/60 bg-accent-primary px-4 py-2 text-xs font-semibold text-bg-base transition-colors duration-150 hover:bg-accent-primary/90 disabled:opacity-60"
          >
            {submitting ? <Spinner label="Authenticating..." /> : 'Sign In to Console'}
          </button>
        </form>

        {env.useDemoData && (
          <div className="mt-5 rounded-md border border-border bg-bg-surface/70 p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
                <KeyRound size={14} aria-hidden="true" />
                Demo Accounts (DEMO)
              </span>
              <span className="text-[10px] text-text-secondary">Click to autofill</span>
            </div>
            <div className="space-y-1.5">
              {DEMO_USERS.map((u) => (
                <button
                  key={u.role}
                  type="button"
                  onClick={() => {
                    setEmail(u.email);
                    setPassword(u.pass);
                    setErrors({});
                    setAuthError('');
                  }}
                  className="flex w-full items-center justify-between rounded border border-border/80 bg-bg-card px-2.5 py-1.5 text-left text-[11px] transition-colors duration-150 hover:border-accent-primary"
                >
                  <div>
                    <span className="font-mono font-semibold text-accent-primary">{u.role}</span>
                    <span className="ml-2 text-text-secondary">{u.email}</span>
                  </div>
                  <span className="hidden text-[10px] text-text-secondary sm:inline">{u.desc}</span>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
