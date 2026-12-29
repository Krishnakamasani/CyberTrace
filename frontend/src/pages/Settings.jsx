import { useEffect, useState } from 'react';
import { RefreshCw, Save } from 'lucide-react';
import { env } from '../config/env';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { RoleGate } from '../routes/RoleGate';
import { services } from '../services';
import { formatTimestamp } from '../utils/format';
import { DemoBadge } from '../components/badges';
import { BackendGapState, DataTable, ErrorState, Loading } from '../components/common';
import { PageHeader } from '../components/layout';

export default function Settings() {
  useDocumentTitle('Settings');
  const { user, loginAt, expiresAt, logout } = useAuth();
  const { theme, setTheme, useUtc, setUseUtc } = useTheme();
  const { addToast } = useToast();

  const { data, loading, error, retry } = useAsync(() => services.settings.get(user), [user?.id]);

  const [draft, setDraft] = useState({});
  const [saving, setSaving] = useState(false);
  const [remainingMin, setRemainingMin] = useState(() =>
    expiresAt ? Math.max(0, Math.round((expiresAt - Date.now()) / 60000)) : 0
  );

  const profileName = draft.profileName ?? data?.profile?.name ?? user?.name ?? '';
  const initials = draft.initials ?? data?.profile?.avatarInitials ?? user?.avatarInitials ?? '';
  const notifications = draft.notifications ?? data?.notifications ?? {
    criticalAlerts: true,
    incidentTransitions: true,
    simulatedFeedSync: false,
    minSeverity: 'HIGH',
  };
  const apiConfig = draft.apiConfig ?? data?.apiConfig ?? {
    baseUrl: '/api',
    useMocks: true,
    timeoutMs: 15000,
    maskedKey: 'tnx_••••••••3f9a',
  };
  const security = draft.security ?? data?.security ?? {
    sessionTimeoutMin: 240,
    requireReauthDestructive: true,
    utcTimestamps: false,
  };
  const simulateError = draft.simulateError ?? Boolean(data?.simulateError);

  const setProfileName = (v) => setDraft((d) => ({ ...d, profileName: v }));
  const setInitials = (v) => setDraft((d) => ({ ...d, initials: v }));
  const setNotifications = (updater) =>
    setDraft((d) => {
      const cur = d.notifications ?? data?.notifications ?? {
        criticalAlerts: true,
        incidentTransitions: true,
        simulatedFeedSync: false,
        minSeverity: 'HIGH',
      };
      return { ...d, notifications: typeof updater === 'function' ? updater(cur) : updater };
    });
  const setApiConfig = (updater) =>
    setDraft((d) => {
      const cur = d.apiConfig ?? data?.apiConfig ?? {
        baseUrl: '/api',
        useMocks: true,
        timeoutMs: 15000,
        maskedKey: 'tnx_••••••••3f9a',
      };
      return { ...d, apiConfig: typeof updater === 'function' ? updater(cur) : updater };
    });
  const setSecurity = (updater) =>
    setDraft((d) => {
      const cur = d.security ?? data?.security ?? {
        sessionTimeoutMin: 240,
        requireReauthDestructive: true,
        utcTimestamps: false,
      };
      return { ...d, security: typeof updater === 'function' ? updater(cur) : updater };
    });
  const setSimulateError = (v) => setDraft((d) => ({ ...d, simulateError: v }));

  useEffect(() => {
    const timer = setInterval(() => {
      setRemainingMin(expiresAt ? Math.max(0, Math.round((expiresAt - Date.now()) / 60000)) : 0);
    }, 30000);
    return () => clearInterval(timer);
  }, [expiresAt]);

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      await services.settings.save(
        {
          profile: { name: profileName, avatarInitials: initials },
          notifications,
          apiConfig,
          security: { ...security, utcTimestamps: useUtc },
          simulateError,
        },
        user
      );
      addToast({ title: 'Settings Saved', message: 'Preferences persisted to localStorage.', tone: 'success' });
      retry();
    } catch (err) {
      addToast({ title: 'Save Failed', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setSaving(false);
    }
  };

  const handleRotateKey = async () => {
    try {
      const res = await services.settings.rotateMockKey(user);
      setApiConfig((prev) => ({ ...prev, maskedKey: res.maskedKey }));
      const tokenDisplay = res.oneTimeToken || res.oneTimeDemoToken;
      addToast({
        title: env.useDemoData
          ? 'DEMO API Key Rotated (One-Time Synthetic Token)'
          : 'API Key Rotated (One-Time Secret)',
        message: `${tokenDisplay} — stored hashed on server; never shown again.`,
        tone: 'info',
        durationMs: 7000,
      });
      retry();
    } catch (err) {
      addToast({ title: 'Rotate Failed', message: err?.message || 'Error', tone: 'critical' });
    }
  };

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={2} rows={5} />;

  const isAdmin = user?.role === 'ADMIN';

  return (
    <form onSubmit={handleSave} className="space-y-5">
      <PageHeader
        title="Console Settings & Preferences"
        subtitle="Manage profile, SOC dark/dim theme, UTC timestamps, simulated error testing, and admin API controls"
        breadcrumbs={[{ label: 'System' }, { label: 'Settings' }]}
        actions={
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded-md border border-accent-primary/60 bg-accent-primary px-3 py-1.5 text-xs font-semibold text-bg-base hover:bg-accent-primary/90 disabled:opacity-40"
          >
            <Save size={14} aria-hidden="true" />
            <span>{saving ? 'Saving...' : 'Save Settings'}</span>
          </button>
        }
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Profile & Appearance */}
        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-text-primary">Profile &amp; Theme</h2>
            {env.useDemoData && <DemoBadge />}
          </div>
          {data?.settingsGap && (
            <BackendGapState
              title="Settings Stored Locally Only"
              endpoint={data.settingsGap}
              description="Theme, UTC, and notification preferences persist in browser localStorage; backend preference API is not implemented."
            />
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label htmlFor="prof-name" className="mb-1 block font-medium text-text-primary">
                Display Name
              </label>
              <input
                id="prof-name"
                type="text"
                value={profileName}
                onChange={(e) => setProfileName(e.target.value)}
                className="w-full rounded border border-border bg-bg-surface px-2.5 py-1.5 text-xs text-text-primary"
              />
            </div>
            <div>
              <label htmlFor="prof-init" className="mb-1 block font-medium text-text-primary">
                Initials
              </label>
              <input
                id="prof-init"
                type="text"
                maxLength={3}
                value={initials}
                onChange={(e) => setInitials(e.target.value.toUpperCase())}
                className="w-full rounded border border-border bg-bg-surface px-2.5 py-1.5 font-mono text-xs text-text-primary"
              />
            </div>
          </div>

          <div>
            <span className="mb-1.5 block font-medium text-text-primary">Theme Mode (Live Apply)</span>
            <div className="flex gap-2">
              {['dark', 'dim', 'system'].map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setTheme(mode)}
                  aria-pressed={theme === mode}
                  className={`rounded border px-3 py-1.5 capitalize ${
                    theme === mode
                      ? 'border-accent-primary bg-accent-primary/15 text-accent-primary font-semibold'
                      : 'border-border bg-bg-surface text-text-secondary'
                  }`}
                >
                  {mode}
                </button>
              ))}
            </div>
          </div>

          <label className="flex items-center justify-between rounded border border-border/70 bg-bg-surface/60 px-3 py-2 cursor-pointer">
            <span className="text-text-primary">Render timestamps in UTC instead of local timezone</span>
            <input
              type="checkbox"
              checked={useUtc}
              onChange={(e) => setUseUtc(e.target.checked)}
              className="accent-accent-primary"
            />
          </label>
        </section>

        {/* Notifications & Error Testing */}
        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-text-primary">Notifications &amp; QA Controls</h2>

          <label className="flex items-center justify-between rounded border border-border/70 bg-bg-surface/60 px-3 py-2 cursor-pointer">
            <span>Critical IOC &amp; C2 beacon alerts</span>
            <input
              type="checkbox"
              checked={notifications.criticalAlerts}
              onChange={(e) => setNotifications((n) => ({ ...n, criticalAlerts: e.target.checked }))}
              className="accent-accent-primary"
            />
          </label>

          <label className="flex items-center justify-between rounded border border-border/70 bg-bg-surface/60 px-3 py-2 cursor-pointer">
            <span>Incident lifecycle transitions</span>
            <input
              type="checkbox"
              checked={notifications.incidentTransitions}
              onChange={(e) => setNotifications((n) => ({ ...n, incidentTransitions: e.target.checked }))}
              className="accent-accent-primary"
            />
          </label>

          <label className="flex items-center justify-between rounded border border-warning/40 bg-warning/10 px-3 py-2 cursor-pointer">
            <div>
              <span className="font-semibold text-warning">Simulate Service Error (?mockError=1)</span>
              <span className="block text-[11px] text-text-secondary">
                Makes mock services reject so ErrorState and Retry flows can be verified on any page.
              </span>
            </div>
            <input
              type="checkbox"
              checked={simulateError}
              onChange={(e) => setSimulateError(e.target.checked)}
              className="accent-warning"
            />
          </label>
        </section>

        {/* Session & Security */}
        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-text-primary">Session &amp; Security</h2>
          <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
            <div className="rounded border border-border/70 bg-bg-surface p-2">
              <div className="text-text-secondary">Role</div>
              <div className="font-semibold text-accent-primary">{user?.role}</div>
            </div>
            <div className="rounded border border-border/70 bg-bg-surface p-2">
              <div className="text-text-secondary">Expiry Countdown</div>
              <div className="font-semibold text-text-primary">{remainingMin} min remaining</div>
            </div>
            <div className="col-span-2 rounded border border-border/70 bg-bg-surface p-2">
              <div className="text-text-secondary">Login Time</div>
              <div className="text-text-primary">{formatTimestamp(loginAt, useUtc)}</div>
            </div>
          </div>

          <label className="flex items-center justify-between rounded border border-border/70 bg-bg-surface/60 px-3 py-2 cursor-pointer">
            <span>Require confirmation text for destructive actions (e.g. CLOSE)</span>
            <input
              type="checkbox"
              checked={security.requireReauthDestructive}
              onChange={(e) => setSecurity((s) => ({ ...s, requireReauthDestructive: e.target.checked }))}
              className="accent-accent-primary"
            />
          </label>

          <button
            type="button"
            onClick={logout}
            className="rounded border border-critical/50 bg-critical/10 px-3 py-1.5 text-xs font-semibold text-critical hover:bg-critical/20"
          >
            {env.useDemoData ? 'Sign Out of Demo Session' : 'Sign Out'}
          </button>
        </section>

        {/* Admin-Only API Config */}
        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-text-primary">API Configuration (ADMIN Only)</h2>
            {env.useDemoData && <DemoBadge />}
          </div>

          {!env.useDemoData && data?.health && (
            <div className="rounded border border-border/70 bg-bg-surface p-2.5 font-mono text-[11px] text-text-secondary">
              Backend Health: <strong className="text-success">{data.health.status}</strong> • DB:{' '}
              <strong className="text-text-primary">{data.health.database}</strong> • Version:{' '}
              <strong className="text-text-primary">{data.health.version}</strong> • Commit:{' '}
              <strong className="text-accent-primary">{data.health.commit || 'dev'}</strong>
            </div>
          )}

          {isAdmin ? (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="api-base" className="mb-1 block font-medium text-text-primary">
                    FastAPI Base URL
                  </label>
                  <input
                    id="api-base"
                    type="text"
                    value={apiConfig.baseUrl}
                    onChange={(e) => setApiConfig((c) => ({ ...c, baseUrl: e.target.value }))}
                    className="w-full rounded border border-border bg-bg-surface px-2.5 py-1.5 font-mono text-xs text-text-primary"
                  />
                </div>
                <div>
                  <label htmlFor="api-timeout" className="mb-1 block font-medium text-text-primary">
                    Timeout (ms)
                  </label>
                  <input
                    id="api-timeout"
                    type="number"
                    value={apiConfig.timeoutMs}
                    onChange={(e) => setApiConfig((c) => ({ ...c, timeoutMs: Number(e.target.value) }))}
                    className="w-full rounded border border-border bg-bg-surface px-2.5 py-1.5 font-mono text-xs text-text-primary"
                  />
                </div>
              </div>

              {env.useDemoData ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-bg-surface p-2.5">
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-text-secondary">
                      Synthetic API Key (Always Masked)
                    </div>
                    <div className="font-mono text-xs font-semibold text-text-primary">{apiConfig.maskedKey}</div>
                  </div>
                  <RoleGate allowedRoles={['ADMIN']}>
                    <button
                      type="button"
                      onClick={handleRotateKey}
                      className="inline-flex items-center gap-1.5 rounded border border-accent-primary/50 bg-accent-primary/15 px-2.5 py-1 text-xs font-semibold text-accent-primary hover:bg-accent-primary/25"
                    >
                      <RefreshCw size={14} aria-hidden="true" />
                      <span>Rotate Mock Key</span>
                    </button>
                  </RoleGate>
                </div>
              ) : (
                <BackendGapState
                  title="Server API Key Management Unavailable"
                  endpoint="POST /api/settings/api-keys/rotate"
                  description="No backend API key management endpoint exists; interactive JWT auth is used."
                />
              )}
            </>
          ) : (
            <p className="rounded border border-border/70 bg-bg-surface/60 p-3 text-text-secondary">
              API configuration and masked key rotation are restricted to <strong>ADMIN</strong> role. Sign in as{' '}
              <code className="font-mono">admin@threatnexus.demo</code> to inspect.
            </p>
          )}
        </section>
      </div>

      {/* Admin-only Audit Log */}
      {isAdmin && (
        <section className="space-y-2">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold text-text-primary">Audit Log (ADMIN Only)</h2>
            {env.useDemoData && <DemoBadge />}
          </div>
          <DataTable
            ariaLabel="System audit log"
            density="compact"
            rowKey="id"
            rows={data?.auditLogs || []}
            columns={[
              { key: 'id', label: 'ID', render: (r) => <span className="font-mono text-text-secondary">{r.id}</span> },
              { key: 'actorName', label: 'Actor', render: (r) => <span className="font-mono text-accent-primary">{r.actorName}</span> },
              { key: 'action', label: 'Action', render: (r) => <span className="font-mono font-semibold text-text-primary">{r.action}</span> },
              { key: 'targetId', label: 'Target', render: (r) => <span className="font-mono">{r.targetId}</span> },
              { key: 'detail', label: 'Detail' },
              { key: 'timestamp', label: 'Timestamp', render: (r) => formatTimestamp(r.timestamp, useUtc) },
            ]}
          />
        </section>
      )}
    </form>
  );
}
