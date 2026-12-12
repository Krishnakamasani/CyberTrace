import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  CheckCheck,
  LogOut,
  Menu,
  Moon,
  Monitor,
  Search,
  Settings as SettingsIcon,
  SunMoon,
} from 'lucide-react';
import { env } from '../../config/env';
import { ROUTES } from '../../config/routes';
import { useAuth } from '../../context/AuthContext';
import { useTheme } from '../../context/ThemeContext';
import { realtimeAlerts, services } from '../../services';
import { formatRelativeTime } from '../../utils/format';
import { DemoBadge, SeverityBadge, SimulatedBadge } from '../badges';
import { Modal } from '../common';

const ROUTE_TITLES = [
  { prefix: '/dashboard', label: 'Dashboard' },
  { prefix: '/iocs/', label: 'IOC Details' },
  { prefix: '/iocs', label: 'IOC Explorer' },
  { prefix: '/threat-intelligence', label: 'Threat Intelligence' },
  { prefix: '/threat-graph', label: 'Threat Graph' },
  { prefix: '/attack-path', label: 'Attack Path' },
  { prefix: '/investigation', label: 'Investigation' },
  { prefix: '/incidents/', label: 'Incident Details' },
  { prefix: '/incidents', label: 'Incidents' },
  { prefix: '/forensics', label: 'Forensics' },
  { prefix: '/evidence', label: 'Evidence' },
  { prefix: '/mitre', label: 'MITRE ATT&CK' },
  { prefix: '/reports', label: 'Reports' },
  { prefix: '/analytics', label: 'Analytics' },
  { prefix: '/settings', label: 'Settings' },
];

/**
 * Top SOC Navbar with Ctrl/Cmd+K global search, theme switcher, simulated alerts dropdown, DemoBadge, and user menu (§12).
 * @param {{ onOpenMobileNav: () => void, onRequestLogout: () => void }} props
 */
export function Navbar({ onOpenMobileNav, onRequestLogout }) {
  const { user } = useAuth();
  const { theme, setTheme } = useTheme();
  const location = useLocation();
  const navigate = useNavigate();

  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState({ iocs: [], incidents: [], assets: [] });
  const [searching, setSearching] = useState(false);

  const [notifOpen, setNotifOpen] = useState(false);
  const [userOpen, setUserOpen] = useState(false);
  const [alerts, setAlerts] = useState(
    env.useDemoData
      ? [
          {
            id: 'RT-SEED-0001',
            title: '14 outbound HTTPS beacons from FINANCE-WKS-07 -> 185.234.72.19 (EWMA z=4.1)',
            severity: 'CRITICAL',
            incidentId: 'INC-2026-0042',
            timestamp: '2026-12-11T11:50:00.000Z',
            isSimulated: true,
            read: false,
          },
        ]
      : []
  );
  const [rtStatus, setRtStatus] = useState(realtimeAlerts.state);

  const notifRef = useRef(null);
  const userRef = useRef(null);

  // Subscribe to real-time channel
  useEffect(() => {
    realtimeAlerts.start();
    const onAlert = (event) => {
      if (event?.detail) {
        setAlerts((prev) => [event.detail, ...prev].slice(0, 12));
      }
    };
    const onStatus = (event) => {
      if (event?.detail) setRtStatus(event.detail);
    };
    realtimeAlerts.addEventListener('alert', onAlert);
    realtimeAlerts.addEventListener('status', onStatus);
    return () => {
      realtimeAlerts.removeEventListener('alert', onAlert);
      realtimeAlerts.removeEventListener('status', onStatus);
    };
  }, []);

  // Ctrl/Cmd+K shortcut for global search
  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);

  // Close popovers on outside click
  useEffect(() => {
    const onClick = (e) => {
      if (notifRef.current && !notifRef.current.contains(e.target)) setNotifOpen(false);
      if (userRef.current && !userRef.current.contains(e.target)) setUserOpen(false);
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, []);

  // Run global search across IOCs, Incidents, and Assets via services
  useEffect(() => {
    if (!searchOpen) return undefined;
    let active = true;
    const timer = setTimeout(async () => {
      const q = searchQuery.trim().toLowerCase();
      setSearching(true);
      try {
        const [iocRes, incRes] = await Promise.all([
          services.iocs.list({ search: q, pageSize: 5 }),
          services.incidents.list({ search: q, pageSize: 5 }),
        ]);
        if (!active) return;
        const assetCandidates = (incRes.rows || [])
          .flatMap((inc) => inc.assetIds || [])
          .filter((v, idx, arr) => arr.indexOf(v) === idx)
          .slice(0, 4);

        setSearchResults({
          iocs: iocRes.rows || [],
          incidents: incRes.rows || [],
          assets: assetCandidates,
        });
      } catch {
        if (active) setSearchResults({ iocs: [], incidents: [], assets: [] });
      } finally {
        if (active) setSearching(false);
      }
    }, 180);

    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [searchQuery, searchOpen]);

  const currentLabel =
    ROUTE_TITLES.find((r) => location.pathname.startsWith(r.prefix))?.label || 'Console';

  const unreadCount = alerts.filter((a) => !a.read).length;

  const cycleTheme = () => {
    const order = ['dark', 'dim', 'system'];
    const next = order[(order.indexOf(theme) + 1) % order.length];
    setTheme(next);
  };

  const ThemeIcon = theme === 'dim' ? SunMoon : theme === 'system' ? Monitor : Moon;

  return (
    <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-border bg-bg-surface/90 px-4 backdrop-blur-sm">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="rounded-md border border-border bg-bg-card p-1.5 text-text-secondary hover:text-text-primary lg:hidden"
        >
          <Menu size={16} aria-hidden="true" />
        </button>

        <div className="hidden items-center gap-2 text-xs text-text-secondary sm:flex">
          <Link to={ROUTES.DASHBOARD} className="font-medium hover:text-accent-primary">
            ThreatNexus
          </Link>
          <span aria-hidden="true">/</span>
          <span className="font-semibold text-text-primary">{currentLabel}</span>
        </div>

        {env.useDemoData && <DemoBadge className="hidden md:inline-flex" />}
        <span
          className={`hidden items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] md:inline-flex ${
            rtStatus === 'connected'
              ? 'border-success/40 bg-success/10 text-success'
              : rtStatus === 'simulated'
                ? 'border-warning/40 bg-warning/10 text-warning'
                : 'border-border bg-bg-card text-text-secondary'
          }`}
          title={
            rtStatus === 'simulated'
              ? 'Simulated demo alert bus'
              : 'Real-time WebSocket stream not implemented on backend (GAP-001)'
          }
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              rtStatus === 'connected' ? 'bg-success' : rtStatus === 'simulated' ? 'bg-warning' : 'bg-text-secondary'
            }`}
          />
          <span>{rtStatus === 'simulated' ? 'WS: DEMO' : 'WS: OFFLINE'}</span>
        </span>
      </div>

      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => setSearchOpen(true)}
          aria-label="Global search (Ctrl+K)"
          className="inline-flex items-center gap-2 rounded-md border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text-secondary transition-colors duration-150 hover:border-accent-primary/60 hover:text-text-primary"
        >
          <Search size={14} aria-hidden="true" />
          <span className="hidden sm:inline">Search IOCs, incidents, assets...</span>
          <kbd className="hidden rounded border border-border bg-bg-base px-1.5 py-0.2 font-mono text-[10px] md:inline">
            Ctrl+K
          </kbd>
        </button>

        <button
          type="button"
          onClick={cycleTheme}
          aria-label={`Theme: ${theme}. Click to switch`}
          title={`Theme: ${theme}`}
          className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-2 py-1.5 text-xs text-text-secondary transition-colors duration-150 hover:border-accent-primary/60 hover:text-text-primary"
        >
          <ThemeIcon size={16} aria-hidden="true" />
          <span className="hidden capitalize xl:inline">{theme}</span>
        </button>

        {/* Notifications */}
        <div ref={notifRef} className="relative">
          <button
            type="button"
            onClick={() => setNotifOpen((o) => !o)}
            aria-label={`Notifications (${unreadCount} unread)`}
            aria-expanded={notifOpen}
            className="relative rounded-md border border-border bg-bg-card p-1.5 text-text-secondary transition-colors duration-150 hover:border-accent-primary/60 hover:text-text-primary"
          >
            <Bell size={16} aria-hidden="true" />
            {unreadCount > 0 && (
              <span className="absolute -top-1 -right-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-critical px-1 font-mono text-[10px] font-bold text-white">
                {unreadCount}
              </span>
            )}
          </button>

          {notifOpen && (
            <div className="absolute right-0 z-40 mt-2 w-80 rounded-lg border border-border bg-bg-elevated p-3 shadow-2xl">
              <div className="mb-2 flex items-center justify-between border-b border-border pb-2">
                <div className="flex items-center gap-1.5">
                  <span className="text-xs font-semibold text-text-primary">Alert Stream</span>
                  {env.useDemoData && <SimulatedBadge />}
                </div>
                {alerts.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setAlerts((prev) => prev.map((a) => ({ ...a, read: true })))}
                    className="inline-flex items-center gap-1 text-[11px] text-accent-primary hover:underline"
                  >
                    <CheckCheck size={14} aria-hidden="true" />
                    Mark all read
                  </button>
                )}
              </div>
              <div className="max-h-72 space-y-2 overflow-y-auto">
                {alerts.length === 0 ? (
                  <p className="py-3 text-center text-[11px] text-text-secondary">
                    Real-time WebSocket stream unavailable (BACKEND GAP: <code className="font-mono">WS /api/ws/alerts</code>).
                  </p>
                ) : (
                  alerts.map((al) => (
                    <button
                      key={al.id}
                      type="button"
                      onClick={() => {
                        setAlerts((prev) =>
                          prev.map((x) => (x.id === al.id ? { ...x, read: true } : x))
                        );
                        setNotifOpen(false);
                        navigate(`/incidents/${al.incidentId || ''}`);
                      }}
                      className={`w-full rounded border p-2 text-left transition-colors duration-150 ${
                        al.read
                          ? 'border-border/60 bg-bg-surface/50 opacity-75'
                          : 'border-accent-primary/40 bg-bg-card'
                      } hover:border-accent-primary`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <SeverityBadge level={al.severity} />
                        <span className="font-mono text-[10px] text-text-secondary">
                          {formatRelativeTime(al.timestamp)}
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs text-text-primary">{al.title}</p>
                    </button>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* User Menu */}
        <div ref={userRef} className="relative">
          <button
            type="button"
            onClick={() => setUserOpen((o) => !o)}
            aria-expanded={userOpen}
            aria-label="User account menu"
            className="flex items-center gap-2 rounded-md border border-border bg-bg-card px-2 py-1 text-xs text-text-primary hover:border-accent-primary/60"
          >
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-accent-primary/20 font-mono text-[11px] font-semibold text-accent-primary">
              {user?.avatarInitials || 'AN'}
            </span>
            <span className="hidden font-medium md:inline">{user?.username || 'analyst01'}</span>
          </button>

          {userOpen && (
            <div className="absolute right-0 z-40 mt-2 w-56 rounded-lg border border-border bg-bg-elevated p-2 shadow-2xl">
              <div className="border-b border-border px-2 pb-2">
                <p className="truncate text-xs font-semibold text-text-primary">{user?.name}</p>
                <p className="truncate font-mono text-[11px] text-text-secondary">{user?.role}</p>
              </div>
              <div className="mt-1 space-y-1">
                <Link
                  to={ROUTES.SETTINGS}
                  onClick={() => setUserOpen(false)}
                  className="flex items-center gap-2 rounded px-2 py-1.5 text-xs text-text-primary hover:bg-bg-card"
                >
                  <SettingsIcon size={14} aria-hidden="true" />
                  <span>Profile &amp; Settings</span>
                </Link>
                <button
                  type="button"
                  onClick={() => {
                    setUserOpen(false);
                    onRequestLogout();
                  }}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-critical hover:bg-critical/10"
                >
                  <LogOut size={14} aria-hidden="true" />
                  <span>Sign out</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Global Search Modal */}
      <Modal
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        title="Global SOC Search"
        subtitle="Jump directly to synthetic IOCs, correlated incidents, or investigation views."
        size="md"
      >
        <div className="space-y-4">
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Try 185.234.72.19, INC-2026-0042, FINANCE-WKS-07..."
            aria-label="Global search query"
            className="w-full rounded-md border border-border bg-bg-surface px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          />

          {searching ? (
            <p className="text-xs text-text-secondary">Searching synthetic telemetry...</p>
          ) : (
            <div className="space-y-3">
              <div>
                <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
                  IOCs ({searchResults.iocs.length})
                </h3>
                <div className="space-y-1">
                  {searchResults.iocs.map((ioc) => (
                    <button
                      key={ioc.id}
                      type="button"
                      onClick={() => {
                        setSearchOpen(false);
                        navigate(`/iocs/${ioc.id}`);
                      }}
                      className="flex w-full items-center justify-between rounded border border-border/70 bg-bg-surface px-3 py-2 text-left text-xs hover:border-accent-primary"
                    >
                      <span className="font-mono text-text-primary">{ioc.normalizedValue}</span>
                      <span className="font-mono text-[11px] text-accent-primary">
                        {ioc.riskScore} {ioc.riskLevel}
                      </span>
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
                  Incidents ({searchResults.incidents.length})
                </h3>
                <div className="space-y-1">
                  {searchResults.incidents.map((inc) => (
                    <button
                      key={inc.id}
                      type="button"
                      onClick={() => {
                        setSearchOpen(false);
                        navigate(`/incidents/${inc.id}`);
                      }}
                      className="flex w-full items-center justify-between gap-2 rounded border border-border/70 bg-bg-surface px-3 py-2 text-left text-xs hover:border-accent-primary"
                    >
                      <span className="truncate text-text-primary">
                        <strong className="font-mono">{inc.incidentId}</strong> — {inc.title}
                      </span>
                      <SeverityBadge level={inc.severity} />
                    </button>
                  ))}
                </div>
              </div>

              {searchResults.assets.length > 0 && (
                <div>
                  <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
                    Related Assets
                  </h3>
                  <div className="flex flex-wrap gap-1.5">
                    {searchResults.assets.map((aid) => (
                      <button
                        key={aid}
                        type="button"
                        onClick={() => {
                          setSearchOpen(false);
                          navigate('/investigation');
                        }}
                        className="rounded border border-border bg-bg-surface px-2 py-1 font-mono text-[11px] text-text-primary hover:border-accent-primary"
                      >
                        {aid} → Investigation
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </Modal>
    </header>
  );
}
