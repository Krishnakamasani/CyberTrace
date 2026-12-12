import { NavLink, Link } from 'react-router-dom';
import {
  BarChart3,
  ChevronLeft,
  ChevronRight,
  FileText,
  GitBranch,
  Globe2,
  Grid3x3,
  LayoutDashboard,
  Lock,
  LogOut,
  Microscope,
  Radar,
  SearchCode,
  Settings,
  Share2,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { ROUTES, SIDEBAR_GROUPS } from '../../config/routes';
import { useAuth } from '../../context/AuthContext';

const ICONS = {
  LayoutDashboard,
  ShieldAlert,
  SearchCode,
  Radar,
  Globe2,
  Share2,
  GitBranch,
  Grid3x3,
  Microscope,
  Lock,
  BarChart3,
  FileText,
  Settings,
};

/**
 * Collapsible desktop navigation sidebar (§12).
 * @param {{ collapsed: boolean, onToggleCollapse: () => void, onRequestLogout: () => void, onNavigate?: () => void, isMobileDrawer?: boolean }} props
 */
export function Sidebar({
  collapsed = false,
  onToggleCollapse,
  onRequestLogout,
  onNavigate,
  isMobileDrawer = false,
}) {
  const { user } = useAuth();

  return (
    <aside
      aria-label="Primary navigation"
      className={`flex h-full flex-col border-r border-border bg-bg-sidebar transition-[width] duration-150 ${
        collapsed && !isMobileDrawer ? 'w-[68px]' : 'w-64'
      }`}
    >
      <div className="flex h-14 items-center justify-between border-b border-border px-3">
        <Link
          to={ROUTES.DASHBOARD}
          onClick={onNavigate}
          className="flex min-w-0 items-center gap-2.5 text-text-primary"
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-accent-primary/40 bg-accent-primary/15 text-accent-primary">
            <Shield size={16} aria-hidden="true" />
          </div>
          {(!collapsed || isMobileDrawer) && (
            <div className="min-w-0">
              <span className="block truncate text-sm font-semibold tracking-tight">ThreatNexus</span>
              <span className="block truncate font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                SOC Platform
              </span>
            </div>
          )}
        </Link>

        {!isMobileDrawer && (
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="rounded p-1 text-text-secondary transition-colors duration-150 hover:bg-bg-elevated hover:text-text-primary"
          >
            {collapsed ? <ChevronRight size={16} aria-hidden="true" /> : <ChevronLeft size={16} aria-hidden="true" />}
          </button>
        )}
      </div>

      <nav className="flex-1 space-y-4 overflow-y-auto px-2.5 py-3">
        {SIDEBAR_GROUPS.map((group) => (
          <div key={group.id}>
            {(!collapsed || isMobileDrawer) && (
              <div className="mb-1 px-2 text-[10px] font-semibold uppercase tracking-widest text-text-secondary/80">
                {group.label}
              </div>
            )}
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = ICONS[item.icon] || LayoutDashboard;
                return (
                  <li key={item.path}>
                    <NavLink
                      to={item.path}
                      onClick={onNavigate}
                      title={collapsed && !isMobileDrawer ? item.label : undefined}
                      className={({ isActive }) =>
                        `flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors duration-150 ${
                          isActive
                            ? 'border border-accent-primary/30 bg-accent-primary/15 text-accent-primary'
                            : 'border border-transparent text-text-secondary hover:bg-bg-elevated/70 hover:text-text-primary'
                        }`
                      }
                    >
                      {({ isActive }) => (
                        <>
                          <Icon size={16} className="shrink-0" aria-hidden="true" />
                          {(!collapsed || isMobileDrawer) && (
                            <span className="truncate" aria-current={isActive ? 'page' : undefined}>
                              {item.label}
                            </span>
                          )}
                        </>
                      )}
                    </NavLink>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="border-t border-border p-2.5">
        <div className="flex items-center gap-2.5 rounded-md border border-border/70 bg-bg-surface/70 p-2">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-accent-secondary/20 font-mono text-xs font-semibold text-accent-secondary">
            {user?.avatarInitials || 'AN'}
          </div>
          {(!collapsed || isMobileDrawer) && (
            <div className="min-w-0 flex-1">
              <Link
                to={ROUTES.SETTINGS}
                onClick={onNavigate}
                className="block truncate text-xs font-semibold text-text-primary hover:text-accent-primary"
              >
                {user?.username || 'analyst01'}
              </Link>
              <span className="block truncate font-mono text-[10px] uppercase text-text-secondary">
                {user?.role || 'ANALYST'}
              </span>
            </div>
          )}
          <button
            type="button"
            onClick={onRequestLogout}
            aria-label="Sign out"
            title="Sign out"
            className="rounded p-1 text-text-secondary transition-colors duration-150 hover:bg-bg-elevated hover:text-critical"
          >
            <LogOut size={16} aria-hidden="true" />
          </button>
        </div>
      </div>
    </aside>
  );
}
