import { useState } from 'react';
import { Outlet } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { useLocalStorage } from '../../hooks/useLocalStorage';
import { ConfirmationModal, ErrorBoundary, ToastViewport } from '../common';
import { MobileNav } from './MobileNav';
import { Navbar } from './Navbar';
import { Sidebar } from './Sidebar';

/**
 * Primary SOC shell layout with skip link, desktop collapsible sidebar, mobile drawer, navbar, and error boundary (§11 & §12).
 */
export function MainLayout() {
  const { logout } = useAuth();
  const [collapsed, setCollapsed] = useLocalStorage('tn_sidebar_collapsed', false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [logoutOpen, setLogoutOpen] = useState(false);

  return (
    <div className="flex min-h-screen bg-bg-base text-text-primary">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <div className="hidden lg:block lg:shrink-0">
        <div className="sticky top-0 h-screen">
          <Sidebar
            collapsed={Boolean(collapsed)}
            onToggleCollapse={() => setCollapsed((c) => !c)}
            onRequestLogout={() => setLogoutOpen(true)}
          />
        </div>
      </div>

      <MobileNav
        open={mobileOpen}
        onClose={() => setMobileOpen(false)}
        onRequestLogout={() => setLogoutOpen(true)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Navbar
          onOpenMobileNav={() => setMobileOpen(true)}
          onRequestLogout={() => setLogoutOpen(true)}
        />

        <main id="main-content" className="flex-1 px-4 py-5 md:px-6" tabIndex={-1}>
          <ErrorBoundary>
            <Outlet />
          </ErrorBoundary>
        </main>
      </div>

      <ConfirmationModal
        open={logoutOpen}
        title="Sign out of ThreatNexus"
        body="This will clear your synthetic demo JWT session from sessionStorage and return you to the login screen."
        confirmLabel="Sign out"
        tone="warning"
        onConfirm={async () => {
          setLogoutOpen(false);
          await logout();
        }}
        onCancel={() => setLogoutOpen(false)}
      />

      <ToastViewport />
    </div>
  );
}
