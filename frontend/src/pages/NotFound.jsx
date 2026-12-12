import { Link } from 'react-router-dom';
import { Compass, ShieldAlert } from 'lucide-react';
import { ROUTES } from '../config/routes';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { DemoBadge } from '../components/badges';

export default function NotFound() {
  useDocumentTitle('404 Not Found');

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-bg-base px-4 text-center text-text-primary">
      <div className="max-w-md rounded-lg border border-border bg-bg-card p-6 shadow-xl">
        <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-full border border-warning/40 bg-warning/10 text-warning">
          <ShieldAlert size={24} aria-hidden="true" />
        </div>
        <div className="flex items-center justify-center gap-2">
          <span className="font-mono text-xs font-semibold uppercase tracking-wider text-text-secondary">
            HTTP 404
          </span>
          <DemoBadge />
        </div>
        <h1 className="mt-2 text-xl font-semibold text-text-primary">Route not found in ThreatNexus</h1>
        <p className="mt-1.5 text-xs text-text-secondary">
          The requested SOC view or investigation path does not exist. Return to the main command dashboard to continue.
        </p>
        <div className="mt-5 flex justify-center gap-2">
          <Link
            to={ROUTES.DASHBOARD}
            className="inline-flex items-center gap-1.5 rounded-md border border-accent-primary/50 bg-accent-primary/15 px-4 py-2 text-xs font-semibold text-accent-primary transition-colors duration-150 hover:bg-accent-primary/25"
          >
            <Compass size={16} aria-hidden="true" />
            <span>Back to Dashboard</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
