import { AlertOctagon, RotateCcw } from 'lucide-react';
import { UnauthorizedState } from './UnauthorizedState';

/**
 * Standard error state panel with retry action and distinct 403 Forbidden handling.
 */
export function ErrorState({
  error,
  onRetry,
  title = 'Unable to load ThreatNexus data',
}) {
  if (error && typeof error === 'object' && (error.status === 403 || error.kind === 'forbidden')) {
    return <UnauthorizedState message={error.message} />;
  }

  const message =
    typeof error === 'string'
      ? error
      : error?.message || 'An unexpected service error occurred while fetching telemetry.';
  const code = typeof error === 'object' && error?.code ? error.code : null;

  return (
    <div
      className="flex flex-col items-center justify-center rounded-lg border border-critical/40 bg-critical/10 px-6 py-10 text-center"
      role="alert"
    >
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-critical/40 bg-bg-card text-critical">
        <AlertOctagon size={20} aria-hidden="true" />
      </div>
      <h3 className="text-sm font-semibold text-text-primary">{title}</h3>
      <p className="mt-1 max-w-lg text-xs text-text-secondary">{message}</p>
      {code && (
        <span className="mt-2 rounded border border-critical/30 bg-bg-card px-2 py-0.5 font-mono text-[11px] text-critical">
          {code}
        </span>
      )}
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="mt-4 inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-elevated px-3 py-1.5 text-xs font-medium text-text-primary transition-colors duration-150 hover:border-accent-primary hover:text-accent-primary"
        >
          <RotateCcw size={14} aria-hidden="true" />
          <span>Retry</span>
        </button>
      )}
    </div>
  );
}
