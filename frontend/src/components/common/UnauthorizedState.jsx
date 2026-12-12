import { ShieldOff } from 'lucide-react';

/**
 * Distinct 403 Forbidden state (never triggers logout).
 */
export function UnauthorizedState({
  title = 'Access Restricted (403 Forbidden)',
  message = 'Your assigned SOC role does not grant permission to view or perform this action.',
}) {
  return (
    <div
      className="flex flex-col items-center justify-center rounded-lg border border-warning/40 bg-warning/10 px-6 py-8 text-center"
      role="alert"
    >
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-warning/40 bg-bg-card text-warning">
        <ShieldOff size={20} aria-hidden="true" />
      </div>
      <h3 className="text-sm font-semibold text-text-primary">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-text-secondary">{message}</p>
    </div>
  );
}
