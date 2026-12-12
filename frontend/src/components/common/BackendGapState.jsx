import { AlertTriangle } from 'lucide-react';

/**
 * Explicit notice panel when a frontend feature relies on a capability absent from the backend API.
 */
export function BackendGapState({
  title = 'Backend Endpoint Not Implemented',
  endpoint,
  description = 'This view requires a backend endpoint that is not yet available in FastAPI.',
  className = '',
}) {
  return (
    <div
      className={`rounded-lg border border-warning/40 bg-warning/10 p-4 text-xs text-text-primary ${className}`}
      role="status"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle size={16} className="mt-0.5 shrink-0 text-warning" aria-hidden="true" />
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-warning">BACKEND GAP</span>
            <span className="font-semibold text-text-primary">{title}</span>
          </div>
          <p className="text-text-secondary">{description}</p>
          {endpoint && (
            <p className="font-mono text-[11px] text-text-secondary">
              Missing API: <span className="text-text-primary">{endpoint}</span>
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
