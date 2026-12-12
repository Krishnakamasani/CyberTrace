import { AlertTriangle, CheckCircle2, Info, ShieldAlert, X } from 'lucide-react';
import { useToast } from '../../context/ToastContext';

const TONE_META = {
  info: { Icon: Info, cls: 'border-accent-primary/50 text-accent-primary' },
  success: { Icon: CheckCircle2, cls: 'border-success/50 text-success' },
  warning: { Icon: AlertTriangle, cls: 'border-warning/50 text-warning' },
  critical: { Icon: ShieldAlert, cls: 'border-critical/50 text-critical' },
};

/**
 * Accessible live-region toast viewport (§11).
 */
export function ToastViewport() {
  const { toasts, removeToast } = useToast();

  return (
    <div
      className="pointer-events-none fixed right-4 bottom-4 z-50 flex w-full max-w-sm flex-col gap-2"
      aria-live="polite"
      aria-atomic="false"
    >
      {toasts.map((toast) => {
        const meta = TONE_META[toast.tone] || TONE_META.info;
        const { Icon } = meta;
        return (
          <div
            key={toast.id}
            role="status"
            className={`pointer-events-auto flex items-start gap-3 rounded-lg border bg-bg-elevated/95 p-3 shadow-lg backdrop-blur-sm ${meta.cls}`}
          >
            <Icon size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              {toast.title && <p className="text-xs font-semibold text-text-primary">{toast.title}</p>}
              {toast.message && <p className="mt-0.5 break-words text-xs text-text-secondary">{toast.message}</p>}
            </div>
            <button
              type="button"
              onClick={() => removeToast(toast.id)}
              aria-label="Dismiss notification"
              className="rounded p-0.5 text-text-secondary transition-colors duration-150 hover:text-text-primary"
            >
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
