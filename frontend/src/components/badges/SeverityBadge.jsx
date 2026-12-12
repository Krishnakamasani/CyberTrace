import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import { getSeverityMeta } from '../../utils/scoring/severity';

const ICONS = {
  CheckCircle2,
  Info,
  AlertTriangle,
  ShieldAlert,
};

/**
 * Displays a severity level badge paired with an icon and text label.
 * @param {{ level: 'LOW'|'MEDIUM'|'HIGH'|'CRITICAL'|string, className?: string }} props
 */
export function SeverityBadge({ level, className = '' }) {
  const meta = getSeverityMeta(level);
  const Icon = ICONS[meta.iconName] || Info;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${meta.bgClass} ${meta.textClass} ${meta.borderClass} ${className}`}
    >
      <Icon size={14} aria-hidden="true" />
      <span>{meta.level}</span>
    </span>
  );
}
