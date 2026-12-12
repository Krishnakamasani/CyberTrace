import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import { getSeverityMeta } from '../../utils/scoring/severity';

const ICONS = {
  CheckCircle2,
  Info,
  AlertTriangle,
  ShieldAlert,
};

/**
 * Displays a numeric IOC/Incident risk score (0-100) paired with severity icon and band label.
 * @param {{ score: number, showLevel?: boolean, className?: string }} props
 */
export function RiskBadge({ score, showLevel = true, className = '' }) {
  const num = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  const meta = getSeverityMeta(num);
  const Icon = ICONS[meta.iconName] || Info;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-semibold tabular-nums ${meta.bgClass} ${meta.textClass} ${meta.borderClass} ${className}`}
      title={`Risk Score ${num}/100 (${meta.level})`}
    >
      <Icon size={14} aria-hidden="true" />
      <span>{num}</span>
      {showLevel && <span className="uppercase tracking-wide">{meta.level}</span>}
    </span>
  );
}
