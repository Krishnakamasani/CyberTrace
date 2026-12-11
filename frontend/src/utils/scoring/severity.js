import { SEVERITY_BANDS } from '../../config/scoringConfig';

/**
 * Single source of severity mapping across badges, charts, and tables.
 */
export const SEVERITY_META = {
  LOW: {
    level: 'LOW',
    label: 'Low',
    token: 'success',
    colorVar: 'var(--tn-success)',
    textClass: 'text-success',
    bgClass: 'bg-success/15',
    borderClass: 'border-success/40',
    barClass: 'bg-success',
    iconName: 'CheckCircle2',
  },
  MEDIUM: {
    level: 'MEDIUM',
    label: 'Medium',
    token: 'accent-primary',
    colorVar: 'var(--tn-accent-primary)',
    textClass: 'text-accent-primary',
    bgClass: 'bg-accent-primary/15',
    borderClass: 'border-accent-primary/40',
    barClass: 'bg-accent-primary',
    iconName: 'Info',
  },
  HIGH: {
    level: 'HIGH',
    label: 'High',
    token: 'warning',
    colorVar: 'var(--tn-warning)',
    textClass: 'text-warning',
    bgClass: 'bg-warning/15',
    borderClass: 'border-warning/40',
    barClass: 'bg-warning',
    iconName: 'AlertTriangle',
  },
  CRITICAL: {
    level: 'CRITICAL',
    label: 'Critical',
    token: 'critical',
    colorVar: 'var(--tn-critical)',
    textClass: 'text-critical',
    bgClass: 'bg-critical/15',
    borderClass: 'border-critical/40',
    barClass: 'bg-critical',
    iconName: 'ShieldAlert',
  },
};

/**
 * Resolve severity band level from a numeric score 0..100.
 * @param {number} score
 * @returns {'LOW'|'MEDIUM'|'HIGH'|'CRITICAL'}
 */
export function getSeverityLevel(score) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  for (const band of SEVERITY_BANDS) {
    if (clamped >= band.min && clamped <= band.max) {
      return band.level;
    }
  }
  return clamped >= 75 ? 'CRITICAL' : 'LOW';
}

/**
 * Get visual metadata for a severity string or numeric score.
 * @param {string|number} levelOrScore
 */
export function getSeverityMeta(levelOrScore) {
  const level =
    typeof levelOrScore === 'number'
      ? getSeverityLevel(levelOrScore)
      : String(levelOrScore || 'LOW').toUpperCase();
  return SEVERITY_META[level] || SEVERITY_META.LOW;
}
