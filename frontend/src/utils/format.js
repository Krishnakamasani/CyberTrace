/**
 * Date/number formatting utilities with UTC toggle awareness.
 */

export function formatTimestamp(isoString, useUtc = false) {
  if (!isoString) return '—';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return String(isoString);

  if (useUtc) {
    return `${date.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
  }
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(date);
}

export function formatRelativeTime(isoString, referenceNowIso) {
  if (!isoString) return '—';
  const target = new Date(isoString).getTime();
  const now = referenceNowIso ? new Date(referenceNowIso).getTime() : Date.now();
  const diffSec = Math.round((now - target) / 1000);
  if (diffSec < 60) return `${Math.max(0, diffSec)}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  return `${Math.round(diffHr / 24)}d ago`;
}

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatPercent(value01) {
  return `${Math.round(Math.max(0, Math.min(1, Number(value01) || 0)) * 100)}%`;
}
