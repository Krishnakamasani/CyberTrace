import { Fingerprint, Globe, Link2, Mail, Network } from 'lucide-react';

const TYPE_META = {
  ipv4: { label: 'IPv4', Icon: Network, cls: 'bg-accent-primary/10 text-accent-primary border-accent-primary/30' },
  ipv6: { label: 'IPv6', Icon: Network, cls: 'bg-accent-primary/10 text-accent-primary border-accent-primary/30' },
  domain: { label: 'DOMAIN', Icon: Globe, cls: 'bg-accent-secondary/15 text-accent-secondary border-accent-secondary/35' },
  url: { label: 'URL', Icon: Link2, cls: 'bg-warning/10 text-warning border-warning/35' },
  md5: { label: 'MD5', Icon: Fingerprint, cls: 'bg-bg-elevated text-text-primary border-border' },
  sha1: { label: 'SHA1', Icon: Fingerprint, cls: 'bg-bg-elevated text-text-primary border-border' },
  sha256: { label: 'SHA256', Icon: Fingerprint, cls: 'bg-bg-elevated text-text-primary border-border' },
  email: { label: 'EMAIL', Icon: Mail, cls: 'bg-success/10 text-success border-success/35' },
};

/**
 * Displays a canonical IOC type badge with monospace label and icon.
 * @param {{ type: string, className?: string }} props
 */
export function IOCBadge({ type, className = '' }) {
  const key = String(type || '').toLowerCase();
  const meta = TYPE_META[key] || {
    label: String(type || 'IOC').toUpperCase(),
    Icon: Globe,
    cls: 'bg-bg-elevated text-text-secondary border-border',
  };
  const { Icon } = meta;

  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium uppercase ${meta.cls} ${className}`}
    >
      <Icon size={14} aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  );
}
