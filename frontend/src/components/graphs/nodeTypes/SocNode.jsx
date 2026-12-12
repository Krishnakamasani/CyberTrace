import { Handle, Position } from '@xyflow/react';
import {
  Activity,
  Cpu,
  Globe2,
  Radar,
  Server,
  ShieldAlert,
  User as UserIcon,
} from 'lucide-react';
import { getSeverityMeta } from '../../../utils/scoring/severity';

const ENTITY_STYLES = {
  IOC: {
    Icon: Radar,
    shapeCls: 'rounded-lg',
    accentBorder: 'border-critical/60',
    tagCls: 'bg-critical/15 text-critical',
  },
  Asset: {
    Icon: Server,
    shapeCls: 'rounded-md',
    accentBorder: 'border-warning/60',
    tagCls: 'bg-warning/15 text-warning',
  },
  User: {
    Icon: UserIcon,
    shapeCls: 'rounded-full',
    accentBorder: 'border-accent-primary/60',
    tagCls: 'bg-accent-primary/15 text-accent-primary',
  },
  Event: {
    Icon: Activity,
    shapeCls: 'rounded-md',
    accentBorder: 'border-accent-secondary/60',
    tagCls: 'bg-accent-secondary/15 text-accent-secondary',
  },
  Incident: {
    Icon: ShieldAlert,
    shapeCls: 'rounded-lg',
    accentBorder: 'border-critical/70',
    tagCls: 'bg-critical/20 text-critical',
  },
  ThreatIntel: {
    Icon: Globe2,
    shapeCls: 'rounded-md',
    accentBorder: 'border-accent-secondary/60',
    tagCls: 'bg-accent-secondary/15 text-accent-secondary',
  },
  Technique: {
    Icon: Cpu,
    shapeCls: 'rounded-md',
    accentBorder: 'border-accent-primary/60',
    tagCls: 'bg-accent-primary/15 text-accent-primary',
  },
};

/**
 * Custom React Flow node with distinct icon, shape, severity border, and keyboard focusability (§9.6 & §9.7).
 */
export function SocNode({ data, selected }) {
  const style = ENTITY_STYLES[data?.entityType] || ENTITY_STYLES.IOC;
  const { Icon } = style;
  const sevMeta = getSeverityMeta(data?.severity || 'MEDIUM');
  const dimmed = Boolean(data?.dimmed);

  return (
    <div
      className={`min-w-[185px] max-w-[235px] border bg-bg-card px-3 py-2.5 text-left shadow-md transition-opacity duration-150 ${
        style.shapeCls
      } ${selected ? 'border-2 border-accent-primary ring-2 ring-accent-primary/30' : style.accentBorder} ${
        dimmed ? 'opacity-25' : 'opacity-100'
      }`}
    >
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-border !bg-accent-primary" />
      <div className="flex items-center justify-between gap-2">
        <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${style.tagCls}`}>
          <Icon size={14} aria-hidden="true" />
          <span>{data?.entityType || 'Node'}</span>
        </span>
        {data?.severity && (
          <span className={`font-mono text-[10px] font-semibold ${sevMeta.textClass}`}>
            {sevMeta.level}
          </span>
        )}
      </div>

      <div className="mt-1.5 truncate font-mono text-xs font-semibold text-text-primary" title={data?.label}>
        {data?.label}
      </div>
      {data?.sublabel && (
        <div className="mt-0.5 truncate text-[11px] text-text-secondary" title={data.sublabel}>
          {data.sublabel}
        </div>
      )}
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-border !bg-accent-primary" />
    </div>
  );
}
