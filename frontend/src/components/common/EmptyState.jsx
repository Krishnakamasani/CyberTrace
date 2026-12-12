import { Inbox } from 'lucide-react';

/**
 * Standard empty state panel for filtered tables, charts, or collections.
 * @param {{ title?: string, description?: string, action?: import('react').ReactNode, icon?: import('react').ComponentType<{size?: number, className?: string}> }} props
 */
export function EmptyState({
  title = 'No matching records',
  description = 'Adjust your search query, filters, or date range to inspect synthetic ThreatNexus records.',
  action = null,
  icon: Icon = Inbox,
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border bg-bg-surface/60 px-6 py-10 text-center">
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-border bg-bg-card text-text-secondary">
        <Icon size={20} aria-hidden="true" />
      </div>
      <h3 className="text-sm font-semibold text-text-primary">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-text-secondary">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
