import { DemoBadge } from '../badges';
import { Breadcrumbs } from './Breadcrumbs';

/**
 * Standard page header with title, subtitle, breadcrumbs, mandatory DemoBadge, and actions (§9).
 * @param {{
 *   title: string,
 *   subtitle?: string,
 *   breadcrumbs?: Array<{ label: string, to?: string }>,
 *   demo?: boolean,
 *   actions?: import('react').ReactNode
 * }} props
 */
export function PageHeader({ title, subtitle, breadcrumbs = [], demo = true, actions = null }) {
  return (
    <div className="mb-5 flex flex-col gap-3 border-b border-border pb-4 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0 space-y-1">
        {breadcrumbs.length > 0 && <Breadcrumbs items={breadcrumbs} />}
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-text-primary">{title}</h1>
          {demo && <DemoBadge />}
        </div>
        {subtitle && <p className="text-xs text-text-secondary">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}
