import { useState } from 'react';
import { BarChart3, Table2 } from 'lucide-react';
import { DemoBadge } from '../badges';

/**
 * Standard chart container with mandatory DemoBadge, interactive legend slot, and accessible "View as table" toggle (§10 & §11).
 * @param {{
 *   title: string,
 *   subtitle?: string,
 *   demo?: boolean,
 *   legend?: import('react').ReactNode,
 *   actions?: import('react').ReactNode,
 *   tableData?: object[],
 *   tableColumns?: Array<{ key: string, label: string }>,
 *   children: import('react').ReactNode
 * }} props
 */
export function ChartCard({
  title,
  subtitle,
  demo = true,
  legend = null,
  actions = null,
  tableData = null,
  tableColumns = null,
  children,
}) {
  const [asTable, setAsTable] = useState(false);
  const canToggleTable = Array.isArray(tableData) && Array.isArray(tableColumns) && tableColumns.length > 0;

  return (
    <section className="rounded-lg border border-border bg-bg-card p-4">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold text-text-primary">{title}</h2>
            {demo && <DemoBadge />}
          </div>
          {subtitle && <p className="mt-0.5 text-xs text-text-secondary">{subtitle}</p>}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {actions}
          {canToggleTable && (
            <button
              type="button"
              onClick={() => setAsTable((v) => !v)}
              aria-pressed={asTable}
              className="inline-flex items-center gap-1 rounded border border-border bg-bg-surface px-2 py-1 text-[11px] font-medium text-text-secondary transition-colors duration-150 hover:border-accent-primary/60 hover:text-text-primary"
            >
              {asTable ? <BarChart3 size={14} aria-hidden="true" /> : <Table2 size={14} aria-hidden="true" />}
              <span>{asTable ? 'View as chart' : 'View as table'}</span>
            </button>
          )}
        </div>
      </div>

      {legend && !asTable && <div className="mb-3">{legend}</div>}

      {asTable && canToggleTable ? (
        <div className="max-h-64 overflow-auto rounded border border-border">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="sticky top-0 border-b border-border bg-bg-surface text-[11px] uppercase text-text-secondary">
              <tr>
                {tableColumns.map((col) => (
                  <th key={col.key} scope="col" className="px-3 py-2">
                    {col.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border/70">
              {tableData.map((row, idx) => (
                <tr key={idx} className="hover:bg-bg-surface/60">
                  {tableColumns.map((col) => (
                    <td key={col.key} className="px-3 py-1.5 font-mono text-xs text-text-primary">
                      {row[col.key] ?? '—'}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="w-full">{children}</div>
      )}
    </section>
  );
}
