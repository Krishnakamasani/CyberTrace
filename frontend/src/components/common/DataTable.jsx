import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import { handleTableRowKeyDown } from '../../utils/a11y';
import { EmptyState } from './EmptyState';
import { ErrorState } from './ErrorState';
import { Pagination } from './Pagination';

/**
 * Reusable accessible SOC DataTable (§10 & §11).
 * Horizontal overflow is isolated inside the card container.
 * @param {{
 *   columns: Array<{ key: string, label: string, sortable?: boolean, align?: 'left'|'right', render?: (row: object) => import('react').ReactNode, className?: string }>,
 *   rows: object[],
 *   loading?: boolean,
 *   error?: object|string|null,
 *   onRetry?: () => void,
 *   emptyState?: import('react').ReactNode,
 *   sort?: { sortBy: string, sortDir: 'asc'|'desc' },
 *   onSortChange?: (next: { sortBy: string, sortDir: 'asc'|'desc' }) => void,
 *   pagination?: { page: number, pageSize: number, total: number, onPageChange: (p: number) => void, onPageSizeChange?: (s: number) => void },
 *   onRowClick?: (row: object) => void,
 *   rowKey?: string | ((row: object) => string),
 *   density?: 'compact'|'normal',
 *   selectable?: boolean,
 *   selectedKeys?: string[],
 *   onSelectionChange?: (keys: string[]) => void,
 *   ariaLabel?: string
 * }} props
 */
export function DataTable({
  columns = [],
  rows = [],
  loading = false,
  error = null,
  onRetry,
  emptyState,
  sort,
  onSortChange,
  pagination,
  onRowClick,
  rowKey = 'id',
  density = 'normal',
  selectable = false,
  selectedKeys = [],
  onSelectionChange,
  ariaLabel = 'Data table',
}) {
  const getKey = (row) => (typeof rowKey === 'function' ? rowKey(row) : row[rowKey]);

  const toggleSort = (colKey) => {
    if (!onSortChange) return;
    const isSame = sort?.sortBy === colKey;
    const nextDir = isSame && sort?.sortDir === 'desc' ? 'asc' : 'desc';
    onSortChange({ sortBy: colKey, sortDir: nextDir });
  };

  const allSelected = rows.length > 0 && rows.every((r) => selectedKeys.includes(getKey(r)));

  const toggleAll = () => {
    if (!onSelectionChange) return;
    if (allSelected) onSelectionChange([]);
    else onSelectionChange(rows.map(getKey));
  };

  const toggleRow = (key) => {
    if (!onSelectionChange) return;
    onSelectionChange(
      selectedKeys.includes(key) ? selectedKeys.filter((k) => k !== key) : [...selectedKeys, key]
    );
  };

  if (error) {
    return <ErrorState error={error} onRetry={onRetry} />;
  }

  if (loading) {
    return (
      <div className="animate-pulse space-y-2 rounded-lg border border-border bg-bg-card p-4" role="status" aria-label="Loading table">
        <div className="h-8 rounded bg-bg-elevated" />
        {Array.from({ length: 5 }).map((_, idx) => (
          <div key={idx} className="h-10 rounded bg-bg-elevated/60" />
        ))}
      </div>
    );
  }

  if (!rows.length) {
    return emptyState || <EmptyState />;
  }

  const padCls = density === 'compact' ? 'px-3 py-2' : 'px-4 py-2.5';

  return (
    <div className="overflow-hidden rounded-lg border border-border bg-bg-card">
      <div className="max-h-[600px] overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs" aria-label={ariaLabel}>
          <thead className="sticky top-0 z-10 border-b border-border bg-bg-surface text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
            <tr>
              {selectable && (
                <th scope="col" className={`${padCls} w-10`}>
                  <input
                    type="checkbox"
                    checked={allSelected}
                    onChange={toggleAll}
                    aria-label="Select all rows"
                    className="rounded border-border bg-bg-base accent-accent-primary"
                  />
                </th>
              )}
              {columns.map((col) => {
                const isSorted = sort?.sortBy === col.key;
                const ariaSort = col.sortable
                  ? isSorted
                    ? sort.sortDir === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                  : undefined;

                return (
                  <th
                    key={col.key}
                    scope="col"
                    aria-sort={ariaSort}
                    className={`${padCls} whitespace-nowrap ${col.align === 'right' ? 'text-right' : ''} ${col.className || ''}`}
                  >
                    {col.sortable ? (
                      <button
                        type="button"
                        onClick={() => toggleSort(col.key)}
                        className="inline-flex items-center gap-1 uppercase tracking-wider hover:text-text-primary"
                      >
                        <span>{col.label}</span>
                        {isSorted ? (
                          sort.sortDir === 'asc' ? (
                            <ArrowUp size={14} className="text-accent-primary" aria-hidden="true" />
                          ) : (
                            <ArrowDown size={14} className="text-accent-primary" aria-hidden="true" />
                          )
                        ) : (
                          <ArrowUpDown size={14} className="opacity-50" aria-hidden="true" />
                        )}
                      </button>
                    ) : (
                      col.label
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>

          <tbody className="divide-y divide-border/70">
            {rows.map((row) => {
              const key = getKey(row);
              const clickable = typeof onRowClick === 'function';
              return (
                <tr
                  key={key}
                  tabIndex={clickable ? 0 : undefined}
                  onClick={clickable ? () => onRowClick(row) : undefined}
                  onKeyDown={clickable ? (e) => handleTableRowKeyDown(e, () => onRowClick(row)) : undefined}
                  className={`transition-colors duration-150 ${
                    clickable ? 'cursor-pointer hover:bg-bg-elevated/70 focus-visible:bg-bg-elevated/80' : 'hover:bg-bg-surface/50'
                  }`}
                >
                  {selectable && (
                    <td
                      className={padCls}
                      onClick={(e) => {
                        e.stopPropagation();
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={selectedKeys.includes(key)}
                        onChange={() => toggleRow(key)}
                        aria-label={`Select row ${key}`}
                        className="rounded border-border bg-bg-base accent-accent-primary"
                      />
                    </td>
                  )}
                  {columns.map((col) => (
                    <td
                      key={col.key}
                      className={`${padCls} ${col.align === 'right' ? 'text-right' : ''} ${col.className || ''}`}
                    >
                      {col.render ? col.render(row) : row[col.key] ?? '—'}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {pagination && <Pagination {...pagination} />}
    </div>
  );
}
