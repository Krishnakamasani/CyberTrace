import { ChevronLeft, ChevronRight } from 'lucide-react';

/**
 * Accessible table pagination control with page size selector.
 * @param {{
 *   page: number,
 *   pageSize: number,
 *   total: number,
 *   onPageChange: (nextPage: number) => void,
 *   onPageSizeChange?: (nextSize: number) => void,
 *   pageSizes?: number[]
 * }} props
 */
export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  pageSizes = [10, 25, 50],
}) {
  const totalPages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  const current = Math.min(Math.max(1, page), totalPages);
  const start = total === 0 ? 0 : (current - 1) * pageSize + 1;
  const end = Math.min(total, current * pageSize);

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2.5 text-xs text-text-secondary">
      <div className="flex items-center gap-3">
        <span>
          Showing <strong className="font-semibold text-text-primary">{start}–{end}</strong> of{' '}
          <strong className="font-semibold text-text-primary">{total}</strong>
        </span>
        {onPageSizeChange && (
          <label className="inline-flex items-center gap-1.5">
            <span>Rows:</span>
            <select
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              aria-label="Rows per page"
              className="rounded border border-border bg-bg-surface px-1.5 py-1 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            >
              {pageSizes.map((sz) => (
                <option key={sz} value={sz}>
                  {sz}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      <div className="flex items-center gap-1.5">
        <button
          type="button"
          onClick={() => onPageChange(current - 1)}
          disabled={current <= 1}
          aria-label="Previous page"
          className="inline-flex items-center gap-1 rounded border border-border bg-bg-surface px-2 py-1 text-xs text-text-primary transition-colors duration-150 hover:border-accent-primary disabled:cursor-not-allowed disabled:opacity-40"
        >
          <ChevronLeft size={14} aria-hidden="true" />
          <span>Prev</span>
        </button>
        <span className="px-2 font-mono text-xs text-text-primary">
          {current} / {totalPages}
        </span>
        <button
          type="button"
          onClick={() => onPageChange(current + 1)}
          disabled={current >= totalPages}
          aria-label="Next page"
          className="inline-flex items-center gap-1 rounded border border-border bg-bg-surface px-2 py-1 text-xs text-text-primary transition-colors duration-150 hover:border-accent-primary disabled:cursor-not-allowed disabled:opacity-40"
        >
          <span>Next</span>
          <ChevronRight size={14} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
