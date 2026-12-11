import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';

/**
 * Sync search, multi-select filters, sort, and pagination with the URL query string (§8).
 */
export function useTableState(defaults = {}) {
  const [searchParams, setSearchParams] = useSearchParams();

  const state = useMemo(() => {
    const search = searchParams.get('q') ?? defaults.search ?? '';
    const page = Math.max(1, Number(searchParams.get('page')) || defaults.page || 1);
    const pageSize = Number(searchParams.get('pageSize')) || defaults.pageSize || 10;
    const sortBy = searchParams.get('sortBy') || defaults.sortBy || '';
    const sortDir = searchParams.get('sortDir') || defaults.sortDir || 'desc';
    const types = searchParams.get('types') ? searchParams.get('types').split(',').filter(Boolean) : [];
    const severities = searchParams.get('severities') ? searchParams.get('severities').split(',').filter(Boolean) : [];
    const statuses = searchParams.get('statuses') ? searchParams.get('statuses').split(',').filter(Boolean) : [];
    const category = searchParams.get('category') || '';
    const priority = searchParams.get('priority') || '';
    const assignedTo = searchParams.get('assignedTo') || '';
    return { search, page, pageSize, sortBy, sortDir, types, severities, statuses, category, priority, assignedTo };
  }, [searchParams, defaults.page, defaults.pageSize, defaults.search, defaults.sortBy, defaults.sortDir]);

  const updateParams = useCallback(
    (patch) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          Object.entries(patch).forEach(([k, v]) => {
            if (v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0)) {
              next.delete(k);
            } else if (Array.isArray(v)) {
              next.set(k, v.join(','));
            } else {
              next.set(k, String(v));
            }
          });
          return next;
        },
        { replace: true }
      );
    },
    [setSearchParams]
  );

  const resetFilters = useCallback(() => {
    setSearchParams({}, { replace: true });
  }, [setSearchParams]);

  return { state, updateParams, resetFilters };
}
