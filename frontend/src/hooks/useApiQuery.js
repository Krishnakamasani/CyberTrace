import { useCallback, useEffect, useRef, useState } from 'react';

const inflightCache = new Map();

/**
 * Query hook supporting AbortController cancellation, loading/success/empty/error states,
 * and deduplication of concurrent identical calls.
 */
export function useApiQuery(key, queryFn, { deps = [], immediate = true, isEmpty = null } = {}) {
  const [data, setData] = useState(null);
  const [status, setStatus] = useState(immediate ? 'loading' : 'empty');
  const [error, setError] = useState(null);
  const mountedRef = useRef(true);
  const fnRef = useRef(queryFn);
  const abortRef = useRef(null);
  const isEmptyRef = useRef(isEmpty);

  useEffect(() => {
    fnRef.current = queryFn;
    isEmptyRef.current = isEmpty;
  });

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      abortRef.current?.abort();
    };
  }, []);

  const depsKey = JSON.stringify(deps);

  const refetch = useCallback(
    async (...args) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setStatus('loading');
      setError(null);

      try {
        const cacheKey = key ? `${key}:${depsKey}` : null;
        let promise;
        if (cacheKey && inflightCache.has(cacheKey) && args.length === 0) {
          promise = inflightCache.get(cacheKey);
        } else {
          promise = Promise.resolve(fnRef.current({ signal: controller.signal, args }));
          if (cacheKey && args.length === 0) {
            inflightCache.set(cacheKey, promise);
            promise.finally(() => {
              if (inflightCache.get(cacheKey) === promise) {
                inflightCache.delete(cacheKey);
              }
            });
          }
        }

        const result = await promise;
        if (!mountedRef.current || controller.signal.aborted) return null;

        const emptyChecker = isEmptyRef.current;
        const emptyFlag = typeof emptyChecker === 'function' ? emptyChecker(result) : result == null;
        setData(result);
        setStatus(emptyFlag ? 'empty' : 'success');
        return result;
      } catch (err) {
        if (err?.code === 'ERR_CANCELED' || err?.name === 'CanceledError' || controller.signal.aborted) {
          return null;
        }
        if (mountedRef.current) {
          setError(err);
          setStatus('error');
        }
        return null;
      }
    },
    [key, depsKey]
  );

  useEffect(() => {
    if (!immediate) return undefined;
    let cancelled = false;
    Promise.resolve().then(() => {
      if (!cancelled) {
        refetch();
      }
    });
    return () => {
      cancelled = true;
      abortRef.current?.abort();
    };
  }, [immediate, refetch]);

  return {
    data,
    setData,
    status,
    loading: status === 'loading',
    error,
    refetch,
    retry: refetch,
  };
}
