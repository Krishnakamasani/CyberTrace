import { useCallback, useEffect, useRef, useState } from 'react';

export function useAsync(asyncFn, deps = [], { immediate = true } = {}) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(immediate);
  const [error, setError] = useState(null);
  const mountedRef = useRef(true);
  const fnRef = useRef(asyncFn);

  useEffect(() => {
    fnRef.current = asyncFn;
  });

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const execute = useCallback(async (...args) => {
    setLoading(true);
    setError(null);
    try {
      const result = await fnRef.current(...args);
      if (mountedRef.current) {
        setData(result);
        setLoading(false);
      }
      return result;
    } catch (err) {
      if (mountedRef.current) {
        setError(err);
        setLoading(false);
      }
      return null;
    }
  }, []);

  const depsKey = JSON.stringify(deps);

  useEffect(() => {
    if (!immediate) return undefined;
    let cancelled = false;
    Promise.resolve().then(() => {
      if (!cancelled) {
        execute();
      }
    });
    return () => {
      cancelled = true;
    };
  }, [execute, immediate, depsKey]);

  return { data, setData, loading, error, retry: execute, execute };
}
