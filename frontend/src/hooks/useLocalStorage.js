import { useCallback, useState } from 'react';

export function useLocalStorage(key, initialValue) {
  const [value, setValue] = useState(() => {
    try {
      const item = localStorage.getItem(key);
      return item !== null ? JSON.parse(item) : initialValue;
    } catch {
      return initialValue;
    }
  });

  const setStoredValue = useCallback(
    (nextVal) => {
      setValue((prev) => {
        const resolved = typeof nextVal === 'function' ? nextVal(prev) : nextVal;
        try {
          localStorage.setItem(key, JSON.stringify(resolved));
        } catch {
          // ignore storage errors
        }
        return resolved;
      });
    },
    [key]
  );

  return [value, setStoredValue];
}
