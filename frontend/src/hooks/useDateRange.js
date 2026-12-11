import { useCallback, useState } from 'react';

export function useDateRange(initialPreset = '30d') {
  const [preset, setPreset] = useState(initialPreset);
  const [customStart, setCustomStart] = useState('');
  const [customEnd, setCustomEnd] = useState('');

  const rangeValue =
    preset === 'custom' && customStart && customEnd
      ? { start: customStart, end: customEnd }
      : preset;

  const setCustomRange = useCallback((start, end) => {
    setCustomStart(start);
    setCustomEnd(end);
    if (start && end) setPreset('custom');
  }, []);

  return { preset, setPreset, customStart, customEnd, setCustomRange, rangeValue };
}
