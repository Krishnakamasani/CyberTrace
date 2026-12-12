import { useEffect, useRef, useState } from 'react';
import { ChevronDown } from 'lucide-react';

/**
 * Accessible single or multi-select filter dropdown.
 * @param {{
 *   label: string,
 *   options: Array<{ value: string, label: string }>,
 *   selected: string[]|string,
 *   onChange: (next: string[]|string) => void,
 *   multiple?: boolean
 * }} props
 */
export function FilterDropdown({ label, options = [], selected, onChange, multiple = true }) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef(null);

  useEffect(() => {
    const onDocClick = (e) => {
      if (rootRef.current && !rootRef.current.contains(e.target)) {
        setOpen(false);
      }
    };
    const onEsc = (e) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onEsc);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onEsc);
    };
  }, []);

  const selectedArr = multiple ? (Array.isArray(selected) ? selected : []) : [];
  const count = multiple ? selectedArr.length : selected ? 1 : 0;

  const toggleOption = (val) => {
    if (!multiple) {
      onChange(selected === val ? '' : val);
      setOpen(false);
      return;
    }
    const next = selectedArr.includes(val)
      ? selectedArr.filter((v) => v !== val)
      : [...selectedArr, val];
    onChange(next);
  };

  return (
    <div ref={rootRef} className="relative inline-block">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        aria-haspopup="listbox"
        className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors duration-150 ${
          count > 0
            ? 'border-accent-primary/50 bg-accent-primary/10 text-accent-primary'
            : 'border-border bg-bg-surface text-text-secondary hover:border-text-secondary hover:text-text-primary'
        }`}
      >
        <span>{label}</span>
        {count > 0 && (
          <span className="rounded bg-accent-primary/20 px-1.5 py-0.2 font-mono text-[10px] font-semibold">
            {count}
          </span>
        )}
        <ChevronDown size={14} aria-hidden="true" />
      </button>

      {open && (
        <div
          role="listbox"
          aria-label={label}
          className="absolute left-0 z-40 mt-1.5 max-h-64 min-w-[200px] overflow-y-auto rounded-md border border-border bg-bg-elevated p-1.5 shadow-xl"
        >
          {options.map((opt) => {
            const active = multiple ? selectedArr.includes(opt.value) : selected === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={active}
                onClick={() => toggleOption(opt.value)}
                className={`flex w-full items-center justify-between rounded px-2.5 py-1.5 text-left text-xs transition-colors duration-150 ${
                  active ? 'bg-accent-primary/15 text-accent-primary' : 'text-text-primary hover:bg-bg-card'
                }`}
              >
                <span className="truncate">{opt.label}</span>
                {active && <span className="font-mono text-[10px]">✓</span>}
              </button>
            );
          })}
          {count > 0 && (
            <button
              type="button"
              onClick={() => {
                onChange(multiple ? [] : '');
                if (!multiple) setOpen(false);
              }}
              className="mt-1 w-full border-t border-border pt-1.5 text-center text-[11px] text-text-secondary hover:text-text-primary"
            >
              Clear {label}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
