import { useRef } from 'react';
import { useSearchParams } from 'react-router-dom';

/**
 * Accessible Tabs component with roving tabindex (ArrowLeft/ArrowRight/Home/End) and optional URL sync (§10).
 * @param {{
 *   tabs: Array<{ id: string, label: string, count?: number, badge?: import('react').ReactNode }>,
 *   value: string,
 *   onChange: (id: string) => void,
 *   syncToUrl?: boolean,
 *   paramName?: string,
 *   ariaLabel?: string
 * }} props
 */
export function Tabs({
  tabs = [],
  value,
  onChange,
  syncToUrl = false,
  paramName = 'tab',
  ariaLabel = 'Section tabs',
}) {
  const [searchParams, setSearchParams] = useSearchParams();
  const btnRefs = useRef([]);

  const activeValue = (syncToUrl && searchParams.get(paramName)) || value || tabs[0]?.id;

  const selectTab = (id) => {
    if (syncToUrl) {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.set(paramName, id);
          return next;
        },
        { replace: true }
      );
    }
    onChange?.(id);
  };

  const handleKeyDown = (e, idx) => {
    let targetIdx = null;
    if (e.key === 'ArrowRight') targetIdx = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') targetIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') targetIdx = 0;
    else if (e.key === 'End') targetIdx = tabs.length - 1;

    if (targetIdx !== null && tabs[targetIdx]) {
      e.preventDefault();
      btnRefs.current[targetIdx]?.focus();
      selectTab(tabs[targetIdx].id);
    }
  };

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className="flex flex-wrap items-center gap-1 border-b border-border pb-px"
    >
      {tabs.map((tab, idx) => {
        const selected = tab.id === activeValue;
        return (
          <button
            key={tab.id}
            ref={(el) => {
              btnRefs.current[idx] = el;
            }}
            role="tab"
            type="button"
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            onClick={() => selectTab(tab.id)}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition-colors duration-150 ${
              selected
                ? 'border-accent-primary text-accent-primary'
                : 'border-transparent text-text-secondary hover:text-text-primary'
            }`}
          >
            <span>{tab.label}</span>
            {typeof tab.count === 'number' && (
              <span className="rounded bg-bg-elevated px-1.5 py-0.2 font-mono text-[10px] text-text-secondary">
                {tab.count}
              </span>
            )}
            {tab.badge}
          </button>
        );
      })}
    </div>
  );
}
