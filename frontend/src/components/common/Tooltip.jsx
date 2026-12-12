import { useId, useState } from 'react';

/**
 * Accessible hover/focus tooltip wrapper.
 * @param {{ content: string, children: import('react').ReactNode, position?: 'top'|'bottom' }} props
 */
export function Tooltip({ content, children, position = 'top' }) {
  const [visible, setVisible] = useState(false);
  const tooltipId = useId();

  if (!content) return children;

  const posClass =
    position === 'bottom'
      ? 'top-full left-1/2 mt-1.5 -translate-x-1/2'
      : 'bottom-full left-1/2 mb-1.5 -translate-x-1/2';

  return (
    <span
      className="relative inline-flex items-center"
      onMouseEnter={() => setVisible(true)}
      onMouseLeave={() => setVisible(false)}
      onFocus={() => setVisible(true)}
      onBlur={() => setVisible(false)}
      aria-describedby={visible ? tooltipId : undefined}
    >
      {children}
      {visible && (
        <span
          id={tooltipId}
          role="tooltip"
          className={`pointer-events-none absolute z-50 w-max max-w-xs rounded border border-border bg-bg-elevated px-2.5 py-1 text-xs text-text-primary shadow-lg ${posClass}`}
        >
          {content}
        </span>
      )}
    </span>
  );
}
