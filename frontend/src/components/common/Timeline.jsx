import { Clock } from 'lucide-react';
import { useTheme } from '../../context/ThemeContext';
import { formatTimestamp } from '../../utils/format';

/**
 * Interactive chronological timeline supporting cross-highlighting selection (§9.8 & §9.10).
 * @param {{
 *   items: Array<{ id: string, timestamp: string, actor?: string, action: string, detail?: string, iocId?: string, assetId?: string, techniqueId?: string }>,
 *   selectedId?: string|null,
 *   onSelect?: (item: object) => void
 * }} props
 */
export function Timeline({ items = [], selectedId = null, onSelect }) {
  const { useUtc } = useTheme();

  if (!items.length) {
    return <p className="text-xs text-text-secondary">No timeline events recorded.</p>;
  }

  return (
    <ol className="relative space-y-3 border-l border-border pl-4">
      {items.map((item) => {
        const selected = selectedId === item.id;
        const clickable = typeof onSelect === 'function';
        return (
          <li key={item.id} className="relative">
            <span
              className={`absolute -left-[21px] top-1.5 flex h-2.5 w-2.5 items-center justify-center rounded-full border ${
                selected
                  ? 'border-accent-primary bg-accent-primary'
                  : 'border-accent-primary/60 bg-bg-card'
              }`}
              aria-hidden="true"
            />
            <div
              role={clickable ? 'button' : undefined}
              tabIndex={clickable ? 0 : undefined}
              onClick={clickable ? () => onSelect(item) : undefined}
              onKeyDown={
                clickable
                  ? (e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelect(item);
                      }
                    }
                  : undefined
              }
              className={`rounded-md border p-2.5 transition-colors duration-150 ${
                selected
                  ? 'border-accent-primary bg-accent-primary/10'
                  : 'border-border/80 bg-bg-surface/60'
              } ${clickable ? 'cursor-pointer hover:border-accent-primary/60' : ''}`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-text-primary">{item.action}</span>
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-text-secondary">
                  <Clock size={14} aria-hidden="true" />
                  {formatTimestamp(item.timestamp, useUtc)}
                </span>
              </div>
              {item.detail && <p className="mt-1 text-xs text-text-secondary">{item.detail}</p>}
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-text-secondary">
                {item.actor && (
                  <span className="rounded bg-bg-elevated px-1.5 py-0.5 font-mono text-text-primary">
                    actor: {item.actor}
                  </span>
                )}
                {item.techniqueId && (
                  <span className="rounded bg-accent-secondary/15 px-1.5 py-0.5 font-mono text-accent-secondary">
                    {item.techniqueId}
                  </span>
                )}
              </div>
            </div>
          </li>
        );
      })}
    </ol>
  );
}
