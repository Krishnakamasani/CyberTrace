import { Calendar } from 'lucide-react';

const PRESETS = [
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '30d', label: '30d' },
  { id: '90d', label: '90d' },
  { id: 'custom', label: 'Custom' },
];

/**
 * Date range selector supporting presets (24h/7d/30d/90d) and custom ISO dates.
 * @param {{
 *   preset: string,
 *   onPresetChange: (preset: string) => void,
 *   customStart?: string,
 *   customEnd?: string,
 *   onCustomChange?: (start: string, end: string) => void
 * }} props
 */
export function DateRangePicker({
  preset = '30d',
  onPresetChange,
  customStart = '',
  customEnd = '',
  onCustomChange,
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="inline-flex items-center rounded-md border border-border bg-bg-surface p-0.5" role="group" aria-label="Time range">
        <span className="px-2 text-text-secondary" aria-hidden="true">
          <Calendar size={14} />
        </span>
        {PRESETS.map((item) => {
          const active = preset === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-pressed={active}
              onClick={() => onPresetChange(item.id)}
              className={`rounded px-2.5 py-1 text-xs font-medium transition-colors duration-150 ${
                active
                  ? 'bg-accent-primary/20 text-accent-primary'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </div>

      {preset === 'custom' && (
        <div className="flex items-center gap-1.5 text-xs">
          <input
            type="date"
            aria-label="Start date"
            value={customStart}
            onChange={(e) => onCustomChange?.(e.target.value, customEnd)}
            className="rounded border border-border bg-bg-surface px-2 py-1 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          />
          <span className="text-text-secondary">to</span>
          <input
            type="date"
            aria-label="End date"
            value={customEnd}
            onChange={(e) => onCustomChange?.(customStart, e.target.value)}
            className="rounded border border-border bg-bg-surface px-2 py-1 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          />
        </div>
      )}
    </div>
  );
}
