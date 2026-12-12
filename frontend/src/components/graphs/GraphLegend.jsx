/**
 * Interactive GraphLegend functioning as entity type filter chips (§9.6 & §10).
 * @param {{
 *   types: string[],
 *   activeTypes: string[],
 *   onToggleType: (type: string) => void
 * }} props
 */
export function GraphLegend({ types = [], activeTypes = [], onToggleType }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter graph node types">
      <span className="mr-1 text-[11px] font-medium uppercase tracking-wider text-text-secondary">
        Entity Filters:
      </span>
      {types.map((type) => {
        const active = activeTypes.includes(type);
        return (
          <button
            key={type}
            type="button"
            aria-pressed={active}
            onClick={() => onToggleType(type)}
            className={`rounded border px-2 py-0.5 text-[11px] font-medium transition-colors duration-150 ${
              active
                ? 'border-accent-primary/50 bg-accent-primary/15 text-accent-primary'
                : 'border-border bg-bg-surface text-text-secondary opacity-60 hover:opacity-100'
            }`}
          >
            {type}
          </button>
        );
      })}
    </div>
  );
}
