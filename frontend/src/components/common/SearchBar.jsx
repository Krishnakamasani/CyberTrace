import { Search, X } from 'lucide-react';

/**
 * Controlled search input with clear button.
 * @param {{ value: string, onChange: (v: string) => void, placeholder?: string, ariaLabel?: string, className?: string }} props
 */
export function SearchBar({
  value,
  onChange,
  placeholder = 'Search...',
  ariaLabel = 'Search',
  className = '',
}) {
  return (
    <div className={`relative flex items-center ${className}`}>
      <Search size={16} className="pointer-events-none absolute left-3 text-text-secondary" aria-hidden="true" />
      <input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel}
        className="w-full rounded-md border border-border bg-bg-surface py-1.5 pr-8 pl-9 text-xs text-text-primary placeholder:text-text-secondary focus:border-accent-primary focus:outline-none"
      />
      {value && (
        <button
          type="button"
          onClick={() => onChange('')}
          aria-label="Clear search"
          className="absolute right-2 rounded p-0.5 text-text-secondary hover:text-text-primary"
        >
          <X size={14} aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
