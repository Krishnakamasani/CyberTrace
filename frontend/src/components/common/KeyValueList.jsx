import { CopyButton } from './CopyButton';

/**
 * Dense key-value metadata grid with optional monospace and copy support.
 * @param {{ items: Array<{ label: string, value: import('react').ReactNode, mono?: boolean, copyValue?: string }>, columns?: 1|2 }} props
 */
export function KeyValueList({ items = [], columns = 2 }) {
  const gridCls = columns === 1 ? 'grid-cols-1' : 'grid-cols-1 sm:grid-cols-2';
  return (
    <dl className={`grid gap-3 ${gridCls}`}>
      {items.map((item) => (
        <div key={item.label} className="rounded-md border border-border/70 bg-bg-surface/60 px-3 py-2">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-text-secondary">{item.label}</dt>
          <dd className={`mt-1 flex items-center justify-between gap-2 text-xs text-text-primary ${item.mono ? 'font-mono break-all' : ''}`}>
            <span className="min-w-0 truncate">{item.value ?? '—'}</span>
            {item.copyValue && <CopyButton value={item.copyValue} label={`Copy ${item.label}`} />}
          </dd>
        </div>
      ))}
    </dl>
  );
}
