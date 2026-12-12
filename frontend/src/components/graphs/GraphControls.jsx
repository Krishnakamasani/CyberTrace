import { Lock, Maximize2, RotateCcw, Unlock, ZoomIn, ZoomOut } from 'lucide-react';
import { useReactFlow } from '@xyflow/react';

/**
 * Interactive React Flow toolbar controls: zoom in/out, fit-to-view, reset layout, lock (§10).
 * @param {{ locked: boolean, onToggleLock: () => void, onResetLayout: () => void }} props
 */
export function GraphControls({ locked, onToggleLock, onResetLayout }) {
  const { zoomIn, zoomOut, fitView } = useReactFlow();

  return (
    <div
      className="flex flex-wrap items-center gap-1 rounded-md border border-border bg-bg-card/95 p-1 shadow-md backdrop-blur-sm"
      role="toolbar"
      aria-label="Graph viewport controls"
    >
      <button
        type="button"
        onClick={() => zoomIn({ duration: 150 })}
        aria-label="Zoom in"
        title="Zoom in"
        className="rounded p-1.5 text-text-secondary transition-colors duration-150 hover:bg-bg-elevated hover:text-text-primary"
      >
        <ZoomIn size={16} aria-hidden="true" />
      </button>
      <button
        type="button"
        onClick={() => zoomOut({ duration: 150 })}
        aria-label="Zoom out"
        title="Zoom out"
        className="rounded p-1.5 text-text-secondary transition-colors duration-150 hover:bg-bg-elevated hover:text-text-primary"
      >
        <ZoomOut size={16} aria-hidden="true" />
      </button>
      <button
        type="button"
        onClick={() => fitView({ padding: 0.2, duration: 200 })}
        aria-label="Fit graph to view"
        title="Fit to view"
        className="rounded p-1.5 text-text-secondary transition-colors duration-150 hover:bg-bg-elevated hover:text-text-primary"
      >
        <Maximize2 size={16} aria-hidden="true" />
      </button>
      <button
        type="button"
        onClick={onResetLayout}
        aria-label="Reset node positions"
        title="Reset layout"
        className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-text-secondary transition-colors duration-150 hover:bg-bg-elevated hover:text-text-primary"
      >
        <RotateCcw size={14} aria-hidden="true" />
        <span>Reset</span>
      </button>
      <button
        type="button"
        onClick={onToggleLock}
        aria-pressed={locked}
        aria-label={locked ? 'Unlock node dragging' : 'Lock node dragging'}
        title={locked ? 'Unlock dragging' : 'Lock dragging'}
        className={`inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium transition-colors duration-150 ${
          locked
            ? 'bg-warning/15 text-warning'
            : 'text-text-secondary hover:bg-bg-elevated hover:text-text-primary'
        }`}
      >
        {locked ? <Lock size={14} aria-hidden="true" /> : <Unlock size={14} aria-hidden="true" />}
        <span>{locked ? 'Locked' : 'Lock'}</span>
      </button>
    </div>
  );
}
