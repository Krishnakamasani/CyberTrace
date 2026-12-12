import { useEffect, useState } from 'react';
import {
  Background,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
} from '@xyflow/react';
import { DemoBadge } from '../badges';
import { EmptyState } from '../common';
import { GraphControls } from './GraphControls';
import { SocNode } from './nodeTypes/SocNode';

const NODE_TYPES = { socNode: SocNode };

function FocusHelper({ focusNodeId }) {
  const { fitView } = useReactFlow();
  useEffect(() => {
    if (!focusNodeId) return;
    fitView({ nodes: [{ id: focusNodeId }], padding: 0.45, duration: 250 });
  }, [focusNodeId, fitView]);
  return null;
}

/**
 * Reusable React Flow v12/v13 canvas wrapper with minimap, controls, DemoBadge, and empty-state guard (§9.6, §9.7, §10).
 */
export function GraphCanvas({
  nodes = [],
  edges = [],
  onNodesChange,
  onEdgesChange,
  onNodeClick,
  onPaneClick,
  onResetLayout,
  focusNodeId = null,
  height = 520,
  emptyTitle = 'No graph entities match current filters',
  ariaLabel = 'Interactive ThreatNexus graph',
}) {
  const [locked, setLocked] = useState(false);

  if (!nodes.length) {
    return (
      <div className="rounded-lg border border-border bg-bg-card p-4">
        <div className="mb-3 flex items-center justify-between">
          <DemoBadge />
        </div>
        <EmptyState title={emptyTitle} description="Enable one or more entity type filters or pick another indicator." />
      </div>
    );
  }

  return (
    <div
      className="relative overflow-hidden rounded-lg border border-border bg-bg-surface"
      style={{ height }}
      role="region"
      aria-label={ariaLabel}
    >
      <ReactFlowProvider>
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={(_, node) => onNodeClick?.(node)}
          onPaneClick={() => onPaneClick?.()}
          nodesDraggable={!locked}
          nodesConnectable={false}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          proOptions={{ hideAttribution: true }}
          defaultEdgeOptions={{
            style: { stroke: 'var(--tn-border)', strokeWidth: 1.75 },
            labelStyle: { fill: 'var(--tn-text-secondary)', fontSize: 10 },
            labelBgStyle: { fill: 'var(--tn-bg-card)', fillOpacity: 0.85 },
          }}
        >
          <Background color="var(--tn-border)" gap={20} size={1} />
          <MiniMap
            pannable
            zoomable
            nodeColor="var(--tn-accent-primary)"
            maskColor="rgba(9, 13, 20, 0.72)"
            className="!rounded-md !border !border-border !bg-bg-card"
          />
          <FocusHelper focusNodeId={focusNodeId} />
          <div className="absolute top-3 left-3 z-10 flex items-center gap-2">
            <DemoBadge />
          </div>
          <div className="absolute top-3 right-3 z-10">
            <GraphControls
              locked={locked}
              onToggleLock={() => setLocked((v) => !v)}
              onResetLayout={onResetLayout}
            />
          </div>
        </ReactFlow>
      </ReactFlowProvider>
    </div>
  );
}
