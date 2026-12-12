import { useCallback, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { env } from '../config/env';
import { SCENARIO_META } from '../config/envHints';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { services } from '../services';
import { BackendGapState, ErrorState, Loading, SearchBar } from '../components/common';
import { GraphCanvas, GraphLegend, NodeDetailsPanel } from '../components/graphs';
import { PageHeader } from '../components/layout';

const ENTITY_TYPES = ['IOC', 'ThreatIntel', 'Event', 'Asset', 'User', 'Incident'];

export default function ThreatGraph() {
  useDocumentTitle('Threat Graph');
  const [searchParams, setSearchParams] = useSearchParams();
  const iocParam = searchParams.get('ioc') || (env.useDemoData ? SCENARIO_META.primaryIocId : '');

  const { data, loading, error, retry } = useAsync(
    () => services.graph.getThreatGraph(iocParam),
    [iocParam]
  );

  const [graphOverrides, setGraphOverrides] = useState({ key: null, nodes: null, edges: null });
  const [activeTypes, setActiveTypes] = useState(ENTITY_TYPES);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [searchTerm, setSearchTerm] = useState('');

  const graphKey = data?.focusIoc?.id || iocParam;
  const nodes = useMemo(
    () => (graphOverrides.key === graphKey && graphOverrides.nodes ? graphOverrides.nodes : data?.nodes || []),
    [graphOverrides, graphKey, data]
  );
  const edges = useMemo(
    () => (graphOverrides.key === graphKey && graphOverrides.edges ? graphOverrides.edges : data?.edges || []),
    [graphOverrides, graphKey, data]
  );

  const onNodesChange = useCallback(
    (changes) =>
      setGraphOverrides((prev) => {
        const baseNodes = prev.key === graphKey && prev.nodes ? prev.nodes : data?.nodes || [];
        const baseEdges = prev.key === graphKey && prev.edges ? prev.edges : data?.edges || [];
        const nextNodes = typeof changes?.applyTo === 'function' ? changes.applyTo(baseNodes) : baseNodes;
        return { key: graphKey, nodes: nextNodes, edges: baseEdges };
      }),
    [graphKey, data]
  );
  const onEdgesChange = useCallback(
    (changes) =>
      setGraphOverrides((prev) => {
        const baseNodes = prev.key === graphKey && prev.nodes ? prev.nodes : data?.nodes || [];
        const baseEdges = prev.key === graphKey && prev.edges ? prev.edges : data?.edges || [];
        const nextEdges = typeof changes?.applyTo === 'function' ? changes.applyTo(baseEdges) : baseEdges;
        return { key: graphKey, nodes: baseNodes, edges: nextEdges };
      }),
    [graphKey, data]
  );

  const handleResetLayout = useCallback(() => {
    setGraphOverrides({ key: null, nodes: null, edges: null });
    setSelectedNodeId(null);
  }, []);

  const toggleType = (t) => {
    setActiveTypes((prev) => (prev.includes(t) ? prev.filter((x) => x !== t) : [...prev, t]));
  };

  // Compute connected neighbors for highlighting
  const neighborIds = useMemo(() => {
    if (!selectedNodeId) return null;
    const set = new Set([selectedNodeId]);
    edges.forEach((e) => {
      if (e.source === selectedNodeId) set.add(e.target);
      if (e.target === selectedNodeId) set.add(e.source);
    });
    return set;
  }, [selectedNodeId, edges]);

  const visibleNodes = useMemo(() => {
    return nodes
      .filter((n) => activeTypes.includes(n.data?.entityType))
      .map((n) => ({
        ...n,
        data: {
          ...n.data,
          dimmed: neighborIds ? !neighborIds.has(n.id) : false,
        },
      }));
  }, [nodes, activeTypes, neighborIds]);

  const visibleNodeIdSet = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleEdges = useMemo(
    () =>
      edges
        .filter((e) => visibleNodeIdSet.has(e.source) && visibleNodeIdSet.has(e.target))
        .map((e) => ({
          ...e,
          animated: Boolean(
            selectedNodeId && (e.source === selectedNodeId || e.target === selectedNodeId)
          ),
          style: {
            stroke:
              selectedNodeId && (e.source === selectedNodeId || e.target === selectedNodeId)
                ? 'var(--tn-accent-primary)'
                : 'var(--tn-border)',
            strokeWidth:
              selectedNodeId && (e.source === selectedNodeId || e.target === selectedNodeId)
                ? 2.25
                : 1.5,
            opacity: selectedNodeId && e.source !== selectedNodeId && e.target !== selectedNodeId ? 0.2 : 1,
          },
        })),
    [edges, visibleNodeIdSet, selectedNodeId]
  );

  const focusNodeId = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return null;
    const match = visibleNodes.find(
      (n) =>
        n.data?.label?.toLowerCase().includes(q) ||
        n.data?.entityType?.toLowerCase().includes(q)
    );
    return match?.id || null;
  }, [searchTerm, visibleNodes]);

  const selectedNode = useMemo(
    () => visibleNodes.find((n) => n.id === selectedNodeId) || null,
    [visibleNodes, selectedNodeId]
  );

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={0} rows={6} />;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Interactive Threat Graph"
        subtitle={`Entity correlation graph centered on ${data?.focusIoc?.normalizedValue || 'selected IOC'} -> assets, intel, and incidents`}
        breadcrumbs={[{ label: 'Intelligence' }, { label: 'Threat Graph' }]}
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">
            <span>Focus IOC:</span>
            <select
              value={data?.focusIoc?.id || iocParam}
              onChange={(e) => setSearchParams({ ioc: e.target.value }, { replace: true })}
              aria-label="Select focus IOC"
              className="rounded-md border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            >
              {(data?.allIocs || []).map((ioc) => (
                <option key={ioc.id} value={ioc.id}>
                  {ioc.normalizedValue} ({ioc.riskScore} {ioc.riskLevel})
                </option>
              ))}
            </select>
          </label>
        }
      />

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-bg-card p-3">
        <GraphLegend types={ENTITY_TYPES} activeTypes={activeTypes} onToggleType={toggleType} />
        <SearchBar
          value={searchTerm}
          onChange={setSearchTerm}
          placeholder="Focus node by label..."
          ariaLabel="Focus graph node"
          className="w-56"
        />
      </div>

      {data?.graphGap && (
        <BackendGapState
          title="Partial Graph Assembly"
          endpoint={data.graphGap}
          description="Nodes and edges are assembled client-side from /api/iocs, /api/intelligence, /api/incidents, and /api/investigation; raw Event and User edges await a dedicated graph endpoint."
        />
      )}

      <p className="text-[11px] text-text-secondary md:hidden">
        Best experienced on desktop; pinch/drag to pan and zoom on touch devices.
      </p>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <div className="lg:col-span-3">
          <GraphCanvas
            nodes={visibleNodes}
            edges={visibleEdges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={(n) => setSelectedNodeId(n.id)}
            onPaneClick={() => setSelectedNodeId(null)}
            onResetLayout={handleResetLayout}
            focusNodeId={focusNodeId}
            height={540}
            ariaLabel="Interactive Threat Graph canvas"
          />
        </div>
        <div className="lg:col-span-1">
          <NodeDetailsPanel node={selectedNode} onClose={() => setSelectedNodeId(null)} />
        </div>
      </div>
    </div>
  );
}
