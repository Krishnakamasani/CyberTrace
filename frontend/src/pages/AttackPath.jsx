import { useCallback, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { env } from '../config/env';
import { ROUTES } from '../config/routes';
import { SCENARIO_META } from '../config/envHints';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { services } from '../services';
import { formatPercent } from '../utils/format';
import { DemoBadge, SeverityBadge } from '../components/badges';
import { ErrorState, Loading } from '../components/common';
import { GraphCanvas, NodeDetailsPanel } from '../components/graphs';
import { PageHeader } from '../components/layout';

/**
 * Build a strictly acyclic MITRE ATT&CK progression DAG across the 14 tactics (§9.7).
 * Validates acyclicity via topological check and throws a descriptive error if a cycle exists.
 */
function buildAttackDag(tactics = [], techniques = [], incident) {
  const tacticOrderMap = new Map(tactics.map((t, idx) => [t.id, idx]));
  const sortedTechs = [...techniques].sort(
    (a, b) => (tacticOrderMap.get(a.tacticId) ?? 99) - (tacticOrderMap.get(b.tacticId) ?? 99)
  );

  // Assign columns based on observed tactic order so layout is compact & non-overlapping
  const observedTacticIds = Array.from(new Set(sortedTechs.map((t) => t.tacticId)));
  const colIndexByTactic = new Map(observedTacticIds.map((tid, idx) => [tid, idx]));
  const rowCounts = new Map();

  const nodes = sortedTechs.map((tech) => {
    const col = colIndexByTactic.get(tech.tacticId) ?? 0;
    const row = rowCounts.get(tech.tacticId) || 0;
    rowCounts.set(tech.tacticId, row + 1);

    return {
      id: tech.id,
      type: 'socNode',
      position: { x: 40 + col * 260, y: 60 + row * 130 },
      data: {
        entityType: 'Technique',
        label: `${tech.id} • ${tech.name}`,
        sublabel: `${tech.tactic?.name || tech.tacticId} • M_conf ${formatPercent(tech.confidence)}`,
        severity: tech.confidence >= 0.85 ? 'CRITICAL' : tech.confidence >= 0.65 ? 'HIGH' : 'MEDIUM',
        linkTo: `${ROUTES.MITRE}?q=${encodeURIComponent(tech.id)}`,
        technique: tech,
        details: {
          Tactic: tech.tactic?.name || tech.tacticId,
          Confidence: formatPercent(tech.confidence),
          Platforms: (tech.platforms || []).join(', '),
          Description: tech.description,
          Incident: incident?.incidentId || 'INC-2026-0042',
        },
      },
    };
  });

  const edges = [];
  for (let i = 0; i < sortedTechs.length - 1; i += 1) {
    const src = sortedTechs[i];
    const dst = sortedTechs[i + 1];
    edges.push({
      id: `ap-${src.id}-${dst.id}`,
      source: src.id,
      target: dst.id,
      label: 'progressed_to',
      animated: true,
    });
  }

  // Verify acyclicity (Kahn's topological sort)
  const inDegree = new Map(nodes.map((n) => [n.id, 0]));
  const adj = new Map(nodes.map((n) => [n.id, []]));
  edges.forEach((e) => {
    adj.get(e.source)?.push(e.target);
    inDegree.set(e.target, (inDegree.get(e.target) || 0) + 1);
  });
  const queue = [];
  inDegree.forEach((deg, id) => {
    if (deg === 0) queue.push(id);
  });
  let visited = 0;
  while (queue.length > 0) {
    const cur = queue.shift();
    visited += 1;
    for (const nxt of adj.get(cur) || []) {
      const nextDeg = (inDegree.get(nxt) || 0) - 1;
      inDegree.set(nxt, nextDeg);
      if (nextDeg === 0) queue.push(nxt);
    }
  }
  if (visited !== nodes.length) {
    throw new Error(`AttackPath DAG validation failed: cycle detected among ${nodes.length} technique node(s).`);
  }

  return { nodes, edges };
}

export default function AttackPath() {
  useDocumentTitle('Attack Path');
  const [searchParams, setSearchParams] = useSearchParams();
  const incidentParam = searchParams.get('incident') || (env.useDemoData ? SCENARIO_META.primaryIncidentId : '');

  const { data, loading, error, retry } = useAsync(
    () => services.attackPath.get(incidentParam),
    [incidentParam]
  );

  const [dagOverrides, setDagOverrides] = useState({ key: null, nodes: null, edges: null });
  const [selectedNodeId, setSelectedNodeId] = useState(null);

  const initialDag = useMemo(() => {
    if (!data?.tactics || !data?.techniques) return { nodes: [], edges: [] };
    return buildAttackDag(data.tactics, data.techniques, data.incident);
  }, [data]);

  const dagKey = data?.incident?.id || incidentParam;
  const nodes = useMemo(
    () => (dagOverrides.key === dagKey && dagOverrides.nodes ? dagOverrides.nodes : initialDag.nodes),
    [dagOverrides, dagKey, initialDag.nodes]
  );
  const edges = useMemo(
    () => (dagOverrides.key === dagKey && dagOverrides.edges ? dagOverrides.edges : initialDag.edges),
    [dagOverrides, dagKey, initialDag.edges]
  );

  const onNodesChange = useCallback(
    (changes) =>
      setDagOverrides((prev) => {
        const baseNodes = prev.key === dagKey && prev.nodes ? prev.nodes : initialDag.nodes;
        const baseEdges = prev.key === dagKey && prev.edges ? prev.edges : initialDag.edges;
        const nextNodes = typeof changes?.applyTo === 'function' ? changes.applyTo(baseNodes) : baseNodes;
        return { key: dagKey, nodes: nextNodes, edges: baseEdges };
      }),
    [dagKey, initialDag]
  );
  const onEdgesChange = useCallback(
    (changes) =>
      setDagOverrides((prev) => {
        const baseNodes = prev.key === dagKey && prev.nodes ? prev.nodes : initialDag.nodes;
        const baseEdges = prev.key === dagKey && prev.edges ? prev.edges : initialDag.edges;
        const nextEdges = typeof changes?.applyTo === 'function' ? changes.applyTo(baseEdges) : baseEdges;
        return { key: dagKey, nodes: baseNodes, edges: nextEdges };
      }),
    [dagKey, initialDag]
  );

  const handleResetLayout = useCallback(() => {
    setDagOverrides({ key: null, nodes: null, edges: null });
  }, []);

  const observedTacticIds = useMemo(
    () => new Set((data?.techniques || []).map((t) => t.tacticId)),
    [data]
  );

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) || null,
    [nodes, selectedNodeId]
  );

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={0} rows={6} />;

  const selectedTech = selectedNode?.data?.technique;

  return (
    <div className="space-y-4">
      <PageHeader
        title="MITRE Kill-Chain Attack Path"
        subtitle={`Acyclic progression DAG for ${data?.incident?.incidentId || 'selected incident'} across 14 Enterprise tactics`}
        breadcrumbs={[{ label: 'Intelligence' }, { label: 'Attack Path' }]}
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">
            <span>Incident:</span>
            <select
              value={data?.incident?.id || incidentParam}
              onChange={(e) => setSearchParams({ incident: e.target.value }, { replace: true })}
              aria-label="Select incident for attack path"
              className="rounded-md border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            >
              {(data?.incidentsList || []).map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.incidentId} — {inc.title.slice(0, 42)}
                </option>
              ))}
            </select>
          </label>
        }
      />

      {/* All 14 Enterprise Tactics in exact order; empty tactics shown dimmed (§9.7) */}
      <section className="rounded-lg border border-border bg-bg-card p-3" aria-label="14 MITRE Enterprise tactics coverage">
        <div className="mb-2 flex items-center justify-between">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
            14 Enterprise Tactics Kill-Chain Order (Dimmed = Not Observed in Incident)
          </span>
          {(env.useDemoData || data?.isSynthetic) && <DemoBadge />}
        </div>
        <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 md:grid-cols-7 xl:grid-cols-14">
          {(data?.tactics || []).map((tac) => {
            const active = observedTacticIds.has(tac.id);
            const count = (data?.techniques || []).filter((t) => t.tacticId === tac.id).length;
            return (
              <div
                key={tac.id}
                className={`rounded border px-2 py-1.5 text-[11px] ${
                  active
                    ? 'border-accent-primary/60 bg-accent-primary/15 text-text-primary'
                    : 'border-border/50 bg-bg-surface/40 text-text-secondary opacity-40'
                }`}
              >
                <div className="font-mono text-[10px] text-text-secondary">{tac.id}</div>
                <div className="truncate font-semibold" title={tac.name}>{tac.shortName}</div>
                <div className="font-mono text-[10px]">{count} tech</div>
              </div>
            );
          })}
        </div>
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <div className="lg:col-span-3">
          <GraphCanvas
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={(n) => setSelectedNodeId(n.id)}
            onPaneClick={() => setSelectedNodeId(null)}
            onResetLayout={handleResetLayout}
            height={500}
            ariaLabel="MITRE Attack Path DAG"
          />
        </div>

        <div className="space-y-4 lg:col-span-1">
          <NodeDetailsPanel node={selectedNode} onClose={() => setSelectedNodeId(null)} />

          {selectedTech && (
            <div className="rounded-lg border border-border bg-bg-card p-4 space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <h3 className="font-semibold text-text-primary">Linked Evidence &amp; IOCs</h3>
                <SeverityBadge level={data?.incident?.severity || 'CRITICAL'} />
              </div>

              <div>
                <span className="text-[11px] uppercase tracking-wider text-text-secondary">Evidence</span>
                <div className="mt-1 space-y-1">
                  {(selectedTech.evidence || []).map((ev) => (
                    <Link
                      key={ev.id}
                      to={ROUTES.EVIDENCE}
                      className="block rounded border border-border/70 bg-bg-surface px-2.5 py-1.5 font-mono text-[11px] text-accent-primary hover:border-accent-primary"
                    >
                      {ev.filename} ({ev.integrityStatus})
                    </Link>
                  ))}
                </div>
              </div>

              <div>
                <span className="text-[11px] uppercase tracking-wider text-text-secondary">IOCs &amp; Assets</span>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {(selectedTech.iocs || []).map((ioc) => (
                    <Link
                      key={ioc.id}
                      to={`/iocs/${ioc.id}`}
                      className="rounded border border-border bg-bg-surface px-2 py-0.5 font-mono text-[11px] text-text-primary hover:border-accent-primary"
                    >
                      {ioc.normalizedValue}
                    </Link>
                  ))}
                  {(selectedTech.assets || []).map((ast) => (
                    <span
                      key={ast.id}
                      className="rounded border border-border bg-bg-surface px-2 py-0.5 font-mono text-[11px] text-warning"
                    >
                      {ast.hostname}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
