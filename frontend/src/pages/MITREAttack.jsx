import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ChevronDown, ChevronRight, ExternalLink, Grid3x3 } from 'lucide-react';
import { env } from '../config/env';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { services } from '../services';
import { DemoBadge, SeverityBadge } from '../components/badges';
import { EmptyState, ErrorState, Loading, SearchBar } from '../components/common';
import { PageHeader } from '../components/layout';

export default function MITREAttack() {
  useDocumentTitle('MITRE ATT&CK Matrix');
  const [searchParams] = useSearchParams();
  const [search, setSearch] = useState(searchParams.get('q') || '');
  const [selectedTactic, setSelectedTactic] = useState('');
  const [observedOnly, setObservedOnly] = useState(false);
  const [expandedParents, setExpandedParents] = useState({ T1071: true, T1566: true, T1059: true });
  const [selectedTechId, setSelectedTechId] = useState('T1071.001');

  const { data, loading, error, retry } = useAsync(() => services.mitre.getMatrix(), []);

  const techniques = useMemo(() => data?.techniques || [], [data]);
  const tactics = useMemo(() => data?.tactics || [], [data]);

  const filteredTechs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return techniques.filter((t) => {
      if (selectedTactic && t.tacticId !== selectedTactic) return false;
      if (observedOnly && t.observedCount === 0) return false;
      if (q) {
        return (
          t.id.toLowerCase().includes(q) ||
          t.name.toLowerCase().includes(q) ||
          t.description.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [techniques, selectedTactic, observedOnly, search]);

  const selectedTech = useMemo(
    () => techniques.find((t) => t.id === selectedTechId) || filteredTechs[0] || null,
    [techniques, selectedTechId, filteredTechs]
  );

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={0} rows={6} />;

  const toggleParent = (pid) => {
    setExpandedParents((prev) => ({ ...prev, [pid]: !prev[pid] }));
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="MITRE ATT&CK Enterprise Matrix"
        subtitle={
          env.useDemoData
            ? 'Synthetic subset (v16-aligned) across all 14 tactics with observed incident telemetry'
            : 'Canonical 14-tactic MITRE matrix with live DB-evidenced incident coverage'
        }
        breadcrumbs={[{ label: 'Intelligence' }, { label: 'MITRE ATT&CK' }]}
        actions={
          <a
            href="https://attack.mitre.org/"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs font-medium text-accent-primary hover:border-accent-primary"
          >
            <span>attack.mitre.org</span>
            <ExternalLink size={14} aria-hidden="true" />
          </a>
        }
      />

      {/* Synthetic Subset Notice + Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-bg-card p-3">
        <div className="flex flex-wrap items-center gap-2">
          <SearchBar
            value={search}
            onChange={setSearch}
            placeholder="Search technique ID or name (e.g. T1071.001)..."
            ariaLabel="Search MITRE techniques"
            className="w-64"
          />
          <label className="inline-flex items-center gap-2 rounded-md border border-border bg-bg-surface px-2.5 py-1.5 text-xs text-text-primary cursor-pointer">
            <input
              type="checkbox"
              checked={observedOnly}
              onChange={(e) => setObservedOnly(e.target.checked)}
              className="accent-accent-primary"
            />
            <span>Observed only</span>
          </label>
        </div>
        <div className="flex items-center gap-2 text-xs text-text-secondary">
          {(env.useDemoData || data?.isSynthetic) && <DemoBadge label="SYNTHETIC MITRE SUBSET" />}
          <span className="font-mono">{filteredTechs.length} / {techniques.length} techniques</span>
        </div>
      </div>

      {/* Tactic Filter Chips */}
      <div className="flex flex-wrap gap-1.5">
        <button
          type="button"
          onClick={() => setSelectedTactic('')}
          className={`rounded border px-2 py-1 text-[11px] font-medium ${
            selectedTactic === ''
              ? 'border-accent-primary bg-accent-primary/15 text-accent-primary'
              : 'border-border bg-bg-card text-text-secondary hover:text-text-primary'
          }`}
        >
          All 14 Tactics
        </button>
        {tactics.map((tac) => (
          <button
            key={tac.id}
            type="button"
            onClick={() => setSelectedTactic((prev) => (prev === tac.id ? '' : tac.id))}
            className={`rounded border px-2 py-1 text-[11px] font-medium ${
              selectedTactic === tac.id
                ? 'border-accent-primary bg-accent-primary/15 text-accent-primary'
                : 'border-border bg-bg-card text-text-secondary hover:text-text-primary'
            }`}
          >
            {tac.shortName}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Matrix Scroll Grid */}
        <div className="lg:col-span-9 overflow-x-auto rounded-lg border border-border bg-bg-card p-3">
          {filteredTechs.length === 0 ? (
            <EmptyState title="No techniques match filter" />
          ) : (
            <div className="flex gap-3 min-w-max">
              {tactics
                .filter((tac) => !selectedTactic || tac.id === selectedTactic)
                .map((tac) => {
                  const colTechs = filteredTechs.filter((t) => t.tacticId === tac.id);
                  const topLevel = colTechs.filter((t) => !t.parentId);
                  const orphans = colTechs.filter(
                    (t) => t.parentId && !topLevel.some((p) => p.id === t.parentId)
                  );
                  const list = [...topLevel, ...orphans];

                  return (
                    <div key={tac.id} className="w-52 shrink-0 space-y-2 rounded-md border border-border/70 bg-bg-surface/50 p-2.5">
                      <div className="border-b border-border pb-2">
                        <div className="font-mono text-[10px] text-text-secondary">{tac.id}</div>
                        <div className="text-xs font-semibold text-text-primary">{tac.name}</div>
                      </div>

                      <div className="space-y-1.5">
                        {list.map((tech) => {
                          const subTechs = colTechs.filter((c) => c.parentId === tech.id);
                          const expanded = Boolean(expandedParents[tech.id]) || Boolean(search);
                          const isSelected = selectedTech?.id === tech.id;
                          const observed = tech.observedCount > 0;

                          return (
                            <div key={tech.id} className="space-y-1">
                              <div
                                className={`rounded border p-2 text-xs transition-colors duration-150 ${
                                  isSelected
                                    ? 'border-accent-primary bg-accent-primary/20'
                                    : observed
                                      ? 'border-warning/50 bg-warning/10'
                                      : 'border-border/60 bg-bg-card'
                                }`}
                              >
                                <div className="flex items-start justify-between gap-1">
                                  <button
                                    type="button"
                                    onClick={() => setSelectedTechId(tech.id)}
                                    className="min-w-0 flex-1 text-left"
                                  >
                                    <div className="font-mono text-[10px] font-semibold text-accent-primary">
                                      {tech.id}
                                    </div>
                                    <div className="mt-0.5 font-medium text-text-primary">{tech.name}</div>
                                  </button>
                                  {subTechs.length > 0 && (
                                    <button
                                      type="button"
                                      onClick={() => toggleParent(tech.id)}
                                      aria-label={`Toggle sub-techniques for ${tech.id}`}
                                      className="rounded p-0.5 text-text-secondary hover:text-text-primary"
                                    >
                                      {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                                    </button>
                                  )}
                                </div>
                                {observed && (
                                  <div className="mt-1 inline-block rounded bg-critical/20 px-1.5 py-0.2 font-mono text-[10px] font-semibold text-critical">
                                    {tech.observedCount} incident(s)
                                  </div>
                                )}
                              </div>

                              {expanded && subTechs.length > 0 && (
                                <div className="ml-2 space-y-1 border-l border-border pl-2">
                                  {subTechs.map((sub) => (
                                    <button
                                      key={sub.id}
                                      type="button"
                                      onClick={() => setSelectedTechId(sub.id)}
                                      className={`w-full rounded border p-1.5 text-left text-[11px] ${
                                        selectedTech?.id === sub.id
                                          ? 'border-accent-primary bg-accent-primary/20'
                                          : sub.observedCount > 0
                                            ? 'border-warning/50 bg-warning/10'
                                            : 'border-border/60 bg-bg-card'
                                      }`}
                                    >
                                      <div className="flex items-center justify-between">
                                        <span className="font-mono font-semibold text-accent-secondary">{sub.id}</span>
                                        {sub.observedCount > 0 && (
                                          <span className="font-mono text-[10px] text-critical">{sub.observedCount}</span>
                                        )}
                                      </div>
                                      <div className="text-text-primary">{sub.name}</div>
                                    </button>
                                  ))}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
            </div>
          )}
        </div>

        {/* Technique Side Panel */}
        <aside className="lg:col-span-3 rounded-lg border border-border bg-bg-card p-4 space-y-3">
          {selectedTech ? (
            <>
              <div className="flex items-center justify-between border-b border-border pb-2">
                <div>
                  <span className="font-mono text-xs font-semibold text-accent-primary">{selectedTech.id}</span>
                  <h2 className="text-sm font-semibold text-text-primary">{selectedTech.name}</h2>
                </div>
                <Grid3x3 size={16} className="text-text-secondary" aria-hidden="true" />
              </div>

              <p className="text-xs text-text-secondary">{selectedTech.description}</p>

              <div className="text-xs">
                <span className="text-text-secondary">Platforms: </span>
                <span className="font-mono text-text-primary">{(selectedTech.platforms || []).join(', ')}</span>
              </div>

              <div className="space-y-2 pt-2 border-t border-border">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
                  Observed in Incidents ({selectedTech.relatedIncidents?.length || 0})
                </h3>
                {selectedTech.relatedIncidents?.length ? (
                  selectedTech.relatedIncidents.map((inc) => (
                    <Link
                      key={inc.id}
                      to={`/incidents/${inc.id}`}
                      className="flex items-center justify-between gap-2 rounded border border-border/70 bg-bg-surface px-2.5 py-2 text-xs hover:border-accent-primary"
                    >
                      <span className="font-mono font-semibold text-accent-primary">{inc.incidentId}</span>
                      <SeverityBadge level={inc.severity} />
                    </Link>
                  ))
                ) : (
                  <p className="text-xs text-text-secondary">Not observed in current seeded incidents.</p>
                )}
              </div>
            </>
          ) : (
            <p className="text-xs text-text-secondary">Select a technique to inspect its telemetry.</p>
          )}
        </aside>
      </div>
    </div>
  );
}
