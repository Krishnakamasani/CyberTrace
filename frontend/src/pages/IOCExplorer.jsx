import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Download, Plus, RotateCcw } from 'lucide-react';
import { IOC_TYPES } from '../config/scoringConfig';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDebounce } from '../hooks/useDebounce';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { useTableState } from '../hooks/useTableState';
import { RoleGate } from '../routes/RoleGate';
import { services } from '../services';
import { exportToCsv } from '../utils/csv';
import { formatPercent, formatTimestamp } from '../utils/format';
import { normalizeIoc } from '../utils/ioc';
import { DemoBadge, IOCBadge, RiskBadge } from '../components/badges';
import {
  CopyButton,
  DataTable,
  EmptyState,
  FilterDropdown,
  Modal,
  SearchBar,
} from '../components/common';
import { PageHeader } from '../components/layout';

const SEVERITY_OPTIONS = [
  { value: 'CRITICAL', label: 'Critical (75–100)' },
  { value: 'HIGH', label: 'High (50–74)' },
  { value: 'MEDIUM', label: 'Medium (25–49)' },
  { value: 'LOW', label: 'Low (0–24)' },
];

export default function IOCExplorer() {
  useDocumentTitle('IOC Explorer');
  const navigate = useNavigate();
  const { user } = useAuth();
  const { useUtc } = useTheme();
  const { addToast } = useToast();

  const { state, updateParams, resetFilters } = useTableState({
    sortBy: 'riskScore',
    sortDir: 'desc',
    pageSize: 10,
  });

  const [searchDraft, setSearchDraft] = useState(state.search);
  const debouncedSearch = useDebounce(searchDraft, 250);

  const [addOpen, setAddOpen] = useState(false);
  const [newRaw, setNewRaw] = useState('');
  const [newType, setNewType] = useState('');
  const [newCat, setNewCat] = useState('C2 Infrastructure');
  const [newConf, setNewConf] = useState('0.80');
  const [submitting, setSubmitting] = useState(false);

  const { data, loading, error, retry } = useAsync(
    () =>
      services.iocs.list({
        search: debouncedSearch,
        types: state.types,
        severities: state.severities,
        category: state.category,
        sortBy: state.sortBy,
        sortDir: state.sortDir,
        page: state.page,
        pageSize: state.pageSize,
      }),
    [
      debouncedSearch,
      state.types,
      state.severities,
      state.category,
      state.sortBy,
      state.sortDir,
      state.page,
      state.pageSize,
    ]
  );

  const liveNorm = useMemo(() => normalizeIoc(newRaw, newType || undefined), [newRaw, newType]);

  const handleExportCsv = async () => {
    try {
      const full = await services.iocs.list({
        search: debouncedSearch,
        types: state.types,
        severities: state.severities,
        category: state.category,
        sortBy: state.sortBy,
        sortDir: state.sortDir,
        page: 1,
        pageSize: 500,
      });
      exportToCsv(
        'threatnexus_iocs_synthetic.csv',
        [
          { key: 'id', label: 'ID' },
          { key: 'normalizedValue', label: 'Normalized Value' },
          { key: 'type', label: 'Type' },
          { key: 'riskScore', label: 'Risk Score' },
          { key: 'riskLevel', label: 'Risk Level' },
          { key: 'confidence', label: 'Confidence', accessor: (r) => formatPercent(r.confidence) },
          { key: 'sightingCount', label: 'Sightings' },
          { key: 'threatCategory', label: 'Category' },
          { key: 'firstSeen', label: 'First Seen' },
          { key: 'lastSeen', label: 'Last Seen' },
        ],
        full.rows || []
      );
      addToast({ title: 'CSV Exported', message: `Exported ${full.rows?.length || 0} filtered IOC(s).`, tone: 'success' });
    } catch (err) {
      addToast({ title: 'Export Failed', message: err?.message || 'Could not export CSV', tone: 'critical' });
    }
  };

  const handleAddSubmit = async (e) => {
    e.preventDefault();
    if (!liveNorm.valid) return;
    setSubmitting(true);
    try {
      const created = await services.iocs.add(
        { value: newRaw, type: newType || undefined, threatCategory: newCat, confidence: Number(newConf) },
        user
      );
      addToast({ title: 'IOC Added (Synthetic)', message: `${created.normalizedValue} scored ${created.riskScore} ${created.riskLevel}`, tone: 'success' });
      setAddOpen(false);
      setNewRaw('');
      retry();
    } catch (err) {
      addToast({ title: 'Cannot Add IOC', message: err?.message || 'Validation failed', tone: 'critical' });
    } finally {
      setSubmitting(false);
    }
  };

  const categories = (data?.categories || []).map((c) => ({ value: c, label: c }));
  const typeOptions = IOC_TYPES.map((t) => ({ value: t, label: t.toUpperCase() }));
  const hasFilters =
    Boolean(searchDraft) || state.types.length > 0 || state.severities.length > 0 || Boolean(state.category);

  return (
    <div className="space-y-4">
      <PageHeader
        title="IOC Explorer"
        subtitle="Search, normalize, filter, and inspect synthetic indicators across all 8 canonical types"
        breadcrumbs={[{ label: 'Intelligence' }, { label: 'IOC Explorer' }]}
        actions={
          <>
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs font-medium text-text-primary transition-colors duration-150 hover:border-accent-primary"
            >
              <Download size={14} aria-hidden="true" />
              <span>Export CSV</span>
            </button>
            <RoleGate allowedRoles={['ADMIN', 'ANALYST']}>
              <button
                type="button"
                onClick={() => setAddOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-accent-primary/60 bg-accent-primary/15 px-3 py-1.5 text-xs font-semibold text-accent-primary transition-colors duration-150 hover:bg-accent-primary/25"
              >
                <Plus size={14} aria-hidden="true" />
                <span>Add IOC</span>
              </button>
            </RoleGate>
          </>
        }
      />

      {/* Filter bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-bg-card p-3">
        <div className="flex flex-wrap items-center gap-2">
          <SearchBar
            value={searchDraft}
            onChange={(val) => {
              setSearchDraft(val);
              updateParams({ q: val, page: 1 });
            }}
            placeholder="Search value, tag, or category (e.g. 185.234.72.19)..."
            ariaLabel="Search IOCs"
            className="w-64 sm:w-72"
          />
          <FilterDropdown
            label="Type"
            options={typeOptions}
            selected={state.types}
            onChange={(next) => updateParams({ types: next, page: 1 })}
          />
          <FilterDropdown
            label="Severity"
            options={SEVERITY_OPTIONS}
            selected={state.severities}
            onChange={(next) => updateParams({ severities: next, page: 1 })}
          />
          <FilterDropdown
            label="Category"
            multiple={false}
            options={categories}
            selected={state.category}
            onChange={(next) => updateParams({ category: next, page: 1 })}
          />
          {hasFilters && (
            <button
              type="button"
              onClick={() => {
                setSearchDraft('');
                resetFilters();
              }}
              className="inline-flex items-center gap-1 rounded border border-border bg-bg-surface px-2.5 py-1.5 text-xs text-text-secondary hover:text-text-primary"
            >
              <RotateCcw size={14} aria-hidden="true" />
              <span>Clear filters</span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-2 text-xs text-text-secondary">
          <DemoBadge />
          <span className="font-mono">
            <strong className="text-text-primary">{data?.total ?? 0}</strong> matching IOC(s)
          </span>
        </div>
      </div>

      <DataTable
        ariaLabel="IOC Explorer table"
        loading={loading}
        error={error}
        onRetry={retry}
        rows={data?.rows || []}
        sort={{ sortBy: state.sortBy, sortDir: state.sortDir }}
        onSortChange={({ sortBy, sortDir }) => updateParams({ sortBy, sortDir, page: 1 })}
        onRowClick={(row) => navigate(`/iocs/${row.id}`)}
        emptyState={
          <EmptyState
            title="No matching indicators"
            description="Clear or adjust your IOC filters to restore synthetic telemetry rows."
            action={
              hasFilters ? (
                <button
                  type="button"
                  onClick={() => {
                    setSearchDraft('');
                    resetFilters();
                  }}
                  className="rounded border border-accent-primary/50 bg-accent-primary/15 px-3 py-1.5 text-xs font-medium text-accent-primary"
                >
                  Clear all filters
                </button>
              ) : null
            }
          />
        }
        pagination={{
          page: state.page,
          pageSize: state.pageSize,
          total: data?.total ?? 0,
          onPageChange: (page) => updateParams({ page }),
          onPageSizeChange: (pageSize) => updateParams({ pageSize, page: 1 }),
        }}
        columns={[
          {
            key: 'normalizedValue',
            label: 'IOC Value',
            sortable: true,
            render: (row) => (
              <div className="flex items-center gap-2">
                <Link
                  to={`/iocs/${row.id}`}
                  onClick={(e) => e.stopPropagation()}
                  className="block max-w-[220px] truncate font-mono font-semibold text-accent-primary hover:underline"
                  title={row.normalizedValue}
                >
                  {row.normalizedValue}
                </Link>
                <CopyButton value={row.normalizedValue} label={`Copy ${row.normalizedValue}`} />
              </div>
            ),
          },
          { key: 'type', label: 'Type', sortable: true, render: (row) => <IOCBadge type={row.type} /> },
          {
            key: 'riskScore',
            label: 'Risk Score',
            sortable: true,
            render: (row) => (
              <div className="flex items-center gap-2">
                <RiskBadge score={row.riskScore} />
                <div className="hidden h-1.5 w-14 overflow-hidden rounded-full bg-bg-surface sm:block">
                  <div
                    className={`h-full ${
                      row.riskScore >= 75
                        ? 'bg-critical'
                        : row.riskScore >= 50
                          ? 'bg-warning'
                          : row.riskScore >= 25
                            ? 'bg-accent-primary'
                            : 'bg-success'
                    }`}
                    style={{ width: `${row.riskScore}%` }}
                  />
                </div>
              </div>
            ),
          },
          {
            key: 'confidence',
            label: 'Confidence',
            sortable: true,
            align: 'right',
            render: (row) => <span className="font-mono text-text-primary">{formatPercent(row.confidence)}</span>,
          },
          {
            key: 'sightingCount',
            label: 'Sightings',
            sortable: true,
            align: 'right',
            render: (row) => <span className="font-mono text-text-primary">{row.sightingCount}</span>,
          },
          { key: 'threatCategory', label: 'Category', sortable: true },
          {
            key: 'firstSeen',
            label: 'First Seen',
            sortable: true,
            render: (row) => <span className="whitespace-nowrap text-text-secondary">{formatTimestamp(row.firstSeen, useUtc)}</span>,
          },
          {
            key: 'lastSeen',
            label: 'Last Seen',
            sortable: true,
            render: (row) => <span className="whitespace-nowrap text-text-secondary">{formatTimestamp(row.lastSeen, useUtc)}</span>,
          },
        ]}
      />

      {/* Add IOC Modal */}
      <Modal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title="Add & Normalize Indicator (Synthetic)"
        subtitle="Runs live defanging, normalization, RFC validation, and deterministic risk scoring."
        size="md"
        footer={
          <>
            <button
              type="button"
              onClick={() => setAddOpen(false)}
              className="rounded-md border border-border bg-bg-elevated px-3 py-1.5 text-xs text-text-primary"
            >
              Cancel
            </button>
            <button
              type="submit"
              form="add-ioc-form"
              disabled={!liveNorm.valid || submitting}
              className="rounded-md border border-accent-primary/60 bg-accent-primary px-3 py-1.5 text-xs font-semibold text-bg-base disabled:opacity-40"
            >
              {submitting ? 'Saving...' : 'Submit Synthetic IOC'}
            </button>
          </>
        }
      >
        <form id="add-ioc-form" onSubmit={handleAddSubmit} className="space-y-3 text-xs">
          <div>
            <label htmlFor="new-ioc-val" className="mb-1 block font-medium text-text-primary">
              Raw Indicator (supports defanged e.g. <code>hxxps://evil[.]example/p</code> or <code>185[.]234[.]72[.]20</code>)
            </label>
            <input
              id="new-ioc-val"
              type="text"
              value={newRaw}
              onChange={(e) => setNewRaw(e.target.value)}
              placeholder="e.g. 203[.]0[.]113[.]99:443 or hxxps://bad[.]example/a"
              className="w-full rounded-md border border-border bg-bg-surface px-3 py-2 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label htmlFor="new-ioc-type" className="mb-1 block font-medium text-text-primary">
                Force Type (optional)
              </label>
              <select
                id="new-ioc-type"
                value={newType}
                onChange={(e) => setNewType(e.target.value)}
                className="w-full rounded-md border border-border bg-bg-surface px-2.5 py-1.5 text-xs text-text-primary"
              >
                <option value="">Auto-detect</option>
                {IOC_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="new-ioc-cat" className="mb-1 block font-medium text-text-primary">
                Category
              </label>
              <input
                id="new-ioc-cat"
                type="text"
                value={newCat}
                onChange={(e) => setNewCat(e.target.value)}
                className="w-full rounded-md border border-border bg-bg-surface px-2.5 py-1.5 text-xs text-text-primary"
              />
            </div>
            <div>
              <label htmlFor="new-ioc-conf" className="mb-1 block font-medium text-text-primary">
                Confidence (0–1)
              </label>
              <input
                id="new-ioc-conf"
                type="number"
                min="0"
                max="1"
                step="0.05"
                value={newConf}
                onChange={(e) => setNewConf(e.target.value)}
                className="w-full rounded-md border border-border bg-bg-surface px-2.5 py-1.5 font-mono text-xs text-text-primary"
              />
            </div>
          </div>

          {newRaw.trim() && (
            <div className="rounded-md border border-border bg-bg-surface/80 p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-text-primary">Live Normalization &amp; Validation</span>
                <span className={`font-mono text-[11px] font-semibold ${liveNorm.valid ? 'text-success' : 'text-critical'}`}>
                  {liveNorm.valid ? `VALID (${liveNorm.type?.toUpperCase()})` : 'INVALID'}
                </span>
              </div>
              <div className="font-mono text-xs text-accent-primary break-all">
                Normalized: {liveNorm.normalizedValue || '—'}
              </div>
              {liveNorm.steps?.length > 0 && (
                <ul className="list-disc space-y-0.5 pl-4 text-[11px] text-text-secondary">
                  {liveNorm.steps.map((s, idx) => (
                    <li key={idx}>{s}</li>
                  ))}
                </ul>
              )}
              {liveNorm.errors?.length > 0 && (
                <ul className="list-disc space-y-0.5 pl-4 text-[11px] text-critical">
                  {liveNorm.errors.map((err, idx) => (
                    <li key={idx}>{err}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </form>
      </Modal>
    </div>
  );
}
