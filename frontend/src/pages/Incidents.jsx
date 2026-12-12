import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Download, RotateCcw, SearchCode } from 'lucide-react';
import { INCIDENT_LIFECYCLE } from '../config/scoringConfig';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDebounce } from '../hooks/useDebounce';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { useTableState } from '../hooks/useTableState';
import { services } from '../services';
import { exportToCsv } from '../utils/csv';
import { formatTimestamp } from '../utils/format';
import { DemoBadge, RiskBadge, SeverityBadge, StatusBadge } from '../components/badges';
import { DataTable, EmptyState, FilterDropdown, SearchBar } from '../components/common';
import { PageHeader } from '../components/layout';

const SEVERITY_OPTIONS = [
  { value: 'CRITICAL', label: 'CRITICAL' },
  { value: 'HIGH', label: 'HIGH' },
  { value: 'MEDIUM', label: 'MEDIUM' },
  { value: 'LOW', label: 'LOW' },
];

const STATUS_OPTIONS = INCIDENT_LIFECYCLE.map((s) => ({ value: s, label: s }));
const PRIORITY_OPTIONS = [
  { value: '1', label: 'P1 (Immediate)' },
  { value: '2', label: 'P2 (High)' },
  { value: '3', label: 'P3 (Medium)' },
  { value: '4', label: 'P4 (Low)' },
];

export default function Incidents() {
  useDocumentTitle('Incidents');
  const navigate = useNavigate();
  const { useUtc } = useTheme();
  const { addToast } = useToast();

  const { state, updateParams, resetFilters } = useTableState({
    sortBy: 'createdAt',
    sortDir: 'desc',
    pageSize: 10,
  });

  const [searchDraft, setSearchDraft] = useState(state.search);
  const debouncedSearch = useDebounce(searchDraft, 250);

  const { data, loading, error, retry } = useAsync(
    () =>
      services.incidents.list({
        search: debouncedSearch,
        severities: state.severities,
        statuses: state.statuses,
        priority: state.priority,
        assignedTo: state.assignedTo,
        sortBy: state.sortBy,
        sortDir: state.sortDir,
        page: state.page,
        pageSize: state.pageSize,
      }),
    [
      debouncedSearch,
      state.severities,
      state.statuses,
      state.priority,
      state.assignedTo,
      state.sortBy,
      state.sortDir,
      state.page,
      state.pageSize,
    ]
  );

  const analystOptions = (data?.users || []).map((u) => ({ value: u.id, label: u.username }));
  const hasFilters =
    Boolean(searchDraft) ||
    state.severities.length > 0 ||
    state.statuses.length > 0 ||
    Boolean(state.priority) ||
    Boolean(state.assignedTo);

  const handleExport = () => {
    exportToCsv(
      'threatnexus_incidents_synthetic.csv',
      [
        { key: 'incidentId', label: 'Incident ID' },
        { key: 'title', label: 'Title' },
        { key: 'severity', label: 'Severity' },
        { key: 'status', label: 'Status' },
        { key: 'priority', label: 'Priority', accessor: (r) => `P${r.priority}` },
        { key: 'riskScore', label: 'Risk Score' },
        { key: 'assignedTo', label: 'Analyst', accessor: (r) => r.assignedUser?.username || 'Unassigned' },
        { key: 'createdAt', label: 'Created' },
      ],
      data?.rows || []
    );
    addToast({ title: 'Incidents Exported', tone: 'success' });
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Security Incidents"
        subtitle="Manage synthetic incidents across all 7 SOC lifecycle stages"
        breadcrumbs={[{ label: 'Operate' }, { label: 'Incidents' }]}
        actions={
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs font-medium text-text-primary hover:border-accent-primary"
          >
            <Download size={14} aria-hidden="true" />
            <span>Export CSV</span>
          </button>
        }
      />

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-bg-card p-3">
        <div className="flex flex-wrap items-center gap-2">
          <SearchBar
            value={searchDraft}
            onChange={(val) => {
              setSearchDraft(val);
              updateParams({ q: val, page: 1 });
            }}
            placeholder="Search incident ID or title..."
            ariaLabel="Search incidents"
            className="w-60 sm:w-72"
          />
          <FilterDropdown
            label="Severity"
            options={SEVERITY_OPTIONS}
            selected={state.severities}
            onChange={(next) => updateParams({ severities: next, page: 1 })}
          />
          <FilterDropdown
            label="Status"
            options={STATUS_OPTIONS}
            selected={state.statuses}
            onChange={(next) => updateParams({ statuses: next, page: 1 })}
          />
          <FilterDropdown
            label="Priority"
            multiple={false}
            options={PRIORITY_OPTIONS}
            selected={state.priority}
            onChange={(next) => updateParams({ priority: next, page: 1 })}
          />
          <FilterDropdown
            label="Analyst"
            multiple={false}
            options={analystOptions}
            selected={state.assignedTo}
            onChange={(next) => updateParams({ assignedTo: next, page: 1 })}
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
              <span>Clear</span>
            </button>
          )}
        </div>
        <div className="flex items-center gap-2 text-xs text-text-secondary">
          <DemoBadge />
          <span className="font-mono">
            <strong className="text-text-primary">{data?.total ?? 0}</strong> incident(s)
          </span>
        </div>
      </div>

      <DataTable
        ariaLabel="Security incidents table"
        loading={loading}
        error={error}
        onRetry={retry}
        rows={data?.rows || []}
        sort={{ sortBy: state.sortBy, sortDir: state.sortDir }}
        onSortChange={({ sortBy, sortDir }) => updateParams({ sortBy, sortDir, page: 1 })}
        onRowClick={(row) => navigate(`/incidents/${row.id}`)}
        emptyState={<EmptyState title="No matching incidents" />}
        pagination={{
          page: state.page,
          pageSize: state.pageSize,
          total: data?.total ?? 0,
          onPageChange: (page) => updateParams({ page }),
          onPageSizeChange: (pageSize) => updateParams({ pageSize, page: 1 }),
        }}
        columns={[
          {
            key: 'incidentId',
            label: 'Incident ID',
            sortable: true,
            render: (r) => (
              <Link
                to={`/incidents/${r.id}`}
                onClick={(e) => e.stopPropagation()}
                className="font-mono font-semibold text-accent-primary hover:underline"
              >
                {r.incidentId}
              </Link>
            ),
          },
          {
            key: 'title',
            label: 'Title',
            sortable: true,
            render: (r) => <span className="line-clamp-1 max-w-[260px] text-text-primary">{r.title}</span>,
          },
          { key: 'severity', label: 'Severity', sortable: true, render: (r) => <SeverityBadge level={r.severity} /> },
          { key: 'status', label: 'Status', sortable: true, render: (r) => <StatusBadge status={r.status} /> },
          {
            key: 'priority',
            label: 'Priority',
            sortable: true,
            render: (r) => <span className="font-mono font-semibold text-text-primary">P{r.priority}</span>,
          },
          {
            key: 'assignedTo',
            label: 'Analyst',
            render: (r) => <span className="font-mono text-text-secondary">{r.assignedUser?.username || 'Unassigned'}</span>,
          },
          { key: 'riskScore', label: 'Risk', sortable: true, render: (r) => <RiskBadge score={r.riskScore} /> },
          {
            key: 'createdAt',
            label: 'Created',
            sortable: true,
            render: (r) => <span className="whitespace-nowrap text-text-secondary">{formatTimestamp(r.createdAt, useUtc)}</span>,
          },
          {
            key: 'actions',
            label: 'Investigate',
            render: (r) => (
              <Link
                to={`/investigation/${r.id}`}
                onClick={(e) => e.stopPropagation()}
                className="inline-flex items-center gap-1 rounded border border-border bg-bg-surface px-2 py-1 text-[11px] font-medium text-accent-primary hover:border-accent-primary"
              >
                <SearchCode size={14} aria-hidden="true" />
                <span>Open</span>
              </Link>
            ),
          },
        ]}
      />
    </div>
  );
}
