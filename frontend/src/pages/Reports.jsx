import { useState } from 'react';
import { Download, FileJson, FileText } from 'lucide-react';
import { env } from '../config/env';
import { REPORT_TYPES } from '../config/scoringConfig';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { RoleGate } from '../routes/RoleGate';
import { services } from '../services';
import { formatTimestamp } from '../utils/format';
import { generateAndDownloadPdfReport } from '../utils/pdf/buildReport';
import { DemoBadge, RiskBadge, SeverityBadge, SimulatedBadge, StatusBadge } from '../components/badges';
import { BackendGapState, ErrorState, ExplainBar, Loading } from '../components/common';
import { PageHeader } from '../components/layout';

export default function Reports() {
  useDocumentTitle('Reports');
  const { user } = useAuth();
  const { useUtc } = useTheme();
  const { addToast } = useToast();

  const [reportType, setReportType] = useState(REPORT_TYPES[0]);
  const [selectedSubjectId, setSelectedSubjectId] = useState('');
  const [generating, setGenerating] = useState(false);

  const listState = useAsync(() => services.reports.list(), []);
  const incidents = listState.data?.incidents || [];
  const subjectId = selectedSubjectId || incidents[0]?.incidentId || incidents[0]?.id || '';

  const previewState = useAsync(
    () => (subjectId ? services.reports.buildPayload(reportType, subjectId) : Promise.resolve(null)),
    [reportType, subjectId]
  );

  const handleGeneratePdf = async () => {
    if (!subjectId) return;
    setGenerating(true);
    try {
      const record = await services.reports.generate(reportType, subjectId, user);
      const filename = env.useDemoData && previewState.data
        ? generateAndDownloadPdfReport(previewState.data, user?.username || 'analyst')
        : record.filename || `${subjectId}_dossier.pdf`;
      addToast({
        title: 'PDF Generated & Downloaded',
        message: `${filename} (${record.id})`,
        tone: 'success',
      });
      listState.retry();
    } catch (err) {
      addToast({ title: 'PDF Generation Failed', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setGenerating(false);
    }
  };

  const handleDownloadJson = () => {
    if (!previewState.data) return;
    const blob = new Blob([JSON.stringify(previewState.data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ThreatNexus_${reportType.replace(/\s+/g, '_')}_${subjectId}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    addToast({ title: 'JSON Payload Downloaded', tone: 'success' });
  };

  if (listState.error) return <ErrorState error={listState.error} onRetry={listState.retry} />;
  if (listState.loading && !listState.data) return <Loading cards={1} rows={6} />;

  const payload = previewState.data;
  const incident = payload?.incident;
  const primaryIoc = payload?.iocs?.[0];

  return (
    <div className="space-y-4">
      <PageHeader
        title="SOC Reports & Dossiers"
        subtitle={
          env.useDemoData
            ? 'Generate browser-rendered ThreatNexus PDF & JSON reports backed by canonical scenario telemetry'
            : 'Generate and download server-rendered ReportLab PDF dossiers via FastAPI'
        }
        breadcrumbs={[{ label: 'Insights' }, { label: 'Reports' }]}
        actions={
          <>
            <button
              type="button"
              onClick={handleDownloadJson}
              disabled={!payload}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs font-medium text-text-primary hover:border-accent-primary disabled:opacity-40"
            >
              <FileJson size={14} aria-hidden="true" />
              <span>Download JSON</span>
            </button>
            <RoleGate allowedRoles={['ADMIN', 'ANALYST']}>
              <button
                type="button"
                onClick={handleGeneratePdf}
                disabled={generating || !payload}
                className="inline-flex items-center gap-1.5 rounded-md border border-accent-primary/60 bg-accent-primary px-3 py-1.5 text-xs font-semibold text-bg-base hover:bg-accent-primary/90 disabled:opacity-40"
              >
                <Download size={14} aria-hidden="true" />
                <span>{generating ? 'Generating PDF...' : 'Generate & Download PDF'}</span>
              </button>
            </RoleGate>
          </>
        }
      />

      {/* Config selectors */}
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-border bg-bg-card p-3 text-xs">
        <label className="flex items-center gap-2">
          <span className="font-medium text-text-secondary">Report Type:</span>
          <select
            value={reportType}
            onChange={(e) => setReportType(e.target.value)}
            aria-label="Report type"
            className="rounded border border-border bg-bg-surface px-2.5 py-1.5 text-xs text-text-primary"
          >
            {REPORT_TYPES.map((rt) => (
              <option key={rt} value={rt}>
                {rt}
              </option>
            ))}
          </select>
        </label>

        <label className="flex items-center gap-2">
          <span className="font-medium text-text-secondary">Subject Incident:</span>
          <select
            value={subjectId}
            onChange={(e) => setSelectedSubjectId(e.target.value)}
            aria-label="Subject incident"
            className="rounded border border-border bg-bg-surface px-2.5 py-1.5 font-mono text-xs text-text-primary"
          >
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.incidentId || inc.id}>
                {inc.incidentId} — {inc.title.slice(0, 42)}
              </option>
            ))}
          </select>
        </label>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Generated Reports History */}
        <section className="lg:col-span-4 rounded-lg border border-border bg-bg-card p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-text-primary">Report Catalog ({listState.data?.reports?.length || 0})</h2>
            {(env.useDemoData || listState.data?.isSynthetic) && <DemoBadge />}
          </div>
          {listState.data?.historyGap && (
            <BackendGapState
              title="Server Report History Unavailable"
              endpoint={listState.data.historyGap}
              description="Showing reports downloaded in this browser session. PDF generation uses live FastAPI POST /api/reports/incident/{id}."
            />
          )}
          <div className="space-y-2 max-h-[620px] overflow-y-auto">
            {(listState.data?.reports || []).map((r) => (
              <div key={r.id} className="rounded border border-border/70 bg-bg-surface/60 p-3 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1 font-mono font-semibold text-accent-primary">
                    <FileText size={14} aria-hidden="true" />
                    {r.id}
                  </span>
                  <StatusBadge status={r.status} />
                </div>
                <div className="font-medium text-text-primary">{r.title}</div>
                <div className="text-[11px] text-text-secondary">
                  {r.type} • {r.author?.username || r.generatedBy} • {formatTimestamp(r.generatedAt, useUtc)}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Live HTML Report Preview Pane (§9.14) */}
        <section className="lg:col-span-8 rounded-lg border border-border bg-bg-card p-5 space-y-5">
          {previewState.loading || !payload ? (
            <Loading cards={1} rows={5} />
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    {(env.useDemoData || payload.isSynthetic) && (
                      <>
                        <DemoBadge label="DEMO / SYNTHETIC REPORT PREVIEW" />
                        <SimulatedBadge />
                      </>
                    )}
                  </div>
                  <h2 className="mt-2 text-lg font-semibold text-text-primary">
                    ThreatNexus {reportType} Dossier — {incident.incidentId}
                  </h2>
                  <p className="text-xs text-text-secondary">
                    Prepared by {user?.username || 'analyst01'} • {formatTimestamp(payload.generatedAt, useUtc)}
                  </p>
                </div>
                <SeverityBadge level={incident.severity} />
              </div>

              <div className="space-y-1.5 text-xs">
                <h3 className="font-semibold uppercase tracking-wider text-text-secondary">Executive Summary</h3>
                <p className="font-medium text-text-primary">{incident.title}</p>
                <p className="text-text-secondary">{incident.description}</p>
              </div>

              {primaryIoc && (
                <div className="rounded border border-border bg-bg-surface/60 p-3 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-accent-primary">
                      Primary Indicator: {primaryIoc.normalizedValue}
                    </span>
                    <RiskBadge score={primaryIoc.riskScore} />
                  </div>
                  <ExplainBar breakdown={primaryIoc.riskBreakdown} totalScore={primaryIoc.riskScore} />
                </div>
              )}

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
                <div className="rounded border border-border/70 bg-bg-surface/60 p-3">
                  <h3 className="mb-1.5 font-semibold text-text-primary">MITRE ATT&amp;CK ({payload.techniques?.length || 0})</h3>
                  <ul className="space-y-1 font-mono text-[11px] text-text-secondary">
                    {(payload.techniques || []).map((t) => (
                      <li key={t.id}>
                        <strong className="text-accent-primary">{t.id}</strong> — {t.name}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="rounded border border-border/70 bg-bg-surface/60 p-3">
                  <h3 className="mb-1.5 font-semibold text-text-primary">Evidence &amp; Custody ({payload.evidence?.length || 0})</h3>
                  <ul className="space-y-1 font-mono text-[11px] text-text-secondary">
                    {(payload.evidence || []).map((ev) => (
                      <li key={ev.id} className="truncate">
                        {ev.filename} — <span className="text-success">{ev.integrityStatus}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="border-t border-border pt-3 text-center font-mono text-[11px] text-text-secondary">
                {env.useDemoData
                  ? 'DEMO / SYNTHETIC INTELLIGENCE • GENERATED IN BROWSER VIA JSPDF'
                  : 'SERVER-RENDERED REPORTLAB PDF DOSSIER • POST /api/reports/incident/{id}'}
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
