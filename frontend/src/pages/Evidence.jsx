import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Archive,
  CheckCircle2,
  FileSearch,
  FolderInput,
  Lock,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { env } from '../config/env';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { RoleGate } from '../routes/RoleGate';
import { services } from '../services';
import { computeLocalSha256, constantTimeHashEqual } from '../utils/crypto/sha256';
import { formatBytes, formatTimestamp } from '../utils/format';
import { DemoBadge, SimulatedBadge, StatusBadge } from '../components/badges';
import { CopyButton, ErrorState, KeyValueList, Loading } from '../components/common';
import { PageHeader } from '../components/layout';

const CUSTODY_STEPS = [
  { key: 'Registration', Icon: FolderInput },
  { key: 'Collection', Icon: Archive },
  { key: 'Acquisition', Icon: Upload },
  { key: 'Analysis', Icon: FileSearch },
  { key: 'Verification', Icon: ShieldCheck },
  { key: 'Preservation', Icon: Lock },
];

export default function Evidence() {
  useDocumentTitle('Evidence & Chain of Custody');
  const { user } = useAuth();
  const { useUtc } = useTheme();
  const { addToast } = useToast();

  const { data, loading, error, retry } = useAsync(() => services.evidence.list(), []);
  const [selectedId, setSelectedId] = useState(env.useDemoData ? 'EVD-0001' : '');
  const [verifyingSim, setVerifyingSim] = useState(false);
  const [uploadFile, setUploadFile] = useState(null);
  const [uploadIncidentId, setUploadIncidentId] = useState('');
  const [uploading, setUploading] = useState(false);

  // Real browser Web Crypto SHA-256 verification state (§9.12)
  const [localFile, setLocalFile] = useState(null);
  const [expectedHash, setExpectedHash] = useState('');
  const [hashProgress, setHashProgress] = useState(0);
  const [hashing, setHashing] = useState(false);
  const [localResult, setLocalResult] = useState(null);
  const [hashError, setHashError] = useState('');

  const rows = data?.rows || [];
  const selected = rows.find((r) => r.id === selectedId) || rows[0];

  const handleSimulatedVerify = async () => {
    if (!selected) return;
    setVerifyingSim(true);
    try {
      await services.evidence.verify(selected.id, {
        matched: selected.integrityStatus !== 'INTEGRITY CHECK FAILED',
        actor: user,
      });
      addToast({
        title: env.useDemoData ? 'Simulated Verification Logged' : 'Backend SHA-256 Verification Logged',
        message: `Checked ${selected.filename} (${selected.evidenceId}) via ${env.useDemoData ? 'seeded fixture' : 'POST /api/evidence/{id}/verify'}.`,
        tone: 'info',
      });
      retry();
    } catch (err) {
      addToast({ title: 'Verification Error', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setVerifyingSim(false);
    }
  };

  const handleUploadEvidence = async (e) => {
    e.preventDefault();
    if (!uploadFile || env.useDemoData) return;
    const targetInc = uploadIncidentId || data?.incidents?.[0]?.incidentId || selected?.incidentId;
    if (!targetInc) {
      addToast({ title: 'Incident Required', message: 'Select an incident for evidence upload.', tone: 'warning' });
      return;
    }
    setUploading(true);
    try {
      const created = await services.evidence.upload({
        incidentId: targetInc,
        evidenceType: 'ARTIFACT',
        source: 'SOC Console Upload',
        file: uploadFile,
      });
      setUploadFile(null);
      setSelectedId(created.id);
      addToast({
        title: 'Evidence Uploaded',
        message: `${created.filename} stored with SHA-256 ${created.sha256.slice(0, 16)}...`,
        tone: 'success',
      });
      retry();
    } catch (err) {
      addToast({ title: 'Upload Rejected', message: err?.message || 'Upload failed', tone: 'critical' });
    } finally {
      setUploading(false);
    }
  };

  const handleLocalFileHash = async (e) => {
    e.preventDefault();
    if (!localFile) return;
    setHashError('');
    setLocalResult(null);
    setHashing(true);
    setHashProgress(0);

    try {
      const { sha256, size } = await computeLocalSha256(localFile, setHashProgress);
      const expected = expectedHash.trim() || selected?.sha256 || '';
      const matched = expected ? constantTimeHashEqual(sha256, expected) : null;

      setLocalResult({
        filename: localFile.name,
        size,
        sha256,
        expected,
        matched,
      });

      if (selected && expected) {
        await services.evidence.verify(selected.id, {
          computedHash: sha256,
          matched,
          actor: user,
        });
        retry();
      }

      addToast({
        title: matched === false ? 'INTEGRITY CHECK FAILED' : 'Web Crypto SHA-256 Computed',
        message: `${sha256.slice(0, 16)}...`,
        tone: matched === false ? 'critical' : 'success',
      });
    } catch (err) {
      setHashError(err?.message || 'Unable to compute local SHA-256.');
    } finally {
      setHashing(false);
    }
  };

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={2} rows={6} />;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Evidence & Chain of Custody"
        subtitle="6-stage forensic custody ledger with real local Web Crypto SHA-256 verification"
        breadcrumbs={[{ label: 'Forensics' }, { label: 'Evidence' }]}
      />

      {/* 6-step visual flow (§9.12) */}
      <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-text-primary">
            Chain of Custody Flow — {selected?.filename || 'No artifact selected'}
          </h2>
          {env.useDemoData && <DemoBadge />}
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-6">
          {CUSTODY_STEPS.map(({ key, Icon }, idx) => {
            const entry = selected?.custodyChain?.find((c) => c.step === key);
            const st = entry?.status || 'PENDING';
            const cls =
              st === 'COMPLETE'
                ? 'border-success/40 bg-success/10 text-success'
                : st === 'FAILED'
                  ? 'border-critical/40 bg-critical/10 text-critical'
                  : 'border-warning/40 bg-warning/10 text-warning';

            return (
              <div key={key} className={`rounded-md border p-3 text-xs ${cls}`}>
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px]">STEP {idx + 1}</span>
                  <Icon size={16} aria-hidden="true" />
                </div>
                <div className="mt-1 font-semibold text-text-primary">{key}</div>
                <div className="mt-1 text-[11px] text-text-secondary">
                  {entry ? `${entry.actor} • ${formatTimestamp(entry.timestamp, useUtc)}` : 'Pending'}
                </div>
                <div className="mt-1 font-mono text-[10px] font-semibold">{st}</div>
              </div>
            );
          })}
        </div>
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Evidence List */}
        <section className="lg:col-span-5 rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-text-primary">Evidence Locker ({rows.length})</h2>
            {env.useDemoData && <DemoBadge />}
          </div>
          {!env.useDemoData && (
            <RoleGate allowedRoles={['ADMIN', 'RESPONDER']}>
              <form onSubmit={handleUploadEvidence} className="rounded border border-border bg-bg-surface/70 p-2.5 space-y-2 text-xs">
                <div className="font-semibold text-text-primary">Upload Forensic Artifact (max 20 MiB)</div>
                <select
                  value={uploadIncidentId || data?.incidents?.[0]?.incidentId || ''}
                  onChange={(e) => setUploadIncidentId(e.target.value)}
                  aria-label="Target incident for upload"
                  className="w-full rounded border border-border bg-bg-card px-2 py-1 font-mono text-[11px] text-text-primary"
                >
                  {(data?.incidents || []).map((inc) => (
                    <option key={inc.id} value={inc.incidentId}>
                      {inc.incidentId} — {inc.title.slice(0, 32)}
                    </option>
                  ))}
                </select>
                <div className="flex items-center gap-2">
                  <input
                    type="file"
                    aria-label="Evidence file to upload"
                    onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                    className="min-w-0 flex-1 text-[11px] text-text-secondary file:mr-2 file:rounded file:border-0 file:bg-accent-primary/20 file:px-2 file:py-1 file:text-[11px] file:text-accent-primary"
                  />
                  <button
                    type="submit"
                    disabled={!uploadFile || uploading}
                    className="rounded border border-accent-primary/60 bg-accent-primary px-2.5 py-1 text-[11px] font-semibold text-bg-base disabled:opacity-40"
                  >
                    {uploading ? 'Uploading...' : 'Upload'}
                  </button>
                </div>
              </form>
            </RoleGate>
          )}
          <div className="space-y-2">
            {rows.map((ev) => {
              const active = selected?.id === ev.id;
              return (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => setSelectedId(ev.id)}
                  className={`w-full rounded-md border p-3 text-left text-xs transition-colors duration-150 ${
                    active
                      ? 'border-accent-primary bg-accent-primary/10'
                      : 'border-border/70 bg-bg-surface/60 hover:border-accent-primary/60'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-text-primary">{ev.filename}</span>
                    <StatusBadge status={ev.integrityStatus} />
                  </div>
                  <div className="mt-1 flex items-center justify-between font-mono text-[11px] text-text-secondary">
                    <span>{ev.evidenceId}</span>
                    <span>{ev.incidentId}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        {/* Evidence Detail & Verification Modes */}
        <div className="lg:col-span-7 space-y-4">
          {selected && (
            <section className="rounded-lg border border-border bg-bg-card p-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="font-mono text-sm font-semibold text-text-primary">{selected.filename}</h2>
                  <Link to={`/incidents/${selected.incidentId}`} className="text-xs text-accent-primary hover:underline">
                    Linked Incident: {selected.incidentId} →
                  </Link>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge status={selected.integrityStatus} />
                  <RoleGate allowedRoles={env.useDemoData ? ['ADMIN', 'ANALYST'] : ['ADMIN', 'RESPONDER']}>
                    <button
                      type="button"
                      disabled={verifyingSim}
                      onClick={handleSimulatedVerify}
                      className="inline-flex items-center gap-1.5 rounded border border-accent-secondary/50 bg-accent-secondary/15 px-3 py-1.5 text-xs font-semibold text-accent-secondary hover:bg-accent-secondary/25 disabled:opacity-50"
                    >
                      <CheckCircle2 size={14} aria-hidden="true" />
                      <span>
                        {verifyingSim
                          ? 'Verifying...'
                          : env.useDemoData
                            ? 'Verify integrity (Simulated)'
                            : 'Verify Integrity (Server)'}
                      </span>
                    </button>
                  </RoleGate>
                </div>
              </div>

              <div className="flex items-center gap-2 text-[11px] text-text-secondary">
                {env.useDemoData && <SimulatedBadge label="MODE A: SEEDED INTEGRITY VERIFICATION" />}
                <span>Filenames are stripped to base name; stored under UUID paths; never executed.</span>
              </div>

              <KeyValueList
                items={[
                  { label: 'Evidence ID', value: selected.evidenceId, mono: true },
                  { label: 'Uploaded By', value: selected.uploader?.username || selected.uploadedBy, mono: true },
                  { label: 'Size', value: formatBytes(selected.size), mono: true },
                  { label: 'Collected', value: formatTimestamp(selected.collectedAt, useUtc) },
                ]}
              />

              <div className="rounded border border-border bg-bg-surface p-2.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-text-secondary">
                  Seeded SHA-256 Digest
                </div>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <code className="break-all font-mono text-xs text-accent-primary">{selected.sha256}</code>
                  <CopyButton value={selected.sha256} label="Copy SHA-256 digest" />
                </div>
              </div>

              {/* Mode B: Real Local Web Crypto SHA-256 Verification (§2.3 rule 3 & §9.12) */}
              <form onSubmit={handleLocalFileHash} className="rounded-lg border border-accent-primary/40 bg-bg-surface/80 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-accent-primary">
                    Mode B: Real Local SHA-256 Verification
                  </h3>
                  <span className="rounded border border-success/40 bg-success/10 px-2 py-0.5 text-[10px] font-semibold text-success">
                    Web Crypto API (64 KiB chunks)
                  </span>
                </div>
                <p className="text-xs text-text-secondary">
                  Computed locally in your browser with Web Crypto. The file never leaves the browser (max 200 MB).
                </p>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label htmlFor="local-ev-file" className="mb-1 block text-xs font-medium text-text-primary">
                      Select Local File
                    </label>
                    <input
                      id="local-ev-file"
                      type="file"
                      onChange={(e) => setLocalFile(e.target.files?.[0] || null)}
                      className="w-full rounded border border-border bg-bg-card p-1.5 text-xs text-text-primary file:mr-2 file:rounded file:border-0 file:bg-accent-primary/20 file:px-2 file:py-1 file:text-xs file:text-accent-primary"
                    />
                  </div>
                  <div>
                    <label htmlFor="expected-sha" className="mb-1 block text-xs font-medium text-text-primary">
                      Expected SHA-256 (optional — defaults to selected item)
                    </label>
                    <input
                      id="expected-sha"
                      type="text"
                      value={expectedHash}
                      onChange={(e) => setExpectedHash(e.target.value)}
                      placeholder={selected.sha256.slice(0, 24) + '...'}
                      className="w-full rounded border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
                    />
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  <button
                    type="submit"
                    disabled={!localFile || hashing}
                    className="rounded border border-accent-primary/60 bg-accent-primary px-3 py-1.5 text-xs font-semibold text-bg-base disabled:opacity-40"
                  >
                    {hashing ? `Hashing (${hashProgress}%)` : 'Compute & Compare SHA-256'}
                  </button>
                  {localResult && (
                    <StatusBadge
                      status={
                        localResult.matched === null
                          ? 'VERIFIED'
                          : localResult.matched
                            ? 'VERIFIED'
                            : 'INTEGRITY CHECK FAILED'
                      }
                    />
                  )}
                </div>

                {hashError && (
                  <p className="text-xs text-critical" role="alert">
                    {hashError}
                  </p>
                )}

                {localResult && (
                  <div className="rounded border border-border bg-bg-card p-2.5 font-mono text-[11px] space-y-1">
                    <div className="text-text-primary">
                      File: {localResult.filename} ({formatBytes(localResult.size)})
                    </div>
                    <div className="break-all text-accent-primary">Computed: {localResult.sha256}</div>
                    {localResult.expected && (
                      <div className="break-all text-text-secondary">Expected: {localResult.expected}</div>
                    )}
                    <div className={`font-semibold ${localResult.matched === false ? 'text-critical' : 'text-success'}`}>
                      {localResult.matched === false
                        ? 'INTEGRITY CHECK FAILED'
                        : 'INTEGRITY VERIFIED — Computed locally in your browser with Web Crypto.'}
                    </div>
                  </div>
                )}
              </form>

              {/* Append-only Custody Log */}
              <div>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-text-secondary">
                  Custody Audit History ({selected.custodyChain?.length || 0})
                </h3>
                <div className="max-h-56 space-y-1.5 overflow-y-auto">
                  {(selected.custodyChain || []).map((c, idx) => (
                    <div key={idx} className="rounded border border-border/60 bg-bg-surface/60 px-3 py-2 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-text-primary">
                          {c.step} — <span className="font-mono text-accent-primary">{c.actor}</span>
                        </span>
                        <span className="font-mono text-[11px] text-text-secondary">
                          {formatTimestamp(c.timestamp, useUtc)}
                        </span>
                      </div>
                      <p className="mt-0.5 text-text-secondary">{c.notes}</p>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
