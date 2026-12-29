import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { mapEvidence, mapIncident, mapIoc, mapThreatIntel, mapUser } from '../../adapters';
import { apiClient, clearStoredAuth, getAuthToken, setAuthToken } from '../api';
import { realServices } from '../realServices';
import { defaultHandlers, SAMPLE_IOC_DTO } from '../../test/mswHandlers';

const server = setupServer(...defaultHandlers);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => {
  server.resetHandlers();
  clearStoredAuth();
});
afterAll(() => server.close());

describe('Axios API Client, Interceptors & Adapters', () => {
  it('attaches Bearer token from memory/sessionStorage on outgoing requests', async () => {
    let seenAuth = '';
    server.use(
      http.get('/api/iocs', ({ request }) => {
        seenAuth = request.headers.get('authorization') || '';
        return HttpResponse.json({ rows: [], total: 0, page: 1, page_size: 10 });
      })
    );

    setAuthToken('jwt-token-xyz');
    await apiClient.get('/iocs');
    expect(seenAuth).toBe('Bearer jwt-token-xyz');
  });

  it('clears stored auth and emits tn:unauthorized once on 401', async () => {
    setAuthToken('expired-token');
    const listener = vi.fn();
    window.addEventListener('tn:unauthorized', listener);

    server.use(
      http.get('/api/iocs', () => HttpResponse.json({ detail: 'Token expired' }, { status: 401 }))
    );

    await expect(apiClient.get('/iocs')).rejects.toMatchObject({
      kind: 'unauthorized',
      status: 401,
    });
    expect(getAuthToken()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener('tn:unauthorized', listener);
  });

  it('normalizes 403 Forbidden without clearing auth session', async () => {
    setAuthToken('valid-viewer-token');
    server.use(
      http.get('/api/audit-logs', () =>
        HttpResponse.json({ detail: "Role 'VIEWER' lacks permission" }, { status: 403 })
      )
    );

    await expect(apiClient.get('/audit-logs')).rejects.toMatchObject({
      kind: 'forbidden',
      status: 403,
    });
    expect(getAuthToken()).toBe('valid-viewer-token');
  });

  it('normalizes FastAPI 422 validation detail array into fieldErrors', async () => {
    server.use(
      http.post('/api/iocs', () =>
        HttpResponse.json(
          { detail: [{ loc: ['body', 'value'], msg: 'Field required', type: 'missing' }] },
          { status: 422 }
        )
      )
    );

    await expect(apiClient.post('/iocs', {})).rejects.toMatchObject({
      kind: 'validation',
      status: 422,
      fieldErrors: { value: 'Field required' },
    });
  });

  it('normalizes network failures cleanly', async () => {
    server.use(http.get('/api/health', () => HttpResponse.error()));
    await expect(apiClient.get('/health')).rejects.toMatchObject({
      kind: 'network',
      status: 0,
    });
  });

  it('maps backend DTOs safely even with missing optional fields', () => {
    expect(mapUser({ id: 'u1', username: 'alice' })).toMatchObject({
      id: 'u1',
      username: 'alice',
      avatarInitials: 'AL',
      role: 'VIEWER',
    });
    expect(mapIoc(SAMPLE_IOC_DTO)).toMatchObject({
      normalizedValue: '185.234.72.19',
      riskScore: 87,
      riskLevel: 'CRITICAL',
      riskBreakdown: { rep: 25, asset: 15, corr: 18, mal: 15, rec: 9, mitre: 5 },
    });
    expect(mapIncident({ id: 'i1', incident_id: 'INC-1', risk_score: 76 })).toMatchObject({
      incidentId: 'INC-1',
      severity: 'CRITICAL',
      status: 'NEW',
    });
    expect(mapEvidence({ id: 'e1', incident_id: 'i1', filename: 'cap.pcap', sha256: 'abc', size_bytes: 12 })).toMatchObject({
      filename: 'cap.pcap',
      size: 12,
    });
    expect(mapThreatIntel({ id: 't1', ioc_id: 'ioc1', provider: 'MISP', is_synthetic: true })).toMatchObject({
      isSynthetic: true,
      threatActor: 'Unattributed',
    });
  });

  it('validates PDF header on realServices.reports.generate and rejects invalid blobs', async () => {
    URL.createObjectURL = vi.fn(() => 'blob:mock-url');
    URL.revokeObjectURL = vi.fn();

    const record = await realServices.reports.generate('Incident', 'INC-2026-0042', { username: 'analyst01' });
    expect(record.status).toBe('READY');
    expect(record.bytes).toBeGreaterThan(0);

    server.use(
      http.post('/api/reports/incident/:id', () =>
        new HttpResponse('NOT_A_PDF', { status: 200, headers: { 'Content-Type': 'text/plain' } })
      )
    );
    await expect(realServices.reports.generate('Incident', 'INC-2026-0042')).rejects.toThrow(/%PDF/);
  });

  it('surfaces backend lifecycle rejection reason on illegal transition', async () => {
    await expect(
      realServices.incidents.transition('INC-2026-0042', 'CLOSED', { comment: 'skip' })
    ).rejects.toMatchObject({
      status: 400,
      message: expect.stringMatching(/Invalid status transition/),
    });
  });

  it('connects GAP-002..GAP-009 service methods cleanly via MSW', async () => {
    const dash = await realServices.dashboard.getSummary('30d');
    expect(dash.series).toHaveLength(1);
    expect(dash.gaps).toBeUndefined();

    const graph = await realServices.graph.getThreatGraph(SAMPLE_IOC_DTO.id);
    expect(graph.focusIoc.normalizedValue).toBe('185.234.72.19');

    const rot = await realServices.settings.rotateMockKey();
    expect(rot.maskedKey).toBe('tnx_demo••••••••9f2a');
    expect(rot.oneTimeToken).toBe('tnx_demo_secret_token_once');
  });
});
