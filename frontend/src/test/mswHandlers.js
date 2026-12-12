import { http, HttpResponse } from 'msw';

export const SAMPLE_USER_DTO = {
  id: '11111111-1111-4111-8111-111111111111',
  user_code: 'USR-0002',
  username: 'analyst01',
  email: 'analyst@threatnexus.demo',
  full_name: 'Marcus Cole',
  role: 'ANALYST',
  department: 'SOC',
  avatar_initials: 'MC',
  is_active: true,
  created_at: '2026-12-10T00:00:00Z',
};

export const SAMPLE_IOC_DTO = {
  id: '22222222-2222-4222-8222-222222222222',
  ioc_code: 'IOC-0001',
  value: '185.234.72.19',
  normalized_value: '185.234.72.19',
  type: 'ipv4',
  confidence: 0.92,
  risk_score: 87,
  risk_level: 'CRITICAL',
  sighting_count: 14,
  first_seen: '2026-12-10T00:00:00Z',
  last_seen: '2026-12-12T00:00:00Z',
  threat_category: 'C2 Infrastructure',
  tags: ['c2-beacon'],
  is_private: false,
  metadata: {
    risk_breakdown: { rep: 25, asset: 15, corr: 18, mal: 15, rec: 9, mitre: 5 },
  },
};

export const SAMPLE_INCIDENT_DTO = {
  id: '33333333-3333-4333-8333-333333333333',
  incident_id: 'INC-2026-0042',
  title: 'Operation Glass Harbor',
  description: 'Outbound C2 beaconing',
  severity: 'CRITICAL',
  status: 'INVESTIGATING',
  priority: 1,
  risk_score: 87,
  assigned_to: SAMPLE_USER_DTO.id,
  metadata: {
    ioc_ids: [SAMPLE_IOC_DTO.id],
    asset_ids: [],
    technique_ids: ['T1071.001'],
    notes: [],
    timeline: [],
  },
  created_at: '2026-12-11T00:00:00Z',
  updated_at: '2026-12-12T00:00:00Z',
};

function makeFakeJwt(expOffsetSec = 3600) {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = btoa(
    JSON.stringify({
      sub: SAMPLE_USER_DTO.id,
      role: SAMPLE_USER_DTO.role,
      exp: Math.floor(Date.now() / 1000) + expOffsetSec,
    })
  );
  return `${header}.${payload}.test-signature`;
}

export const defaultHandlers = [
  http.post('/api/auth/login', async ({ request }) => {
    const body = await request.json();
    if (body?.password === 'WrongPass1') {
      return HttpResponse.json({ detail: 'Invalid credentials.' }, { status: 401 });
    }
    return HttpResponse.json({
      access_token: makeFakeJwt(3600),
      token_type: 'bearer',
      expires_at: new Date(Date.now() + 3600 * 1000).toISOString(),
      user: SAMPLE_USER_DTO,
    });
  }),

  http.post('/api/auth/logout', () => HttpResponse.json({ ok: true })),
  http.get('/api/auth/me', () => HttpResponse.json(SAMPLE_USER_DTO)),
  http.get('/api/health', () =>
    HttpResponse.json({ status: 'ok', database: 'ok', version: '2.0.0', commit: 'abc1234' })
  ),
  http.get('/api/iocs', ({ request }) => {
    const url = new URL(request.url);
    const q = (url.searchParams.get('q') || '').toLowerCase();
    const rows = q && !SAMPLE_IOC_DTO.normalized_value.includes(q) ? [] : [SAMPLE_IOC_DTO];
    return HttpResponse.json({ rows, total: rows.length, page: 1, page_size: 10 });
  }),
  http.get('/api/iocs/:id', () => HttpResponse.json(SAMPLE_IOC_DTO)),
  http.get('/api/incidents', () => HttpResponse.json({ total: 1, rows: [SAMPLE_INCIDENT_DTO] })),
  http.get('/api/incidents/:id', () =>
    HttpResponse.json({ incident: SAMPLE_INCIDENT_DTO, response_actions: [] })
  ),
  http.post('/api/incidents/:id/transition', async ({ request }) => {
    const body = await request.json();
    if (body.next_status !== 'CONTAINED') {
      return HttpResponse.json(
        { detail: `Invalid status transition from INVESTIGATING to ${body.next_status}.` },
        { status: 400 }
      );
    }
    return HttpResponse.json({ ...SAMPLE_INCIDENT_DTO, status: 'CONTAINED' });
  }),
  http.get('/api/analytics/overview', () =>
    HttpResponse.json({
      counts: { iocs: 1, incidents: 1, events: 2, evidence: 1, threat_intel: 1 },
      avg_ioc_risk: 87.0,
      ioc_by_type: { ipv4: 1 },
      ioc_by_severity: { CRITICAL: 1 },
      incidents_by_status: { INVESTIGATING: 1 },
      incidents_by_severity: { CRITICAL: 1 },
    })
  ),
  http.get('/api/intelligence', () => HttpResponse.json([])),
  http.get('/api/mitre/matrix', () => HttpResponse.json({ tactics: [], techniques: [] })),
  http.post('/api/reports/incident/:id', () => {
    return new HttpResponse('%PDF-1.4\n%MockPDF', {
      status: 200,
      headers: { 'Content-Type': 'application/pdf' },
    });
  }),
];
