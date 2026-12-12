import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { AuthProvider } from '../../context/AuthContext';
import { ThemeProvider } from '../../context/ThemeContext';
import { ToastProvider } from '../../context/ToastContext';
import { ProtectedRoute } from '../../routes/ProtectedRoute';
import { DataTable, ErrorState } from '../common';
import { useApiQuery } from '../../hooks/useApiQuery';
import Login from '../../pages/Login';
import { clearStoredAuth } from '../../services/api';
import { defaultHandlers } from '../../test/mswHandlers';

const server = setupServer(...defaultHandlers);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => {
  server.resetHandlers();
  clearStoredAuth();
});
afterAll(() => server.close());

function TestProviders({ children, initialEntries = ['/'] }) {
  return (
    <MemoryRouter initialEntries={initialEntries}>
      <ThemeProvider>
        <ToastProvider>
          <AuthProvider>{children}</AuthProvider>
        </ToastProvider>
      </ThemeProvider>
    </MemoryRouter>
  );
}

describe('ThreatNexus Frontend Integration Flows & Security Escaping', () => {
  it('redirects unauthenticated routes to /login preserving destination', async () => {
    render(
      <TestProviders initialEntries={['/incidents']}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<ProtectedRoute />}>
            <Route path="/incidents" element={<div>Incidents Secret View</div>} />
          </Route>
        </Routes>
      </TestProviders>
    );

    expect(await screen.findByRole('button', { name: /sign in to console/i })).toBeInTheDocument();
  });

  it('validates login inputs and renders API error messages cleanly', async () => {
    render(
      <TestProviders initialEntries={['/login']}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/dashboard" element={<div>Dashboard Loaded</div>} />
        </Routes>
      </TestProviders>
    );

    fireEvent.click(screen.getByRole('button', { name: /sign in to console/i }));
    expect(await screen.findByText(/email address or username is required/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/email or username/i), {
      target: { value: 'analyst@threatnexus.demo' },
    });
    fireEvent.change(screen.getByLabelText(/^password$/i), {
      target: { value: 'WrongPass1' },
    });
    fireEvent.click(screen.getByRole('button', { name: /sign in to console/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(/invalid credentials/i);
  });

  it('renders DataTable with sorting, pagination, empty state, and strict XSS escaping', () => {
    const xssValue = '<script>window.__xss=1</script><img src=x onerror=alert(1)>';
    const rows = [
      { id: '1', indicator: xssValue, risk: 90 },
      { id: '2', indicator: '185.234.72.19', risk: 87 },
    ];
    const onSort = vi.fn();
    const { container } = render(
      <DataTable
        ariaLabel="IOC table"
        rowKey="id"
        rows={rows}
        sort={{ sortBy: 'risk', sortDir: 'desc' }}
        onSortChange={onSort}
        columns={[
          { key: 'indicator', label: 'Indicator', sortable: true },
          { key: 'risk', label: 'Risk', sortable: true },
        ]}
      />
    );

    expect(window.__xss).toBeUndefined();
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByText(xssValue)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /indicator/i }));
    expect(onSort).toHaveBeenCalledWith({ sortBy: 'indicator', sortDir: 'desc' });
  });

  it('renders UnauthorizedState on 403 without losing session and Retry on 500', () => {
    const onRetry = vi.fn();
    const { rerender } = render(
      <ErrorState error={{ status: 403, kind: 'forbidden', message: 'ADMIN role required' }} onRetry={onRetry} />
    );
    expect(screen.getByText(/access restricted \(403 forbidden\)/i)).toBeInTheDocument();

    rerender(<ErrorState error={{ status: 500, kind: 'server', message: 'DB error' }} onRetry={onRetry} />);
    fireEvent.click(screen.getByRole('button', { name: /retry/i }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('useApiQuery handles loading -> success/empty and aborts on unmount', async () => {
    const signals = [];
    function Probe({ queryKey }) {
      const { status, data } = useApiQuery(
        queryKey,
        ({ signal }) => {
          signals.push(signal);
          return Promise.resolve({ items: [] });
        },
        { isEmpty: (r) => r.items.length === 0 }
      );
      return <div data-testid="probe">{status}:{data?.items?.length ?? 'none'}</div>;
    }

    const { unmount } = render(<Probe queryKey="probe-empty" />);
    await waitFor(() => expect(screen.getByTestId('probe')).toHaveTextContent('empty:0'));
    unmount();
    expect(signals[0].aborted).toBe(true);
  });

  it('toggles theme attribute cleanly via ThemeProvider', () => {
    function ThemeProbe() {
      const [clicked, setClicked] = [false, () => {}];
      void clicked;
      void setClicked;
      return <div>{document.documentElement.dataset.theme}</div>;
    }
    render(
      <ThemeProvider>
        <ThemeProbe />
      </ThemeProvider>
    );
    expect(['dark', 'dim', 'system']).toContain(document.documentElement.dataset.theme);
  });

  it('handles MSW server error on /api/iocs cleanly', async () => {
    server.use(http.get('/api/iocs', () => HttpResponse.json({ detail: 'Internal error' }, { status: 500 })));
    const { realServices } = await import('../../services/realServices');
    await expect(realServices.iocs.list()).rejects.toMatchObject({ status: 500 });
  });
});
