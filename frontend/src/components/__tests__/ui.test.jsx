import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { DemoBadge, RiskBadge, SimulatedBadge } from '../badges';
import { ExplainBar } from '../common';
import NotFound from '../../pages/NotFound';

describe('ThreatNexus Shared UI & Honesty Components', () => {
  it('renders RiskBadge with score and severity label (never color-only)', () => {
    render(<RiskBadge score={87} />);
    expect(screen.getByText('87')).toBeInTheDocument();
    expect(screen.getByText('CRITICAL')).toBeInTheDocument();
  });

  it('renders DemoBadge and SimulatedBadge honesty indicators', () => {
    render(
      <div>
        <DemoBadge />
        <SimulatedBadge />
      </div>
    );
    expect(screen.getByText('DEMO / SYNTHETIC')).toBeInTheDocument();
    expect(screen.getByText('SIMULATED')).toBeInTheDocument();
  });

  it('renders ExplainBar with exact 6-contributor total', () => {
    render(
      <ExplainBar
        breakdown={{ rep: 25, asset: 15, corr: 18, mal: 15, rec: 9, mitre: 5 }}
      />
    );
    expect(screen.getByText('87 / 100')).toBeInTheDocument();
    expect(screen.getByText('25/30')).toBeInTheDocument();
    expect(screen.getByText('15/20')).toBeInTheDocument();
  });

  it('renders NotFound page with Back to Dashboard link', () => {
    render(
      <MemoryRouter>
        <NotFound />
      </MemoryRouter>
    );
    expect(screen.getByText('Route not found in ThreatNexus')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /back to dashboard/i })).toHaveAttribute('href', '/dashboard');
  });
});
