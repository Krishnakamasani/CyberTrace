import { Component } from 'react';
import { AlertTriangle, Check, Copy, RotateCcw } from 'lucide-react';

/**
 * React ErrorBoundary (§10) wrapping MainLayout and lazy routes with Retry and Copy error details.
 */
export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null, copied: false };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, info) {
    console.error('ThreatNexus ErrorBoundary caught error:', error, info);
  }

  handleRetry = () => {
    this.setState({ hasError: false, error: null, copied: false });
    if (typeof this.props.onReset === 'function') {
      this.props.onReset();
    }
  };

  handleCopy = async () => {
    const details = `${this.state.error?.name || 'Error'}: ${this.state.error?.message || 'Unknown error'}\n${this.state.error?.stack || ''}`;
    try {
      await navigator.clipboard.writeText(details);
      this.setState({ copied: true });
      setTimeout(() => this.setState({ copied: false }), 2000);
    } catch {
      // Clipboard may be unavailable in non-HTTPS contexts
    }
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-[280px] flex-col items-center justify-center rounded-lg border border-critical/40 bg-bg-card p-6 text-center" role="alert">
          <AlertTriangle size={24} className="mb-3 text-critical" aria-hidden="true" />
          <h2 className="text-base font-semibold text-text-primary">Something went wrong in this view</h2>
          <p className="mt-1 max-w-md text-xs text-text-secondary">
            {this.state.error?.message || 'An unexpected rendering error occurred.'}
          </p>
          <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
            <button
              type="button"
              onClick={this.handleRetry}
              className="inline-flex items-center gap-1.5 rounded-md border border-accent-primary/50 bg-accent-primary/15 px-3 py-1.5 text-xs font-medium text-accent-primary transition-colors duration-150 hover:bg-accent-primary/25"
            >
              <RotateCcw size={14} aria-hidden="true" />
              <span>Retry</span>
            </button>
            <button
              type="button"
              onClick={this.handleCopy}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-elevated px-3 py-1.5 text-xs font-medium text-text-primary transition-colors duration-150 hover:border-text-secondary"
            >
              {this.state.copied ? <Check size={14} className="text-success" aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
              <span>{this.state.copied ? 'Copied details' : 'Copy error details'}</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
