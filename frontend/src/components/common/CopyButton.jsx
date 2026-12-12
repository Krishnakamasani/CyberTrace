import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { useToast } from '../../context/ToastContext';

/**
 * Copies text to clipboard with accessible visual and toast feedback.
 * @param {{ value: string, label?: string, size?: 14|16, className?: string }} props
 */
export function CopyButton({ value, label = 'Copy to clipboard', size = 14, className = '' }) {
  const [copied, setCopied] = useState(false);
  const { addToast } = useToast();

  const handleCopy = async (e) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(String(value ?? ''));
      setCopied(true);
      addToast({ title: 'Copied', message: String(value ?? '').slice(0, 64), tone: 'success', durationMs: 2200 });
      setTimeout(() => setCopied(false), 1800);
    } catch {
      addToast({ title: 'Copy unavailable', message: 'Clipboard access was blocked by the browser.', tone: 'warning' });
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={label}
      title={copied ? 'Copied!' : label}
      className={`inline-flex items-center justify-center rounded border border-border/70 bg-bg-elevated/70 p-1 text-text-secondary transition-colors duration-150 hover:border-accent-primary/60 hover:text-accent-primary ${className}`}
    >
      {copied ? <Check size={size} className="text-success" aria-hidden="true" /> : <Copy size={size} aria-hidden="true" />}
    </button>
  );
}
