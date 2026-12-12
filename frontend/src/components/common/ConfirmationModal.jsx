import { useState } from 'react';
import { Modal } from './Modal';

/**
 * Confirmation dialog with optional confirmation text gate (§10).
 * @param {{
 *   open: boolean,
 *   title: string,
 *   body: import('react').ReactNode,
 *   confirmLabel?: string,
 *   cancelLabel?: string,
 *   tone?: 'primary'|'warning'|'critical',
 *   requireText?: string,
 *   commentLabel?: string,
 *   onConfirm: (comment?: string) => void,
 *   onCancel: () => void,
 *   loading?: boolean
 * }} props
 */
export function ConfirmationModal({
  open,
  title,
  body,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  tone = 'primary',
  requireText = '',
  commentLabel = '',
  onConfirm,
  onCancel,
  loading = false,
}) {
  const [typed, setTyped] = useState('');
  const [comment, setComment] = useState('');

  const textMatches = !requireText || typed.trim() === requireText;

  const btnCls =
    tone === 'critical'
      ? 'border-critical/60 bg-critical text-white hover:bg-critical/90'
      : tone === 'warning'
        ? 'border-warning/60 bg-warning text-bg-base hover:bg-warning/90'
        : 'border-accent-primary/60 bg-accent-primary text-bg-base hover:bg-accent-primary/90';

  const handleClose = () => {
    setTyped('');
    setComment('');
    onCancel();
  };

  const handleConfirm = () => {
    if (!textMatches || loading) return;
    const c = comment;
    setTyped('');
    setComment('');
    onConfirm(c);
  };

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title={title}
      size="sm"
      footer={
        <>
          <button
            type="button"
            onClick={handleClose}
            className="rounded-md border border-border bg-bg-elevated px-3 py-1.5 text-xs font-medium text-text-primary hover:border-text-secondary"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={!textMatches || loading}
            onClick={handleConfirm}
            className={`rounded-md border px-3 py-1.5 text-xs font-semibold transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-40 ${btnCls}`}
          >
            {loading ? 'Processing...' : confirmLabel}
          </button>
        </>
      }
    >
      <div className="space-y-3 text-xs text-text-secondary">
        <div>{body}</div>

        {commentLabel && (
          <div>
            <label className="mb-1 block font-medium text-text-primary">{commentLabel}</label>
            <textarea
              rows={2}
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder="Optional analyst rationale..."
              className="w-full rounded-md border border-border bg-bg-surface p-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            />
          </div>
        )}

        {requireText && (
          <div>
            <label className="mb-1 block font-medium text-text-primary">
              Type <code className="rounded bg-bg-elevated px-1.5 py-0.5 font-mono text-warning">{requireText}</code> to confirm
            </label>
            <input
              type="text"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              placeholder={requireText}
              className="w-full rounded-md border border-border bg-bg-surface px-2.5 py-1.5 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
            />
          </div>
        )}
      </div>
    </Modal>
  );
}
