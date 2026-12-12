import { useEffect, useRef } from 'react';
import { X } from 'lucide-react';
import { getFocusableElements } from '../../utils/a11y';
import { Sidebar } from './Sidebar';

/**
 * Off-canvas mobile navigation drawer for viewports < 1024px (§11).
 * @param {{ open: boolean, onClose: () => void, onRequestLogout: () => void }} props
 */
export function MobileNav({ open, onClose, onRequestLogout }) {
  const drawerRef = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    const prevFocus = document.activeElement;
    const timer = setTimeout(() => {
      const focusables = getFocusableElements(drawerRef.current);
      focusables[0]?.focus();
    }, 0);

    const handleKey = (e) => {
      if (e.key === 'Escape') {
        onClose();
        return;
      }
      if (e.key === 'Tab') {
        const focusables = getFocusableElements(drawerRef.current);
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', handleKey);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('keydown', handleKey);
      prevFocus?.focus?.();
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex lg:hidden"
      role="dialog"
      aria-modal="true"
      aria-label="Mobile navigation"
    >
      <div
        className="fixed inset-0 bg-black/65 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      <div ref={drawerRef} className="relative z-10 flex h-full">
        <Sidebar
          isMobileDrawer
          onNavigate={onClose}
          onRequestLogout={() => {
            onClose();
            onRequestLogout();
          }}
        />
        <button
          type="button"
          onClick={onClose}
          aria-label="Close navigation menu"
          className="ml-2 mt-3 flex h-8 w-8 items-center justify-center rounded-md border border-border bg-bg-card text-text-primary"
        >
          <X size={16} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
