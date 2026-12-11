/**
 * Accessibility helper utilities.
 */

export function handleTableRowKeyDown(event, onActivate) {
  if (!onActivate) return;
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    onActivate(event);
  }
}

export function getFocusableElements(container) {
  if (!container) return [];
  return Array.from(
    container.querySelectorAll(
      'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )
  );
}
