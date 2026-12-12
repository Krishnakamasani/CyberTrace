import { useAuth } from '../context/AuthContext';
import { Tooltip } from '../components/common';

/**
 * UI convenience RBAC gate (§7.3).
 * NOTE: Client-side RBAC is convenience-only; the real FastAPI backend MUST enforce RBAC on every endpoint.
 *
 * @param {{
 *   allowedRoles: Array<'ADMIN'|'ANALYST'|'VIEWER'>,
 *   children: import('react').ReactNode,
 *   fallback?: import('react').ReactNode,
 *   disabledMessage?: string
 * }} props
 */
export function RoleGate({
  allowedRoles = ['ADMIN', 'ANALYST'],
  children,
  fallback = null,
  disabledMessage = 'Read-only role (VIEWER): action restricted to ANALYST or ADMIN.',
}) {
  const { user } = useAuth();
  const allowed = user && allowedRoles.includes(user.role);

  if (allowed) {
    return children;
  }

  if (fallback !== null) {
    return fallback;
  }

  return (
    <Tooltip content={disabledMessage}>
      <span className="inline-flex cursor-not-allowed opacity-50" aria-disabled="true">
        <span className="pointer-events-none">{children}</span>
      </span>
    </Tooltip>
  );
}
