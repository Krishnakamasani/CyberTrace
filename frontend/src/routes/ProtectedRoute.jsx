import { Navigate, Outlet, useLocation } from 'react-router-dom';
import { ROUTES } from '../config/routes';
import { useAuth } from '../context/AuthContext';

/**
 * Route guard redirecting unauthenticated requests to /login with original target preserved (§7.3 & §8).
 */
export function ProtectedRoute() {
  const { isAuthenticated } = useAuth();
  const location = useLocation();

  if (!isAuthenticated) {
    const next = encodeURIComponent(`${location.pathname}${location.search}`);
    return <Navigate to={`${ROUTES.LOGIN}?next=${next}`} replace />;
  }

  return <Outlet />;
}
