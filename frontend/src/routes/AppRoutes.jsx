import { lazy, Suspense } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { ErrorBoundary, Loading } from '../components/common';
import { MainLayout } from '../components/layout';
import { ROUTES } from '../config/routes';
import { ProtectedRoute } from './ProtectedRoute';

const Login = lazy(() => import('../pages/Login'));
const Dashboard = lazy(() => import('../pages/Dashboard'));
const IOCExplorer = lazy(() => import('../pages/IOCExplorer'));
const IOCDetails = lazy(() => import('../pages/IOCDetails'));
const ThreatIntelligence = lazy(() => import('../pages/ThreatIntelligence'));
const ThreatGraph = lazy(() => import('../pages/ThreatGraph'));
const AttackPath = lazy(() => import('../pages/AttackPath'));
const Investigation = lazy(() => import('../pages/Investigation'));
const Incidents = lazy(() => import('../pages/Incidents'));
const IncidentDetails = lazy(() => import('../pages/IncidentDetails'));
const Forensics = lazy(() => import('../pages/Forensics'));
const Evidence = lazy(() => import('../pages/Evidence'));
const MITREAttack = lazy(() => import('../pages/MITREAttack'));
const Reports = lazy(() => import('../pages/Reports'));
const Analytics = lazy(() => import('../pages/Analytics'));
const Settings = lazy(() => import('../pages/Settings'));
const NotFound = lazy(() => import('../pages/NotFound'));

function LazyPage({ Component }) {
  return (
    <ErrorBoundary>
      <Suspense fallback={<Loading />}>
        <Component />
      </Suspense>
    </ErrorBoundary>
  );
}

/**
 * Application route table with lazy page splitting and protected SOC shell (§8 & §11).
 */
export function AppRoutes() {
  return (
    <Routes>
      <Route path={ROUTES.LOGIN} element={<LazyPage Component={Login} />} />

      <Route element={<ProtectedRoute />}>
        <Route element={<MainLayout />}>
          <Route path="/" element={<Navigate to={ROUTES.DASHBOARD} replace />} />
          <Route path={ROUTES.DASHBOARD} element={<LazyPage Component={Dashboard} />} />
          <Route path={ROUTES.IOCS} element={<LazyPage Component={IOCExplorer} />} />
          <Route path={ROUTES.IOC_DETAILS} element={<LazyPage Component={IOCDetails} />} />
          <Route path={ROUTES.THREAT_INTELLIGENCE} element={<LazyPage Component={ThreatIntelligence} />} />
          <Route path={ROUTES.THREAT_GRAPH} element={<LazyPage Component={ThreatGraph} />} />
          <Route path={ROUTES.ATTACK_PATH} element={<LazyPage Component={AttackPath} />} />
          <Route path={ROUTES.INVESTIGATION} element={<LazyPage Component={Investigation} />} />
          <Route path={ROUTES.INVESTIGATION_INCIDENT} element={<LazyPage Component={Investigation} />} />
          <Route path={ROUTES.INCIDENTS} element={<LazyPage Component={Incidents} />} />
          <Route path={ROUTES.INCIDENT_DETAILS} element={<LazyPage Component={IncidentDetails} />} />
          <Route path={ROUTES.FORENSICS} element={<LazyPage Component={Forensics} />} />
          <Route path={ROUTES.EVIDENCE} element={<LazyPage Component={Evidence} />} />
          <Route path={ROUTES.MITRE} element={<LazyPage Component={MITREAttack} />} />
          <Route path={ROUTES.REPORTS} element={<LazyPage Component={Reports} />} />
          <Route path={ROUTES.ANALYTICS} element={<LazyPage Component={Analytics} />} />
          <Route path={ROUTES.SETTINGS} element={<LazyPage Component={Settings} />} />
        </Route>
      </Route>

      <Route path="*" element={<LazyPage Component={NotFound} />} />
    </Routes>
  );
}
