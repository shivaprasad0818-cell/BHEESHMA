import { lazy, Suspense } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useAuth } from "./auth/AuthContext.jsx";
import Layout, { SUPER_ADMIN_NAV } from "./components/Layout.jsx";
import { Spinner } from "./components/ui.jsx";
import Account from "./pages/Account.jsx";
import { ForgotPassword, Login, Register, ResetPassword, VerifyEmail } from "./pages/AuthPages.jsx";

// Pages load on demand so the first screen stays small.
const Findings = lazy(() => import("./pages/company/Findings.jsx"));
const Reports = lazy(() => import("./pages/company/Reports.jsx"));
const Scans = lazy(() => import("./pages/company/Scans.jsx"));
const Assets = lazy(() => import("./pages/company/Assets.jsx"));
const Authorizations = lazy(() => import("./pages/company/Authorizations.jsx"));
const CompanyAudit = lazy(() => import("./pages/company/Audit.jsx"));
const Dashboard = lazy(() => import("./pages/company/Dashboard.jsx"));
const CompanySettings = lazy(() => import("./pages/company/Settings.jsx"));
const Team = lazy(() => import("./pages/company/Team.jsx"));
const CompanyDetail = lazy(() => import("./pages/admin/CompanyDetail.jsx"));
const Companies = lazy(() => import("./pages/admin/Companies.jsx"));
const Config = lazy(() => import("./pages/admin/Config.jsx"));
const Monitoring = lazy(() => import("./pages/admin/Monitoring.jsx"));
const Overview = lazy(() => import("./pages/admin/Overview.jsx"));
const Users = lazy(() => import("./pages/admin/Users.jsx"));

const ROLE_ROUTES = ["/company", "/manager", "/tester", "/analyst", "/client"];

function Protected({ roles, children }) {
  const { status, user } = useAuth();
  const loc = useLocation();
  if (status === "loading") return <div className="auth-wrap"><Spinner /></div>;
  if (status !== "authed") return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  if (roles && !roles.includes(user.role)) return <Navigate to={user.dashboard} replace />;
  return children;
}

function Home() {
  const { status, user } = useAuth();
  if (status === "loading") return <div className="auth-wrap"><Spinner /></div>;
  return <Navigate to={status === "authed" ? user.dashboard : "/login"} replace />;
}

// Navigation lists only pages that exist and that the user's permissions allow.
// The backend enforces the same permissions; this just avoids dead links.
function RoleLayout() {
  const { user } = useAuth();
  const can = (p) => user.permissions.includes(p);
  const nav = [{ to: user.dashboard, label: "Dashboard", icon: "home", end: true }];
  if (can("asset.view")) nav.push({ to: "/assets", label: "Assets", icon: "assets" });
  if (can("scan.create") || can("scan.approve")) nav.push({ to: "/authorizations", label: "Scan authorizations", icon: "authz" });
  if (can("scan.execute")) nav.push({ to: "/scans", label: "Scans", icon: "scan" });
  if (can("vulnerability.view")) nav.push({ to: "/findings", label: "Findings", icon: "bug" });
  if (can("report.download")) nav.push({ to: "/reports", label: "Reports", icon: "report" });
  if (can("user.view")) nav.push({ to: "/team", label: "Team", icon: "users" });
  if (can("company.view") && can("policy.manage")) nav.push({ to: "/settings", label: "Company settings", icon: "config" });
  if (can("audit.view")) nav.push({ to: "/audit", label: "Audit log", icon: "monitoring" });
  return <Layout nav={nav} subtitle="Security platform" />;
}

// Company pages need a company: platform accounts (no organization_id) are sent to their own dashboard. The API enforces this too.
function Guard({ perm, children, platform = false }) {
  const { user } = useAuth();
  const ok = user.permissions.includes(perm) && (platform || !!user.organization_id);
  return ok ? children : <Navigate to={user.dashboard} replace />;
}

function GuardAny({ perms, children }) {
  const { user } = useAuth();
  return perms.some((p) => user.permissions.includes(p)) && user.organization_id ? children : <Navigate to={user.dashboard} replace />;
}

export default function App() {
  const { status, user } = useAuth();
  const guestOnly = (el) => (status === "authed" ? <Navigate to={user.dashboard} replace /> : el);
  return (
    <Suspense fallback={<Spinner />}>
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/login" element={guestOnly(<Login />)} />
      <Route path="/register" element={guestOnly(<Register />)} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password" element={<ResetPassword />} />
      <Route path="/verify-email" element={<VerifyEmail />} />

      <Route element={<Protected roles={["super_admin"]}><Layout nav={SUPER_ADMIN_NAV} subtitle="Platform administration" /></Protected>}>
        <Route path="/admin" element={<Overview />} />
        <Route path="/admin/companies" element={<Companies />} />
        <Route path="/admin/companies/:id" element={<CompanyDetail />} />
        <Route path="/admin/users" element={<Users />} />
        <Route path="/admin/monitoring" element={<Monitoring />} />
        <Route path="/admin/config" element={<Config />} />
      </Route>

      <Route element={<Protected><RoleLayout /></Protected>}>
        {ROLE_ROUTES.map((p) => <Route key={p} path={p} element={<Dashboard />} />)}
        <Route path="/assets" element={<Guard perm="asset.view"><Assets /></Guard>} />
        <Route path="/authorizations" element={<GuardAny perms={["scan.create", "scan.approve"]}><Authorizations /></GuardAny>} />
        <Route path="/scans" element={<Guard perm="scan.execute"><Scans /></Guard>} />
        <Route path="/findings" element={<Guard perm="vulnerability.view"><Findings /></Guard>} />
        <Route path="/reports" element={<Guard perm="report.download"><Reports /></Guard>} />
        <Route path="/team" element={<Guard perm="user.view"><Team /></Guard>} />
        <Route path="/settings" element={<Guard perm="policy.manage"><CompanySettings /></Guard>} />
        <Route path="/audit" element={<Guard perm="audit.view"><CompanyAudit /></Guard>} />
        <Route path="/account" element={<Account />} />
      </Route>
      <Route path="*" element={<Home />} />
    </Routes>
    </Suspense>
  );
}
