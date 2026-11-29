import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../auth/AuthContext.jsx";
import { ROLE_LABEL } from "../lib/format.js";
import { Button } from "./ui.jsx";

const icon = (d) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>
);
const ICONS = {
  overview: icon("M3 12l9-9 9 9M5 10v10h5v-6h4v6h5V10"),
  companies: icon("M4 21V6l8-3 8 3v15M9 21v-5h6v5M8 10h2M14 10h2"),
  users: icon("M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8M22 21v-2a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8"),
  monitoring: icon("M3 12h4l3-8 4 16 3-8h4"),
  config: icon("M12 15a3 3 0 100-6 3 3 0 000 6M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 01-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 010-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 014 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 010 4h-.1a1.7 1.7 0 00-1.5 1z"),
  account: icon("M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2M12 11a4 4 0 100-8 4 4 0 000 8"),
  assets: icon("M12 2l9 5v10l-9 5-9-5V7l9-5zM3 7l9 5 9-5M12 12v10"),
  authz: icon("M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3zM9 12l2 2 4-4"),
  scan: icon("M12 3a9 9 0 100 18 9 9 0 000-18zM12 12l5-5M12 7v5h5"),
  report: icon("M7 3h8l4 4v14H7zM14 3v5h5M10 13h6M10 17h6"),
  bug: icon("M12 8a4 4 0 00-4 4v3a4 4 0 008 0v-3a4 4 0 00-4-4zM9 5l1.5 2M15 5l-1.5 2M4 12h4M16 12h4M5 18l3-2M19 18l-3-2"),
  home: icon("M3 12l9-9 9 9M5 10v10h14V10"),
};

export const SUPER_ADMIN_NAV = [
  { to: "/admin", label: "Overview", icon: "overview", end: true },
  { to: "/admin/companies", label: "Companies", icon: "companies" },
  { to: "/admin/users", label: "Users", icon: "users" },
  { to: "/admin/monitoring", label: "Security Monitoring", icon: "monitoring" },
  { to: "/admin/config", label: "System Configuration", icon: "config" },
];

export default function Layout({ nav, subtitle }) {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const initials = (user.full_name || user.email).split(/\s+/).map((p) => p[0]).slice(0, 2).join("").toUpperCase();
  return (
    <div className="shell">
      <aside className={`sidebar ${open ? "open" : ""}`} onClick={() => setOpen(false)}>
        <div className="brand">
          <div className="brand-mark">B</div>
          <div><div className="brand-name">BHEESHMA</div><div className="brand-sub">{subtitle}</div></div>
        </div>
        <nav className="nav" aria-label="Main">
          {nav.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end}>{ICONS[n.icon]}{n.label}</NavLink>
          ))}
          <NavLink to="/account">{ICONS.account}My account</NavLink>
        </nav>
        <div className="sidebar-foot">Authorized testing only. All actions are audited.</div>
      </aside>
      <div className="main">
        <header className="topbar">
          <Button className="menu-btn" variant="ghost" onClick={() => setOpen((o) => !o)} aria-label="Menu">☰</Button>
          <span className="muted small grow">{ROLE_LABEL[user.role] || user.role}</span>
          <div className="who">
            <div style={{ textAlign: "right" }}>
              <div style={{ fontWeight: 600 }}>{user.full_name}</div>
              <div className="muted small">{user.email}</div>
            </div>
            <div className="avatar">{initials}</div>
            <Button size="sm" onClick={logout}>Sign out</Button>
          </div>
        </header>
        <main className="content"><Outlet /></main>
      </div>
    </div>
  );
}
