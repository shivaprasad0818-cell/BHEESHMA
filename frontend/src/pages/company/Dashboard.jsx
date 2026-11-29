import { Link } from "react-router-dom";
import { Bar as RBar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { get } from "../../api/client.js";
import { useAuth } from "../../auth/AuthContext.jsx";
import { Async, Badge, Card, PageHead, Stat, Table, Bar, useAsync } from "../../components/ui.jsx";
import { ROLE_LABEL, SEVERITIES, SEVERITY_COLOR, STATUS_TONE, fmtDate, title } from "../../lib/format.js";

const SUBTITLE = {
  company_admin: "Your company's security posture, team and usage",
  security_manager: "Findings, scan approvals and remediation across the company",
  penetration_tester: "Your scans and the findings they produced",
  security_analyst: "Findings awaiting triage and remediation progress",
  viewer: "Reviewed findings and reports shared with you",
};

function SeverityChart({ v }) {
  const data = SEVERITIES.map((s) => ({ name: title(s), key: s, value: v.by_severity[s] || 0 }));
  if (!v.total) return <div className="empty">No findings recorded yet.</div>;
  return (
    <div style={{ height: 220 }}>
      <ResponsiveContainer>
        <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -20 }}>
          <XAxis dataKey="name" stroke="#8a97b3" tickLine={false} axisLine={false} />
          <YAxis allowDecimals={false} stroke="#8a97b3" tickLine={false} axisLine={false} />
          <Tooltip cursor={{ fill: "rgba(255,255,255,.04)" }} contentStyle={{ background: "#0f172a", border: "1px solid #24304d", borderRadius: 8 }} />
          <RBar dataKey="value" radius={[4, 4, 0, 0]}>{data.map((d) => <Cell key={d.key} fill={SEVERITY_COLOR[d.key]} />)}</RBar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

function Findings({ v }) {
  const statuses = Object.entries(v.by_status);
  return (
    <>
      <div className="grid cols-4">
        <Stat label="Critical" value={v.by_severity.critical} tone={v.by_severity.critical ? "crit" : "ok"} />
        <Stat label="High" value={v.by_severity.high} tone={v.by_severity.high ? "high" : "ok"} />
        <Stat label={v.reviewed_only ? "Reviewed findings" : "Awaiting triage"} value={v.reviewed_only ? v.total : v.awaiting_triage} tone="info" />
        <Stat label="Critical/High still unresolved" value={v.needs_attention} tone={v.needs_attention ? "crit" : "ok"} />
      </div>
      <div className="grid cols-2" style={{ marginTop: 16 }}>
        <Card title="Findings by severity"><SeverityChart v={v} /></Card>
        <Card title="Findings by status">
          {statuses.every(([, n]) => !n) ? <div className="empty">No findings recorded yet.</div> :
            <div className="stack">{statuses.map(([k, n]) => (
              <div key={k} className="row" style={{ justifyContent: "space-between" }}>
                <span>{title(k)}</span><Badge tone={k === "resolved" ? "ok" : ""}>{n}</Badge></div>))}</div>}
          {v.reviewed_only && <div className="muted small" style={{ marginTop: 12 }}>Only findings reviewed by the security team are shown.</div>}
        </Card>
      </div>
    </>
  );
}

function Scans({ s }) {
  const c = s.by_status;
  return (
    <Card title={s.scope === "mine" ? "My scans" : "Scans"} flush>
      <div className="row" style={{ padding: "12px 16px" }}>
        {["queued", "running", "completed", "failed"].map((k) => <Badge key={k} tone={STATUS_TONE[k]}>{title(k)}: {c[k] || 0}</Badge>)}
      </div>
      <Table rows={s.recent} empty="No scans have been run yet." columns={[
        { key: "target", header: "Target", render: (r) => <code>{r.target}</code> },
        { key: "module", header: "Module", render: (r) => title(r.module) },
        { key: "status", header: "Status", render: (r) => <Badge tone={STATUS_TONE[r.status]}>{title(r.status)}</Badge> },
        { key: "created_at", header: "Created", render: (r) => fmtDate(r.created_at) }]} />
    </Card>
  );
}

function Remediation({ r }) {
  return (
    <Card title="Remediation">
      {r.total === 0 ? <div className="empty">No remediation tasks yet.</div> : (
        <div className="stack">
          <div className="row" style={{ justifyContent: "space-between" }}><span>{r.done} of {r.total} done</span><strong>{r.progress_pct}%</strong></div>
          <Bar used={r.done} max={r.total} />
          <div className="row"><Badge>{r.open} open</Badge>{r.overdue > 0 && <Badge tone="crit">{r.overdue} overdue</Badge>}</div>
        </div>)}
    </Card>
  );
}

function Assets({ a }) {
  return (
    <Card title="Assets">
      <div className="stack">
        <div className="row" style={{ justifyContent: "space-between" }}><span>Total registered</span><strong>{a.total}</strong></div>
        {a.total === 0 && <div className="muted small">No assets registered yet.</div>}
        {["verified", "pending", "unverified", "revoked"].map((k) => (
          <div key={k} className="row" style={{ justifyContent: "space-between" }}><span className="muted">{title(k)}</span><span>{a.by_authorization[k] || 0}</span></div>))}
        <div className="row" style={{ justifyContent: "space-between" }}><span className="muted">High criticality</span><span>{a.high_criticality}</span></div>
      </div>
    </Card>
  );
}

function Reports({ r }) {
  const entries = Object.entries(r.by_status).filter(([, n]) => n);
  return (
    <Card title="Reports">
      {entries.length === 0 ? <div className="empty">No reports available yet.</div> :
        <div className="stack">{entries.map(([k, n]) => <div key={k} className="row" style={{ justifyContent: "space-between" }}><span>{title(k)}</span><Badge>{n}</Badge></div>)}</div>}
      {r.restricted_to_approved && <div className="muted small" style={{ marginTop: 12 }}>You can see approved and released reports.</div>}
    </Card>
  );
}

function Company({ c }) {
  const sub = c.subscription;
  const rows = sub ? [["Users", c.usage.users, sub.max_users], ["Assets", c.usage.assets, sub.max_assets], ["Scans this month", c.usage.scans_this_month, sub.max_scans_per_month]] : [];
  return (
    <Card title={`Plan: ${sub ? title(sub.plan) : "none"}`}>
      {!sub && <div className="banner warn">No active subscription. Creating users, assets and scans is blocked until the platform team assigns one.</div>}
      <div className="stack">{rows.map(([l, used, max]) => (
        <div key={l}><div className="row" style={{ justifyContent: "space-between" }}><span>{l}</span><span className="muted">{used} / {max}</span></div><Bar used={used} max={max} /></div>))}</div>
    </Card>
  );
}

function Team({ t }) {
  return (
    <Card title={`Team (${t.total})`}>
      <div className="stack">
        {Object.entries(t.by_role).map(([k, n]) => <div key={k} className="row" style={{ justifyContent: "space-between" }}><span>{ROLE_LABEL[k] || title(k)}</span><span>{n}</span></div>)}
        {t.locked > 0 && <Badge tone="crit">{t.locked} locked account{t.locked > 1 ? "s" : ""}</Badge>}
      </div>
    </Card>
  );
}

function Activity({ rows }) {
  return (
    <Card title="Recent activity" flush>
      <Table rows={rows} rowKey="at" empty="No activity yet." columns={[
        { key: "at", header: "When", render: (r) => fmtDate(r.at) },
        { key: "actor", header: "Who", render: (r) => r.actor || "System" },
        { key: "action", header: "Action", render: (r) => title(r.action) },
        { key: "outcome", header: "", render: (r) => <Badge tone={r.outcome === "success" ? "ok" : "crit"}>{r.outcome}</Badge> }]} />
    </Card>
  );
}

export default function Dashboard() {
  const { user } = useAuth();
  const data = useAsync(() => get("/dashboard"), []);
  return (
    <>
      <PageHead title={`${ROLE_LABEL[user.role]} dashboard`} subtitle={SUBTITLE[user.role]} />
      <Async state={data} rows={4}>{({ sections: s }) => (
        <div className="stack" style={{ gap: 16 }}>
          {s.pending_authorizations > 0 && (
            <div className="banner warn">{s.pending_authorizations} scan authorization request{s.pending_authorizations > 1 ? "s" : ""} awaiting your approval.</div>)}
          {s.vulnerabilities && <Findings v={s.vulnerabilities} />}
          <div className="grid cols-2">
            {s.remediation && <Remediation r={s.remediation} />}
            {s.assets && <Assets a={s.assets} />}
            {s.reports && <Reports r={s.reports} />}
            {s.company && <Company c={s.company} />}
            {s.team && <Team t={s.team} />}
          </div>
          {s.scans && <Scans s={s.scans} />}
          {s.activity && <Activity rows={s.activity} />}
          {Object.keys(s).length === 0 && <div className="empty">Your role has no dashboard sections. Ask your company administrator about your access.</div>}
          <div className="muted small">Scanning, assets and reports are added in later stages; counts show zero until data exists. <Link to="/account">My account</Link></div>
        </div>)}
      </Async>
    </>
  );
}
