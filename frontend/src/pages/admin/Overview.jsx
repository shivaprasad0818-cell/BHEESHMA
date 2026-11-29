import { Link } from "react-router-dom";
import { Area, AreaChart, Bar as RBar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { get } from "../../api/client.js";
import { Async, Badge, Button, Card, PageHead, Stat, Table, useAsync } from "../../components/ui.jsx";
import { SEVERITY_TONE, fmtDate, title } from "../../lib/format.js";

const COLORS = { grid: "#232c40", axis: "#8b96ad", ok: "#2ecc8f", crit: "#ff4d5e", blue: "#2f7bff", cyan: "#22d3ee", high: "#ff9f43", warn: "#f5c542" };
const tip = { contentStyle: { background: "#151b28", border: "1px solid #2f3a54", borderRadius: 10, color: "#e7ecf6" }, labelStyle: { color: "#8b96ad" } };
const STATUS_COLOR = { active: COLORS.ok, pending: COLORS.warn, suspended: COLORS.high, deactivated: "#6b7691", rejected: COLORS.crit };

export default function Overview() {
  const overview = useAsync(() => get("/platform/overview"), []);
  const analytics = useAsync(() => get("/monitoring/analytics", { days: 14 }), []);
  const security = useAsync(() => get("/monitoring/security", { hours: 24 }), []);
  const pending = useAsync(() => get("/companies", { status: "pending" }), []);

  return (
    <>
      <PageHead title="Platform overview" subtitle="Live state of every company, user and scan on the platform">
        <Button onClick={() => { overview.reload(); analytics.reload(); security.reload(); pending.reload(); }}>Refresh</Button>
      </PageHead>

      <Async state={overview} rows={4}>{(o) => (
        <>
          <div className="grid cols-4">
            <Stat label="Companies" value={o.companies.total} sub={`${o.companies.active} active · ${o.companies.suspended} suspended`} tone="info" />
            <Stat label="Pending approval" value={o.companies.pending} sub="Awaiting review" tone={o.companies.pending ? "warn" : "ok"} />
            <Stat label="Registered users" value={o.users.total} sub={`${o.users.active} active`} tone="cyan" />
            <Stat label="Scans" value={o.scans.total} sub={`${o.scans.running} running · ${o.scans.last_30_days} in 30 days`} tone="info" />
          </div>
          <div className="grid cols-4" style={{ marginTop: 16 }}>
            <Stat label="Vulnerabilities found" value={o.vulnerabilities.total} tone="high" />
            <Stat label="Critical" value={o.vulnerabilities.critical} tone={o.vulnerabilities.critical ? "crit" : "ok"} />
            <Stat label="Failed logins (24h)" value={o.security.failed_logins_24h} tone={o.security.failed_logins_24h ? "high" : "ok"} />
            <Stat label="Locked accounts" value={o.security.locked_accounts} tone={o.security.locked_accounts ? "crit" : "ok"} />
          </div>

          <div className="grid cols-main" style={{ marginTop: 16 }}>
            <Card title="Platform activity · last 14 days">
              <Async state={analytics} rows={5}>{(a) => (
                <div style={{ height: 270 }}>
                  <ResponsiveContainer>
                    <AreaChart data={a.days.map((d) => ({ ...d, day: d.date.slice(5) }))} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                      <defs>
                        <linearGradient id="gS" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={COLORS.blue} stopOpacity={0.5} /><stop offset="100%" stopColor={COLORS.blue} stopOpacity={0} /></linearGradient>
                        <linearGradient id="gL" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={COLORS.cyan} stopOpacity={0.4} /><stop offset="100%" stopColor={COLORS.cyan} stopOpacity={0} /></linearGradient>
                      </defs>
                      <CartesianGrid stroke={COLORS.grid} strokeDasharray="3 3" vertical={false} />
                      <XAxis dataKey="day" stroke={COLORS.axis} fontSize={12} tickLine={false} />
                      <YAxis stroke={COLORS.axis} fontSize={12} allowDecimals={false} tickLine={false} axisLine={false} />
                      <Tooltip {...tip} />
                      <Area type="monotone" dataKey="scans_created" name="Scans" stroke={COLORS.blue} fill="url(#gS)" strokeWidth={2} />
                      <Area type="monotone" dataKey="logins_success" name="Sign-ins" stroke={COLORS.cyan} fill="url(#gL)" strokeWidth={2} />
                      <Area type="monotone" dataKey="logins_failed" name="Failed sign-ins" stroke={COLORS.crit} fill="none" strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}</Async>
            </Card>
            <Card title="Companies by status">
              <div style={{ height: 270 }}>
                <ResponsiveContainer>
                  <BarChart layout="vertical" margin={{ left: 12, right: 12 }}
                    data={["active", "pending", "suspended", "deactivated", "rejected"].map((s) => ({ status: title(s), key: s, count: o.companies[s] }))}>
                    <CartesianGrid stroke={COLORS.grid} strokeDasharray="3 3" horizontal={false} />
                    <XAxis type="number" stroke={COLORS.axis} fontSize={12} allowDecimals={false} />
                    <YAxis type="category" dataKey="status" stroke={COLORS.axis} fontSize={12} width={86} tickLine={false} />
                    <Tooltip {...tip} cursor={{ fill: "rgba(47,123,255,0.08)" }} />
                    <RBar dataKey="count" name="Companies" radius={[0, 6, 6, 0]}>
                      {["active", "pending", "suspended", "deactivated", "rejected"].map((s) => <Cell key={s} fill={STATUS_COLOR[s]} />)}
                    </RBar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>
          </div>
        </>
      )}</Async>

      <div className="grid cols-2" style={{ marginTop: 16 }}>
        <Card title="Companies awaiting approval" flush actions={<Link to="/admin/companies">All companies →</Link>}>
          <Async state={pending}>{(rows) => (
            <Table rows={rows} empty="No registrations waiting for review." columns={[
              { key: "name", header: "Company", render: (r) => <Link to={`/admin/companies/${r.id}`}>{r.name}</Link> },
              { key: "contact_email", header: "Contact" },
              { key: "created_at", header: "Registered", render: (r) => fmtDate(r.created_at) },
            ]} />
          )}</Async>
        </Card>
        <Card title="Security alerts · last 24h" flush actions={<Link to="/admin/monitoring">Monitoring →</Link>}>
          <Async state={security}>{(s) => (
            s.alerts.length === 0 ? <div className="empty">No suspicious activity detected.</div> :
              s.alerts.slice(0, 6).map((a, i) => (
                <div key={i} className="alert-item">
                  <Badge tone={SEVERITY_TONE[a.severity]}>{a.severity}</Badge>
                  <div><strong>{title(a.type)}</strong> · <span className="mono">{a.subject}</span><div className="muted small">{a.detail}</div></div>
                </div>
              ))
          )}</Async>
        </Card>
      </div>
    </>
  );
}
