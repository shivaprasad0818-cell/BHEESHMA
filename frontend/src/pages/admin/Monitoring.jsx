import { useState } from "react";
import { get, post } from "../../api/client.js";
import { Async, Badge, Button, Card, PageHead, Stat, Table, Tabs, useAction, useAsync } from "../../components/ui.jsx";
import AuditLog from "../../components/AuditLog.jsx";
import { SEVERITY_TONE, STATUS_TONE, fmtAge, fmtDate, title } from "../../lib/format.js";

function SecurityTab() {
  const [hours, setHours] = useState(24);
  const data = useAsync(() => get("/monitoring/security", { hours }), [hours]);
  const [run] = useAction();
  return (
    <>
      <div className="row" style={{ marginBottom: 16 }}>
        <span className="muted">Window</span>
        <select className="inline-select" value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Time window">
          {[[1, "Last hour"], [24, "Last 24 hours"], [72, "Last 3 days"], [168, "Last 7 days"], [720, "Last 30 days"]].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <Button onClick={data.reload}>Refresh</Button>
      </div>
      <Async state={data} rows={4}>{(s) => (
        <>
          <div className="grid cols-4">
            <Stat label="Failed sign-ins" value={s.failed_logins.total} tone={s.failed_logins.total ? "high" : "ok"} />
            <Stat label="Successful sign-ins" value={s.successful_logins} tone="cyan" />
            <Stat label="Permission denials" value={s.permission_denials} tone={s.permission_denials ? "warn" : "ok"} />
            <Stat label="Token reuse events" value={s.token_reuse_events} tone={s.token_reuse_events ? "crit" : "ok"} />
          </div>
          {s.truncated && <div className="banner warn" style={{ marginTop: 16 }}>Very high event volume: only the most recent 50,000 events were analysed.</div>}
          <div style={{ marginTop: 16 }}>
            <Card title={`Suspicious activity (${s.alerts.length})`} flush>
              {s.alerts.length === 0 ? <div className="empty">No suspicious activity detected in this window.</div> : s.alerts.map((a, i) => (
                <div key={i} className="alert-item">
                  <Badge tone={SEVERITY_TONE[a.severity]}>{a.severity}</Badge>
                  <div className="grow"><strong>{title(a.type)}</strong> · <span className="mono">{a.subject}</span>
                    <div className="muted small">{a.detail}{a.at ? ` · ${fmtDate(a.at)}` : ""}</div></div>
                </div>
              ))}
            </Card>
          </div>
          <div className="grid cols-2" style={{ marginTop: 16 }}>
            <Card title="Top source IPs (failed sign-ins)" flush>
              <Table rows={s.failed_logins.top_ips} rowKey="ip" empty="No failed sign-ins." columns={[
                { key: "ip", header: "IP", render: (r) => <code>{r.ip}</code> }, { key: "failures", header: "Failures" }, { key: "distinct_accounts", header: "Accounts targeted" }]} />
            </Card>
            <Card title="Most targeted accounts" flush>
              <Table rows={s.failed_logins.top_accounts} rowKey="account" empty="No failed sign-ins." columns={[
                { key: "account", header: "Account" }, { key: "failures", header: "Failures" }]} />
            </Card>
          </div>
          <div style={{ marginTop: 16 }}>
            <Card title={`Currently locked accounts (${s.locked_accounts.length})`} flush>
              <Table rows={s.locked_accounts} rowKey="user_id" empty="No accounts are locked." columns={[
                { key: "email", header: "Account" }, { key: "locked_until", header: "Locked until", render: (r) => fmtDate(r.locked_until) },
                { key: "x", header: "", render: (r) => <Button size="sm" onClick={async () => { const x = await run(() => post(`/users/${r.user_id}/unlock`), "Account unlocked"); if (x.ok) data.reload(); }}>Unlock</Button> }]} />
            </Card>
          </div>
        </>
      )}</Async>
    </>
  );
}

function ScansTab() {
  const [status, setStatus] = useState("");
  const data = useAsync(() => get("/monitoring/scans", { status, limit: 100 }), [status]);
  return (
    <Async state={data} rows={4}>{(s) => (
      <>
        <div className="grid cols-4">
          <Stat label="Running" value={s.counts.running} tone="info" sub={s.overdue_running ? `${s.overdue_running} overdue` : "none overdue"} />
          <Stat label="Queued" value={s.counts.queued} tone="warn" sub={s.oldest_queued_age_seconds != null ? `oldest waiting ${fmtAge(s.oldest_queued_age_seconds)}` : ""} />
          <Stat label="Completed" value={s.counts.completed} tone="ok" />
          <Stat label="Failed / timed out" value={s.counts.failed + s.counts.timed_out} tone={s.counts.failed + s.counts.timed_out ? "crit" : "ok"} />
        </div>
        <div style={{ marginTop: 16 }}>
          <Card title="Scan executions" flush actions={
            <select className="inline-select" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
              <option value="">All statuses</option>{Object.keys(s.counts).map((k) => <option key={k} value={k}>{title(k)}</option>)}
            </select>}>
            <Table rows={s.jobs} empty="No scans have been run yet." columns={[
              { key: "company", header: "Company" }, { key: "target", header: "Target", render: (r) => <code>{r.target}</code> },
              { key: "module", header: "Module", render: (r) => title(r.module) },
              { key: "status", header: "Status", render: (r) => <div className="row"><Badge tone={STATUS_TONE[r.status]}>{title(r.status)}</Badge>{r.overdue && <Badge tone="crit">Overdue</Badge>}</div> },
              { key: "created_at", header: "Created", render: (r) => fmtDate(r.created_at) },
              { key: "worker_id", header: "Worker", render: (r) => r.worker_id || "—" },
              { key: "error", header: "Error", render: (r) => <span className="small" style={{ color: "var(--crit)" }}>{r.error || ""}</span> },
            ]} />
          </Card>
        </div>
      </>
    )}</Async>
  );
}

function WorkersTab() {
  const data = useAsync(() => get("/monitoring/workers"), []);
  return (
    <Async state={data}>{(w) => (
      <>
        <div className="row" style={{ marginBottom: 16 }}><Button onClick={data.reload}>Refresh</Button></div>
        {w.message && <div className={`banner ${w.configured ? "error" : "warn"}`}>{w.message}</div>}
        {w.reachable && (
          <>
            <div className="grid cols-3" style={{ marginBottom: 16 }}>
              <Stat label="Workers online" value={w.workers.filter((x) => x.status === "online").length} tone="ok" />
              <Stat label="Stale workers" value={w.workers.filter((x) => x.status === "stale").length} tone={w.workers.some((x) => x.status === "stale") ? "crit" : "ok"} />
              <Stat label="Queue depth" value={w.queue_depth} tone="info" />
            </div>
            <Card title="Background workers" flush>
              <Table rows={w.workers} rowKey="worker_id" empty="No workers have reported in. Start a scan worker." columns={[
                { key: "worker_id", header: "Worker", render: (r) => <code>{r.worker_id}</code> },
                { key: "status", header: "Status", render: (r) => <Badge tone={r.status === "online" ? "ok" : "crit"}>{title(r.status)}</Badge> },
                { key: "age_seconds", header: "Last heartbeat", render: (r) => `${fmtAge(r.age_seconds)} ago` },
                { key: "current_job", header: "Current job", render: (r) => r.current_job ? <code>{r.current_job}</code> : "idle" },
              ]} />
            </Card>
          </>
        )}
      </>
    )}</Async>
  );
}

export default function Monitoring() {
  const [tab, setTab] = useState("security");
  return (
    <>
      <PageHead title="Security monitoring" subtitle="Threat signals, scan execution, background workers and the audit trail" />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "security", label: "Security" }, { id: "scans", label: "Scan execution" }, { id: "workers", label: "Workers" }, { id: "audit", label: "Audit log" }]} />
      {tab === "security" && <SecurityTab />}
      {tab === "scans" && <ScansTab />}
      {tab === "workers" && <WorkersTab />}
      {tab === "audit" && <AuditLog canVerify />}
    </>
  );
}
