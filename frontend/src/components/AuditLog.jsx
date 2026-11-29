import { useState } from "react";
import { get } from "../api/client.js";
import { Async, Badge, Button, Card, Table, useAction, useAsync } from "./ui.jsx";
import { fmtDate } from "../lib/format.js";

export default function AuditLog({ canVerify = false }) {
  const [f, setF] = useState({ action: "", outcome: "", since: "" });
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState(null);
  const [integrity, setIntegrity] = useState(null);
  const [run, pending] = useAction();
  const PAGE = 50;
  const params = { action: f.action.trim(), outcome: f.outcome, since: f.since ? new Date(f.since).toISOString() : "", limit: PAGE, offset: page * PAGE };
  const data = useAsync(() => get("/audit", params), [f.action, f.outcome, f.since, page]);
  const set = (k) => (e) => { setF({ ...f, [k]: e.target.value }); setPage(0); };
  return (
    <>
      <div className="row" style={{ marginBottom: 16 }}>
        <input className="search" placeholder="Action, e.g. login.failed" value={f.action} onChange={set("action")} aria-label="Action" />
        <select className="inline-select" value={f.outcome} onChange={set("outcome")} aria-label="Outcome">
          <option value="">Any outcome</option><option value="success">Success</option><option value="failure">Failure</option><option value="denied">Denied</option></select>
        <input type="datetime-local" className="inline-select" value={f.since} onChange={set("since")} aria-label="Since" />
        <div className="grow" />
        {canVerify && <Button loading={pending} onClick={async () => { const r = await run(() => get("/audit/verify")); if (r.ok) setIntegrity(r.data); }}>Verify chain integrity</Button>}
      </div>
      {integrity && (integrity.intact
        ? <div className="banner ok">Audit chain verified: no record has been altered or removed from the middle of the log.</div>
        : <div className="banner error">Audit chain broken at record #{integrity.first_invalid_id}. Records were modified or deleted.</div>)}
      <Card flush>
        <Async state={data}>{(rows) => (
          <>
            <Table rows={rows} onRowClick={(r) => setOpen(open?.id === r.id ? null : r)} empty="No audit records match." columns={[
              { key: "id", header: "#" }, { key: "at", header: "When", render: (r) => fmtDate(r.at) },
              { key: "action", header: "Action", render: (r) => <code>{r.action}</code> },
              { key: "outcome", header: "Outcome", render: (r) => <Badge tone={r.outcome === "success" ? "ok" : r.outcome === "denied" ? "high" : "crit"}>{r.outcome}</Badge> },
              { key: "actor_id", header: "Actor", render: (r) => <span className="mono small">{r.actor_id ? r.actor_id.slice(0, 8) : "—"}</span> },
              { key: "ip", header: "IP", render: (r) => <code>{r.ip || "—"}</code> },
            ]} />
            {open && <div style={{ padding: 14 }}><pre className="json mono">{JSON.stringify(open, null, 2)}</pre></div>}
            <div className="row" style={{ padding: 14, justifyContent: "space-between" }}>
              <span className="muted small">Page {page + 1} · click a row for full detail</span>
              <div className="row"><Button size="sm" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</Button>
                <Button size="sm" disabled={rows.length < PAGE} onClick={() => setPage(page + 1)}>Next</Button></div>
            </div>
          </>
        )}</Async>
      </Card>
    </>
  );
}

