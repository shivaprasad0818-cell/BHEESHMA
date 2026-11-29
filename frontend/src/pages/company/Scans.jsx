import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { get, post } from "../../api/client.js";
import { useAuth } from "../../auth/AuthContext.jsx";
import { Async, Badge, Button, Card, Check, Field, Modal, PageHead, Table, useAction, useAsync } from "../../components/ui.jsx";
import { METHOD_LABEL, STATUS_TONE, fmtDate, title } from "../../lib/format.js";

const ACTIVE = ["queued", "running"];

function NewScan({ onClose, onCreated }) {
  const authz = useAsync(() => get("/scan-authorizations", { status: "approved", limit: 100 }), []);
  const caps = useAsync(() => get("/scans/capabilities"), []);
  const [sel, setSel] = useState("");
  const [f, setF] = useState({ methods: [], targets: "", tls_ports: "", ports: "" });
  const [file, setFile] = useState(null);
  const [run, pending] = useAction();
  const usable = (authz.data || []).filter((a) => a.effective_status === "approved");
  const cur = usable.find((a) => a.id === sel) || usable[0];
  useEffect(() => { setF((x) => ({ ...x, methods: [] })); }, [cur?.id]);
  const toggle = (m) => setF({ ...f, methods: f.methods.includes(m) ? f.methods.filter((x) => x !== m) : [...f.methods, m] });
  const submit = async () => {
    let upload_id;
    if (f.methods.includes("static_analysis")) {
      const fd = new FormData(); fd.append("file", file);
      const up = await run(() => post("/scans/uploads", fd), "Archive uploaded");
      if (!up.ok) return;
      upload_id = up.data.upload_id;
    }
    const body = {
      authorization_id: cur.id, methods: f.methods, upload_id,
      targets: f.targets.trim() ? f.targets.split(/[\s,]+/).filter(Boolean) : undefined,
      tls_ports: f.tls_ports.trim() ? f.tls_ports.split(/[\s,]+/).filter(Boolean).map(Number) : undefined,
      ports: f.ports.trim() || undefined,
    };
    const r = await run(() => post("/scans", body), "Scan queued");
    if (r.ok) onCreated();
  };
  const needsFile = f.methods.includes("static_analysis");
  return (
    <Modal wide title="New scan" onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={pending} disabled={!cur || f.methods.length === 0 || (needsFile && !file)} onClick={submit}>Start scan</Button></>}>
      <Async state={authz}>{() => (!cur ? (
        <div className="empty">No approved scan authorizations. Request one and have an approver approve it first. <Link to="/authorizations">Scan authorizations</Link></div>) : (
        <div className="stack">
          <Field label="Approved authorization"><select value={cur.id} onChange={(e) => setSel(e.target.value)}>
            {usable.map((a) => <option key={a.id} value={a.id}>{a.asset} · until {fmtDate(a.window_end)}</option>)}</select></Field>
          <div className="muted small">Targets: <span className="mono">{cur.authorized_ranges.join(", ")}</span> · window {fmtDate(cur.window_start)} → {fmtDate(cur.window_end)} · {cur.max_requests_per_second} requests/second</div>
          <Field label="What to run" help="Only methods the authorization covers are offered. Greyed-out ones cannot run right now.">
            <Async state={caps}>{(c) => <div className="stack">{cur.allowed_methods.map((m) => {
              const cap = c[m]; const ok = cap?.available && cap?.allowed_by_policy;
              return (<div key={m}><Check label={METHOD_LABEL[m] || title(m)} checked={f.methods.includes(m)} disabled={!ok} onChange={() => toggle(m)} />
                {!ok && <div className="muted small" style={{ marginLeft: 28 }}>{cap?.available === false ? cap.reason : "Not allowed by your company's security policy"}</div>}</div>);
            })}</div>}</Async>
          </Field>
          {needsFile && <Field label="Source code archive (.zip)" help="Scanned on the worker, then deleted. Hard-coded secrets are masked in stored evidence."><input type="file" accept=".zip" onChange={(e) => setFile(e.target.files[0] || null)} /></Field>}
          <details><summary className="muted small" style={{ cursor: "pointer" }}>Advanced options</summary>
            <div className="stack" style={{ marginTop: 10 }}>
              <Field label="Limit targets (optional)" help="Leave empty to scan everything the authorization covers."><input value={f.targets} onChange={(e) => setF({ ...f, targets: e.target.value })} /></Field>
              {f.methods.includes("port_scan") && <Field label="Ports (optional)" help="For example 22,80,443 or 1-1024. Default: the 1000 most common ports."><input value={f.ports} onChange={(e) => setF({ ...f, ports: e.target.value })} /></Field>}
              {f.methods.includes("tls_audit") && <Field label="TLS ports (optional)" help="Default 443."><input value={f.tls_ports} onChange={(e) => setF({ ...f, tls_ports: e.target.value })} /></Field>}
            </div>
          </details>
        </div>))}
      </Async>
    </Modal>
  );
}

function Detail({ id, onClose, onChanged }) {
  const { user } = useAuth();
  const scan = useAsync(() => get(`/scans/${id}`), [id]);
  const [run, pending] = useAction();
  useEffect(() => {
    if (!scan.data || !ACTIVE.includes(scan.data.status)) return undefined;
    const t = setInterval(scan.refresh, 3000);
    return () => clearInterval(t);
  }, [scan.data?.status]);
  return (
    <Modal wide title="Scan details" onClose={onClose}>
      <Async state={scan}>{(s) => (
        <div className="stack">
          <div className="row"><Badge tone={STATUS_TONE[s.status]}>{title(s.status)}</Badge>{s.cancel_requested && ACTIVE.includes(s.status) && <Badge tone="warn">Stopping…</Badge>}<strong>{s.asset}</strong><code>{s.target}</code></div>
          <div className="grid cols-2 small">
            <div><div className="muted">Methods</div>{s.methods.map((m) => METHOD_LABEL[m] || title(m)).join(", ")}</div>
            <div><div className="muted">Targets</div><span className="mono">{s.targets.join(", ")}</span></div>
            <div><div className="muted">Started by</div>{s.created_by} · {fmtDate(s.created_at)}</div>
            <div><div className="muted">Ran</div>{s.started_at ? `${fmtDate(s.started_at)} → ${s.finished_at ? fmtDate(s.finished_at) : "in progress"}` : "Waiting for a worker"}</div>
          </div>
          {s.error && <div className={`banner ${s.status === "completed" ? "warn" : "error"}`}>{s.error}</div>}
          <Card title={`Tool runs (${s.results.length})`} flush>
            <Table rows={s.results} empty={ACTIVE.includes(s.status) ? "Results appear as each tool finishes." : "No tool produced results."} columns={[
              { key: "tool", header: "Tool", render: (r) => <div><strong>{r.tool}</strong><div className="muted small">{r.tool_version || ""}</div></div> },
              { key: "summary", header: "Summary", render: (r) => <span className="small">{Object.entries(r.summary).filter(([, v]) => typeof v !== "object").map(([k, v]) => `${title(k)}: ${v}`).join(" · ")}</span> },
              { key: "raw_output_sha256", header: "Raw output SHA-256", render: (r) => <code title={r.raw_output_sha256}>{(r.raw_output_sha256 || "").slice(0, 12)}…</code> }]} />
          </Card>
          <div className="row">
            <Link className="btn" to={`/findings?asset=${s.asset_id}`}>View findings for this asset</Link>
            {ACTIVE.includes(s.status) && user.permissions.includes("scan.cancel") && !s.cancel_requested &&
              <Button variant="danger" loading={pending} onClick={async () => { const r = await run(() => post(`/scans/${s.id}/cancel`), "Cancel requested"); if (r.ok) { scan.reload(); onChanged(); } }}>Cancel scan</Button>}
          </div>
        </div>)}
      </Async>
    </Modal>
  );
}

export default function Scans() {
  const [status, setStatus] = useState("");
  const [creating, setCreating] = useState(false);
  const [sel, setSel] = useState(null);
  const list = useAsync(() => get("/scans", { status, limit: 100 }), [status]);
  const anyActive = (list.data || []).some((s) => ACTIVE.includes(s.status));
  useEffect(() => {
    if (!anyActive) return undefined;
    const t = setInterval(list.refresh, 4000);
    return () => clearInterval(t);
  }, [anyActive]);
  return (
    <>
      <PageHead title="Scans" subtitle="Non-destructive scans inside approved authorizations">
        <Button variant="primary" onClick={() => setCreating(true)}>+ New scan</Button>
      </PageHead>
      <Card flush actions={<select className="inline-select" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
        <option value="">All statuses</option>{["queued", "running", "completed", "failed", "timed_out", "cancelled"].map((s) => <option key={s} value={s}>{title(s)}</option>)}</select>}>
        <Async state={list}>{(rows) => (
          <Table rows={rows} onRowClick={(r) => setSel(r.id)} empty="No scans yet." columns={[
            { key: "asset", header: "Asset", render: (r) => <div><strong>{r.asset}</strong><div className="muted small mono">{r.targets.join(", ")}</div></div> },
            { key: "methods", header: "Methods", render: (r) => <span className="small">{r.methods.map((m) => METHOD_LABEL[m] || title(m)).join(", ")}</span> },
            { key: "status", header: "Status", render: (r) => <Badge tone={STATUS_TONE[r.status]}>{title(r.status)}</Badge> },
            { key: "created_by", header: "Started by" },
            { key: "created_at", header: "Created", render: (r) => fmtDate(r.created_at) },
            { key: "error", header: "", render: (r) => r.error ? <span className="small muted" title={r.error}>⚠ notes</span> : "" }]} />)}
        </Async>
      </Card>
      {creating && <NewScan onClose={() => setCreating(false)} onCreated={() => { setCreating(false); list.reload(); }} />}
      {sel && <Detail id={sel} onClose={() => setSel(null)} onChanged={list.reload} />}
    </>
  );
}
