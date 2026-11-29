import { useState } from "react";
import { get, post } from "../../api/client.js";
import { useAuth } from "../../auth/AuthContext.jsx";
import { Async, Badge, Button, Card, Check, ConfirmModal, Field, Modal, PageHead, Table, useAction, useAsync } from "../../components/ui.jsx";
import { STATUS_TONE, fmtDate, title, toLocalInput } from "../../lib/format.js";

export function RequestModal({ asset, onClose, onCreated }) {
  const assets = useAsync(() => (asset ? Promise.resolve([asset]) : get("/assets", { verification: "verified", limit: 200 })), []);
  const opts = useAsync(() => get("/scan-authorizations/options"), []);
  const [f, setF] = useState(null);
  const [run, pending] = useAction();
  const list = assets.data || [];
  const cur = f || (list.length && opts.data ? {
    asset_id: (asset || list[0]).id, ranges: (asset || list[0]).target.replace(/^https?:\/\//, "").split("/")[0],
    methods: [], rps: Math.min(5, opts.data.max_requests_per_second),
    start: toLocalInput(new Date()), end: toLocalInput(new Date(Date.now() + 24 * 3600 * 1000)), notes: "", document_ref: "" } : null);
  const set = (k, v) => setF({ ...cur, [k]: v });
  const chosen = list.find((a) => a.id === cur?.asset_id);
  const toggle = (m) => set("methods", cur.methods.includes(m) ? cur.methods.filter((x) => x !== m) : [...cur.methods, m]);
  const submit = async () => {
    const body = {
      asset_id: cur.asset_id, authorized_ranges: cur.ranges.split(/[\s,]+/).filter(Boolean), allowed_methods: cur.methods,
      window_start: new Date(cur.start).toISOString(), window_end: new Date(cur.end).toISOString(),
      max_requests_per_second: Number(cur.rps), notes: cur.notes || null, document_ref: cur.document_ref || null,
    };
    const r = await run(() => post("/scan-authorizations", body), "Authorization requested; an approver must approve it before any scan can run");
    if (r.ok) onCreated();
  };
  return (
    <Modal wide title="Request scan authorization" onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={pending} disabled={!cur || cur.methods.length === 0} onClick={submit}>Submit request</Button></>}>
      <Async state={assets}>{() => (opts.error ? <div className="banner error">{opts.error.message}</div> : !cur ? (
        <div className="empty">{list.length === 0 ? "No verified assets yet. Verify ownership of an asset first." : "Loading…"}</div>) : (
        <div className="stack">
          <Field label="Asset"><select value={cur.asset_id} disabled={!!asset} onChange={(e) => { const a = list.find((x) => x.id === e.target.value); setF({ ...cur, asset_id: a.id, ranges: a.target.replace(/^https?:\/\//, "").split("/")[0] }); }}>
            {list.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.target})</option>)}</select></Field>
          <Field label="Authorized targets" help={`Hosts, IPs or networks inside ${chosen?.target}. Separate with spaces or commas. Nothing outside this list can be scanned.`}>
            <textarea rows={2} value={cur.ranges} onChange={(e) => set("ranges", e.target.value)} /></Field>
          <Field label="Scan methods" help="Only non-destructive methods allowed by your company's security policy are listed.">
            <div className="grid cols-2">{opts.data.allowed_methods.map((m) => <Check key={m} label={title(m)} checked={cur.methods.includes(m)} onChange={() => toggle(m)} />)}</div></Field>
          <div className="grid cols-2">
            <Field label="Window starts"><input type="datetime-local" value={cur.start} onChange={(e) => set("start", e.target.value)} /></Field>
            <Field label="Window ends" help={`At most ${opts.data.max_window_days} days.`}><input type="datetime-local" value={cur.end} onChange={(e) => set("end", e.target.value)} /></Field>
          </div>
          <Field label="Max requests per second" help={`Company limit: ${opts.data.max_requests_per_second}/s`}>
            <input type="number" min="1" max={opts.data.max_requests_per_second} value={cur.rps} onChange={(e) => set("rps", e.target.value)} /></Field>
          <Field label="Authorization document reference (optional)"><input value={cur.document_ref} onChange={(e) => set("document_ref", e.target.value)} placeholder="Ticket or letter of authorization" /></Field>
          <Field label="Notes for the approver (optional)"><textarea rows={2} value={cur.notes} onChange={(e) => set("notes", e.target.value)} /></Field>
        </div>))}
      </Async>
    </Modal>
  );
}

export function AuthzTable({ rows, onOpen }) {
  return (
    <Table rows={rows} onRowClick={onOpen} empty="No scan authorizations." columns={[
      { key: "asset", header: "Asset", render: (r) => <div><strong>{r.asset}</strong><div className="muted small">{r.authorized_ranges.join(", ")}</div></div> },
      { key: "allowed_methods", header: "Methods", render: (r) => <span className="small">{r.allowed_methods.map(title).join(", ")}</span> },
      { key: "window_start", header: "Window", render: (r) => <span className="small">{fmtDate(r.window_start)} → {fmtDate(r.window_end)}</span> },
      { key: "requested_by", header: "Requested by" },
      { key: "effective_status", header: "Status", render: (r) => <Badge tone={STATUS_TONE[r.effective_status]}>{title(r.effective_status)}</Badge> },
    ]} />
  );
}

export function AuthzDetail({ item, onClose, onChanged }) {
  const { user } = useAuth();
  const can = (p) => user.permissions.includes(p);
  const [mode, setMode] = useState(null);
  const [note, setNote] = useState("");
  const [run, pending] = useAction();
  const own = item.requested_by === user.full_name;  // display only; the server enforces separation of duties
  const act = async (path, msg, body) => { const r = await run(() => post(`/scan-authorizations/${item.id}/${path}`, body), msg); if (r.ok) { onChanged(); onClose(); } };
  const open = item.status === "requested", approved = item.status === "approved";
  return (
    <Modal wide title="Scan authorization" onClose={onClose}>
      <div className="row" style={{ marginBottom: 12 }}><Badge tone={STATUS_TONE[item.effective_status]}>{title(item.effective_status)}</Badge><strong>{item.asset}</strong></div>
      <div className="grid cols-2 small" style={{ marginBottom: 12 }}>
        <div><div className="muted">Targets</div><div className="mono">{item.authorized_ranges.join(", ")}</div></div>
        <div><div className="muted">Methods</div>{item.allowed_methods.map(title).join(", ")}</div>
        <div><div className="muted">Window</div>{fmtDate(item.window_start)} → {fmtDate(item.window_end)}</div>
        <div><div className="muted">Rate limit</div>{item.max_requests_per_second} requests/second</div>
        <div><div className="muted">Requested by</div>{item.requested_by}</div>
        <div><div className="muted">Approved by</div>{item.approved_by ? `${item.approved_by} · ${fmtDate(item.approved_at)}` : "—"}</div>
      </div>
      {item.document_ref && <div className="small"><span className="muted">Document: </span>{item.document_ref}</div>}
      {item.notes && <div className="small"><span className="muted">Requester notes: </span>{item.notes}</div>}
      {item.decision_note && <div className="small"><span className="muted">Decision note: </span>{item.decision_note}</div>}
      {open && can("scan.approve") && own && <div className="banner warn" style={{ marginTop: 12 }}>You requested this, so another approver must approve it.</div>}
      {mode && (<div style={{ marginTop: 12 }}><Field label={mode === "reject" ? "Reason (required)" : "Note (optional)"}><textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} /></Field></div>)}
      <div className="row" style={{ marginTop: 16 }}>
        {open && can("scan.approve") && !own && !mode && <Button variant="primary" loading={pending} onClick={() => act("approve", "Authorization approved", { note: note || null })}>Approve</Button>}
        {open && can("scan.approve") && !mode && <Button onClick={() => setMode("reject")}>Reject…</Button>}
        {mode === "reject" && <Button variant="danger" loading={pending} disabled={note.trim().length < 3} onClick={() => act("reject", "Authorization rejected", { note })}>Confirm rejection</Button>}
        {(open || (approved && can("scan.approve"))) && !mode && <Button onClick={() => setMode("cancel")}>{approved ? "Withdraw approval…" : "Cancel request…"}</Button>}
        {mode === "cancel" && <Button variant="danger" loading={pending} onClick={() => act("cancel", "Authorization cancelled", { note: note || null })}>Confirm</Button>}
        {mode && <Button variant="ghost" onClick={() => { setMode(null); setNote(""); }}>Back</Button>}
      </div>
    </Modal>
  );
}

export default function Authorizations() {
  const { user } = useAuth();
  const [status, setStatus] = useState("");
  const [creating, setCreating] = useState(false);
  const [sel, setSel] = useState(null);
  const list = useAsync(() => get("/scan-authorizations", { status, limit: 100 }), [status]);
  const approver = user.permissions.includes("scan.approve");
  return (
    <>
      <PageHead title="Scan authorizations" subtitle={approver ? "Approve the scope, window and methods before any scan can run" : "Your requests to scan verified assets"}>
        {user.permissions.includes("scan.create") && <Button variant="primary" onClick={() => setCreating(true)}>+ Request authorization</Button>}
      </PageHead>
      <Card flush actions={<select className="inline-select" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
        <option value="">All statuses</option>{["requested", "approved", "rejected", "cancelled"].map((s) => <option key={s} value={s}>{title(s)}</option>)}</select>}>
        <Async state={list}>{(rows) => <AuthzTable rows={rows} onOpen={setSel} />}</Async>
      </Card>
      {creating && <RequestModal onClose={() => setCreating(false)} onCreated={() => { setCreating(false); list.reload(); }} />}
      {sel && <AuthzDetail item={sel} onClose={() => setSel(null)} onChanged={list.reload} />}
    </>
  );
}
