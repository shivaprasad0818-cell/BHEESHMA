import { useState } from "react";
import { download, get, post, del } from "../../api/client.js";
import { useAuth } from "../../auth/AuthContext.jsx";
import { Async, Badge, Button, Card, Check, Field, Modal, PageHead, Table, useAction, useAsync } from "../../components/ui.jsx";
import { FINDING_TONE, fmtDate, title } from "../../lib/format.js";

const TONE = { draft: "neutral", submitted: "warn", approved: "info", released: "ok" };
const LABEL = { submit: "Submit for review", approve: "Approve", release: "Release to client", reject: "Return to draft", delete: "Delete draft" };

function NewReport({ onClose, onCreated }) {
  const assets = useAsync(() => get("/assets", { limit: 200 }), []);
  const [f, setF] = useState({ title: "", asset_id: "", include_unreviewed: false });
  const [run, pending] = useAction();
  const go = async () => {
    const r = await run(() => post("/reports", { title: f.title, asset_id: f.asset_id || null, include_unreviewed: f.include_unreviewed }), "Draft report created");
    if (r.ok) onCreated();
  };
  return (
    <Modal title="New report" onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={pending} disabled={f.title.trim().length < 3} onClick={go}>Create draft</Button></>}>
      <div className="stack">
        <Field label="Title"><input value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} maxLength={300} /></Field>
        <Field label="Asset (optional)" help="Leave empty to include every asset."><select value={f.asset_id} onChange={(e) => setF({ ...f, asset_id: e.target.value })}>
          <option value="">All assets</option>{(assets.data || []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></Field>
        <Check label="Include findings that no one has reviewed yet" checked={f.include_unreviewed} onChange={(v) => setF({ ...f, include_unreviewed: v })} />
        <div className="muted small">The report is a snapshot of stored findings and evidence taken now. False positives are never included. It stays internal until an approver releases it.</div>
      </div>
    </Modal>
  );
}

function Detail({ id, onClose, onChanged }) {
  const d = useAsync(() => get(`/reports/${id}`), [id]);
  const [note, setNote] = useState("");
  const [run, pending] = useAction();
  const act = async (a) => {
    const r = await run(() => (a === "delete" ? del(`/reports/${id}`) : post(`/reports/${id}/${a}`, a === "reject" ? { note } : undefined)), "Done");
    if (r.ok) { setNote(""); onChanged(); a === "delete" ? onClose() : d.reload(); }
  };
  const dl = (fmt) => run(() => download(`/reports/${id}/download`, { format: fmt }, `bheeshma-report-${id.slice(0, 8)}.${fmt}`));
  return (
    <Modal wide title="Report" onClose={onClose}>
      <Async state={d}>{(r) => (
        <div className="stack">
          <h3 style={{ margin: 0 }}>{r.title}</h3>
          <div className="row"><Badge tone={TONE[r.status]}>{title(r.status)}</Badge>
            <span className="muted small">created {fmtDate(r.created_at)} by {r.generated_by}{r.submitted_by ? ` · submitted by ${r.submitted_by}` : ""}{r.approved_by ? ` · approved by ${r.approved_by}` : ""}{r.released_by ? ` · released by ${r.released_by}` : ""}</span></div>
          {r.review_note && <div className="banner">Returned to draft: {r.review_note}</div>}
          {r.status !== "released" && <div className="banner">Internal. This report is not visible to read-only users until it is released.</div>}
          {r.include_unreviewed && <div className="banner">Includes findings that no one has reviewed. They are marked as such in the document.</div>}
          <Card title={`Findings (${r.total})`} flush>
            <Table rows={r.findings} empty="No findings matched. A report with only reviewed findings stays empty until findings are triaged." columns={[
              { key: "severity", header: "Severity", render: (x) => <Badge tone={FINDING_TONE[x.severity]}>{title(x.severity)}</Badge> },
              { key: "title", header: "Finding" }, { key: "asset", header: "Asset" }, { key: "status", header: "Triage", render: (x) => title(x.status) }]} />
          </Card>
          <div className="row"><strong>Download</strong>{["pdf", "html", "csv"].map((f) => <Button key={f} onClick={() => dl(f)}>{f.toUpperCase()}</Button>)}</div>
          {r.actions.includes("reject") && <Field label="Reason for returning to draft"><input value={note} onChange={(e) => setNote(e.target.value)} /></Field>}
          <div className="row">{r.actions.map((a) => <Button key={a} loading={pending} variant={a === "approve" || a === "release" || a === "submit" ? "primary" : undefined}
            disabled={a === "reject" && note.trim().length < 5} onClick={() => act(a)}>{LABEL[a]}</Button>)}</div>
        </div>)}
      </Async>
    </Modal>
  );
}

export default function Reports() {
  const { user } = useAuth();
  const list = useAsync(() => get("/reports"), []);
  const [open, setOpen] = useState(null);
  const [creating, setCreating] = useState(false);
  return (
    <>
      <PageHead title="Reports" subtitle="Snapshots of findings and evidence, reviewed before release">
        {user.permissions.includes("report.generate") && <Button variant="primary" onClick={() => setCreating(true)}>+ New report</Button>}
      </PageHead>
      <Card flush><Async state={list}>{(rows) => (
        <Table rows={rows} onRowClick={(r) => setOpen(r.id)} empty="No reports yet." columns={[
          { key: "title", header: "Title" }, { key: "status", header: "Status", render: (r) => <Badge tone={TONE[r.status]}>{title(r.status)}</Badge> },
          { key: "generated_by", header: "Created by" }, { key: "created_at", header: "Created", render: (r) => fmtDate(r.created_at) }]} />)}
      </Async></Card>
      {creating && <NewReport onClose={() => setCreating(false)} onCreated={() => { setCreating(false); list.reload(); }} />}
      {open && <Detail id={open} onClose={() => setOpen(null)} onChanged={list.reload} />}
    </>
  );
}
