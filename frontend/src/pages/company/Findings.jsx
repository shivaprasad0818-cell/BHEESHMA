import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "../../auth/AuthContext.jsx";
import { get, patch, post } from "../../api/client.js";
import { Async, Badge, Button, Card, Field, Modal, PageHead, Table, useAction, useAsync } from "../../components/ui.jsx";
import { FINDING_STATUS, FINDING_TONE, SEVERITIES, fmtDate, title } from "../../lib/format.js";

const NEEDS_NOTE = ["false_positive", "accepted_risk"];

function Chips({ ids, onPick }) {
  return ids.map((r) => <button key={r} type="button" className="badge" style={{ cursor: "pointer", marginLeft: 6 }} onClick={() => onPick(r)}>{r}</button>);
}

function AiPanel({ v, reload }) {
  const { user } = useAuth();
  const canRun = user.permissions.includes("ai.analyze");
  const st = useAsync(() => (canRun ? get("/ai/status") : Promise.resolve(null)), [canRun]);
  const [run, pending] = useAction();
  const a = v.ai_assessment;
  const refOf = (ref) => a.evidence.find((e) => e.ref === ref);
  const pick = (ref) => { const e = refOf(ref); const el = e && document.getElementById(`ev-${e.id}`); if (el) { el.scrollIntoView({ block: "center" }); el.style.background = "rgba(99,160,255,.18)"; setTimeout(() => { el.style.background = ""; }, 1500); } };
  const go = async (force) => { const r = await run(() => post(`/vulnerabilities/${v.id}/analyze${force ? "?force=true" : ""}`), "Analysis generated"); if (r.ok) reload(); };
  const status = st.data;
  return (
    <Card title="AI analysis">
      <div className="stack">
        <div className="banner">AI-generated · not verified. It explains the scanner evidence above and can be wrong. It never creates findings or changes severity.</div>
        {a && (<>
          <div className="muted small">{a.model} · {fmtDate(a.generated_at)} · scanner severity at the time: {title(a.scanner_severity)}
            {a.suggested_priority && <> · suggested priority: <Badge tone={FINDING_TONE[a.suggested_priority]}>{title(a.suggested_priority)}</Badge></>}</div>
          {[["What the evidence shows", a.summary], ["Possible impact", a.impact]].map(([h, items]) => items.length > 0 && (
            <div key={h}><strong>{h}</strong><ul style={{ margin: "4px 0 0 18px" }}>{items.map((s, i) => <li key={i}>{s.text}<Chips ids={s.evidence} onPick={pick} /></li>)}</ul></div>))}
          {a.remediation.length > 0 && <div><strong>Suggested remediation</strong><ul style={{ margin: "4px 0 0 18px" }}>{a.remediation.map((s, i) => (
            <li key={i}>{s.text}{s.basis === "general" ? <span className="muted small"> (general guidance, not derived from evidence)</span> : <Chips ids={s.evidence} onPick={pick} />}</li>))}</ul></div>}
          {a.limitations.length > 0 && <div className="muted small">Limitations: {a.limitations.join(" ")}</div>}
          {a.dropped_statements > 0 && <div className="muted small">{a.dropped_statements} model statement(s) were discarded because they were not supported by the evidence.</div>}
        </>)}
        {canRun && status && (status.available
          ? <div className="row"><Button loading={pending} onClick={() => go(!!a)}>{a ? "Regenerate analysis" : "Analyse with AI"}</Button><span className="muted small">{status.used_today}/{status.daily_limit} used today</span></div>
          : <div className="banner warn" role="status">{status.message}</div>)}
        {!a && !canRun && <div className="muted small">No AI analysis has been generated for this finding.</div>}
      </div>
    </Card>
  );
}

const a_ref = (v, id) => { const r = v.ai_assessment?.evidence.find((x) => x.id === id); return r ? `${r.ref} · ` : ""; };

function Detail({ id, onClose, onChanged }) {
  const d = useAsync(() => get(`/vulnerabilities/${id}`), [id]);
  const [note, setNote] = useState("");
  const [run, pending] = useAction();
  const move = async (status) => {
    const r = await run(() => patch(`/vulnerabilities/${id}/status`, { status, note: note.trim() || undefined }), `Marked ${FINDING_STATUS[status].toLowerCase()}`);
    if (r.ok) { setNote(""); d.reload(); onChanged(); }
  };
  return (
    <Modal wide title="Finding" onClose={onClose}>
      <Async state={d}>{(v) => (
        <div className="stack">
          <h3 style={{ margin: 0 }}>{v.title}</h3>
          <div className="row"><Badge tone={FINDING_TONE[v.severity]}>{title(v.severity)}</Badge><Badge>{FINDING_STATUS[v.status]}</Badge>
            {v.cwe_id && <Badge tone="info">{v.cwe_id}</Badge>}<span className="muted small">{v.asset} · first seen {fmtDate(v.first_seen_at)} · last seen {fmtDate(v.last_seen_at)}</span></div>
          <div className="banner">Reported by a scanner and linked to the evidence below. Severity comes from the tool's own rating or a documented rule; it is not an AI judgement.</div>
          <div style={{ whiteSpace: "pre-wrap" }}>{v.description}</div>
          <Card title={`Evidence (${v.evidence.length})`} flush>
            {v.evidence.length === 0 ? <div className="empty">No evidence recorded.</div> : v.evidence.map((e) => (
              <div key={e.id} id={`ev-${e.id}`} style={{ transition: "background .4s", padding: "10px 16px", borderTop: "1px solid var(--line)" }}>
                <div className="muted small">{a_ref(v, e.id)}{title(e.kind)} · {fmtDate(e.created_at)}</div>
                <pre className="mono small" style={{ whiteSpace: "pre-wrap", margin: "6px 0 0", overflowX: "auto" }}>{e.content}</pre>
              </div>))}
          </Card>
          <AiPanel v={v} reload={d.reload} />
          {v.allowed_transitions.length > 0 && (
            <Card title="Triage">
              <Field label="Note" help="Required to mark a finding as a false positive or accepted risk."><textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
              <div className="row">{v.allowed_transitions.map((s) => (
                <Button key={s} loading={pending} variant={s === "confirmed" ? "primary" : undefined} disabled={NEEDS_NOTE.includes(s) && note.trim().length < 5} onClick={() => move(s)}>
                  {s === "open" ? "Reopen" : `Mark ${FINDING_STATUS[s].toLowerCase()}`}</Button>))}</div>
            </Card>)}
        </div>)}
      </Async>
    </Modal>
  );
}

export default function Findings() {
  const [params] = useSearchParams();
  const [f, setF] = useState({ q: "", severity: "", status: "", asset_id: params.get("asset") || "" });
  const [sel, setSel] = useState(null);
  const list = useAsync(() => get("/vulnerabilities", { ...f, limit: 200 }), [f.q, f.severity, f.status, f.asset_id]);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  return (
    <>
      <PageHead title="Findings" subtitle="What scans observed, with the evidence behind each finding" />
      <Card flush actions={<div className="row">
        <input className="search" placeholder="Search findings…" value={f.q} onChange={set("q")} aria-label="Search findings" />
        <select className="inline-select" value={f.severity} onChange={set("severity")} aria-label="Severity"><option value="">All severities</option>{SEVERITIES.map((s) => <option key={s} value={s}>{title(s)}</option>)}</select>
        <select className="inline-select" value={f.status} onChange={set("status")} aria-label="Status"><option value="">All statuses</option>{Object.entries(FINDING_STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        {f.asset_id && <Button size="sm" onClick={() => setF({ ...f, asset_id: "" })}>Clear asset filter ✕</Button>}
      </div>}>
        <Async state={list}>{(rows) => (
          <Table rows={rows} onRowClick={(r) => setSel(r.id)} empty={Object.values(f).some(Boolean) ? "No findings match these filters." : "No findings recorded yet."} columns={[
            { key: "severity", header: "Severity", render: (r) => <Badge tone={FINDING_TONE[r.severity]}>{title(r.severity)}</Badge> },
            { key: "title", header: "Finding", render: (r) => <div><strong>{r.title}</strong><div className="muted small">{r.asset}</div></div> },
            { key: "status", header: "Status", render: (r) => <Badge tone={r.status === "resolved" ? "ok" : ""}>{FINDING_STATUS[r.status]}</Badge> },
            { key: "last_seen_at", header: "Last seen", render: (r) => fmtDate(r.last_seen_at) }]} />)}
        </Async>
      </Card>
      {sel && <Detail id={sel} onClose={() => setSel(null)} onChanged={list.reload} />}
    </>
  );
}
