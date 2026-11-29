import { Fragment, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { del, get, patch, post, put } from "../../api/client.js";
import { Async, Badge, Bar, Button, Card, Check, ConfirmModal, Field, Modal, PageHead, Stat, Table, useAction, useAsync } from "../../components/ui.jsx";
import { ROLE_LABEL, STATUS_TONE, fmtDate, title } from "../../lib/format.js";
import { usePlanNames } from "./Companies.jsx";

const LIMIT_FIELDS = [["max_users", "Max users"], ["max_assets", "Max assets"], ["max_scans_per_month", "Max scans / month"]];

function PlanModal({ company, onClose, onDone, approve }) {
  const plans = usePlanNames();
  const sub = company.subscription;
  const [plan, setPlan] = useState(sub?.plan || "trial");
  const [limits, setLimits] = useState({});
  const [run, pending] = useAction();
  const submit = async () => {
    const body = { plan, ...Object.fromEntries(Object.entries(limits).filter(([, v]) => v !== "").map(([k, v]) => [k, Number(v)])) };
    const r = await run(() => (approve ? post(`/companies/${company.id}/approve`, body) : put(`/companies/${company.id}/subscription`, body)),
      approve ? "Company approved" : "Subscription updated");
    if (r.ok) { onDone(); onClose(); }
  };
  return (
    <Modal title={approve ? "Approve company" : "Change subscription"} onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={pending} onClick={submit}>{approve ? "Approve" : "Save"}</Button></>}>
      <Field label="Plan"><select value={plan} onChange={(e) => setPlan(e.target.value)}>{plans.map((p) => <option key={p} value={p}>{title(p)}</option>)}</select></Field>
      <p className="muted small">Leave a limit blank to use the plan's template value.</p>
      <div className="grid cols-3">
        {LIMIT_FIELDS.map(([k, label]) => (
          <Field key={k} label={label}><input type="number" min="0" value={limits[k] ?? ""} placeholder="plan default" onChange={(e) => setLimits({ ...limits, [k]: e.target.value })} /></Field>
        ))}
      </div>
    </Modal>
  );
}

function CeilingCard({ company, onSaved }) {
  const meta = useAsync(() => get("/meta/roles"), []);
  const [sel, setSel] = useState(null);
  const [run, pending] = useAction();
  const current = sel ?? new Set(company.permission_ceiling);
  const toggle = (code, on) => { const n = new Set(current); on ? n.add(code) : n.delete(code); setSel(n); };
  const save = async () => { const r = await run(() => patch(`/companies/${company.id}`, { permission_ceiling: [...current] }), "Permission ceiling updated"); if (r.ok) { setSel(null); onSaved(); } };
  return (
    <Card title="Permission ceiling" actions={sel && <><Button size="sm" onClick={() => setSel(null)}>Reset</Button><Button size="sm" variant="primary" loading={pending} onClick={save}>Save</Button></>}>
      <p className="muted small" style={{ marginTop: 0 }}>The most this company's administrators can ever grant. Changes apply to existing users immediately.</p>
      <Async state={meta}>{(m) => (
        <div className="perm-grid">
          {m.permissions.filter((p) => !p.platform_only).map((p) => (
            <Check key={p.code} label={<span title={p.description}>{p.code}</span>} checked={current.has(p.code)} onChange={(on) => toggle(p.code, on)} />
          ))}
        </div>
      )}</Async>
    </Card>
  );
}

function Administrators({ company, onChanged }) {
  const admins = useAsync(() => get("/users", { organization_id: company.id, role: "company_admin" }), [company.id]);
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState("invite");
  const [f, setF] = useState({ email: "", full_name: "", user_id: "" });
  const members = useAsync(() => (open && mode === "existing" ? get("/users", { organization_id: company.id, limit: 200 }) : Promise.resolve([])), [open, mode]);
  const [run, pending] = useAction();
  const submit = async () => {
    const body = mode === "invite" ? { email: f.email, full_name: f.full_name } : { user_id: f.user_id };
    const r = await run(() => post(`/companies/${company.id}/administrators`, body), "Administrator assigned");
    if (r.ok) { setOpen(false); admins.reload(); onChanged(); }
  };
  return (
    <Card title="Administrators" flush actions={<Button size="sm" disabled={company.status !== "active"} onClick={() => setOpen(true)}>+ Assign</Button>}>
      <Async state={admins}>{(rows) => (
        <Table rows={rows} empty="No administrators." columns={[
          { key: "full_name", header: "Name" }, { key: "email", header: "Email" },
          { key: "is_active", header: "Status", render: (r) => <Badge tone={r.is_active ? "ok" : ""}>{r.is_active ? "Active" : "Inactive"}</Badge> },
        ]} />
      )}</Async>
      {open && (
        <Modal title="Assign administrator" onClose={() => setOpen(false)} footer={<><Button onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" loading={pending} onClick={submit}>Assign</Button></>}>
          <Field label="How">
            <select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="invite">Invite a new person by email</option><option value="existing">Promote an existing user of this company</option>
            </select>
          </Field>
          {mode === "invite" ? (
            <><Field label="Full name"><input value={f.full_name} onChange={(e) => setF({ ...f, full_name: e.target.value })} /></Field>
              <Field label="Email"><input type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></Field></>
          ) : (
            <Field label="User"><select value={f.user_id} onChange={(e) => setF({ ...f, user_id: e.target.value })}>
              <option value="">Select…</option>
              {(members.data || []).filter((u) => u.role !== "company_admin").map((u) => <option key={u.id} value={u.id}>{u.full_name} — {u.email} ({ROLE_LABEL[u.role]})</option>)}
            </select></Field>
          )}
        </Modal>
      )}
    </Card>
  );
}

export default function CompanyDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const company = useAsync(() => get(`/companies/${id}`), [id]);
  const stats = useAsync(() => get(`/companies/${id}/stats`), [id]);
  const [dialog, setDialog] = useState(null);
  const [reason, setReason] = useState("");
  const [confirmName, setConfirmName] = useState("");
  const refresh = () => { company.reload(); stats.reload(); };
  const close = () => { setDialog(null); setReason(""); setConfirmName(""); };

  return (
    <Async state={company} rows={5}>{(c) => {
      const act = (path, msg) => () => post(`/companies/${c.id}/${path}`, reason ? { reason } : {}).then((r) => { refresh(); return r; });
      const actions = {
        pending: [["approve", "Approve", "primary"], ["reject", "Reject", "danger"]],
        active: [["suspend", "Suspend", ""], ["deactivate", "Deactivate", "danger"]],
        suspended: [["activate", "Activate", "primary"], ["deactivate", "Deactivate", "danger"]],
        deactivated: [["activate", "Activate", "primary"], ["delete", "Delete…", "danger"]],
        rejected: [["delete", "Delete…", "danger"]],
        deleted: [],
      }[c.status];
      return (
        <>
          <div className="small" style={{ marginBottom: 8 }}><Link to="/admin/companies">← Companies</Link></div>
          <PageHead title={c.name} subtitle={`${c.contact_email}${c.legal_name ? ` · ${c.legal_name}` : ""}`}>
            <Badge tone={STATUS_TONE[c.status]}>{title(c.status)}</Badge>
            {actions.map(([key, label, variant]) => (
              <Button key={key} variant={variant} onClick={() => setDialog(key)}>{label}</Button>
            ))}
          </PageHead>
          {c.status_reason && <div className="banner warn"><strong>Reason on record:</strong> {c.status_reason}</div>}

          <div className="grid cols-4">
            <Stat label="Active users" value={c.usage.users} sub={c.subscription ? `of ${c.subscription.max_users}` : "no subscription"} tone="cyan" />
            <Stat label="Assets" value={c.usage.assets} sub={c.subscription ? `of ${c.subscription.max_assets}` : ""} tone="info" />
            <Stat label="Scans this month" value={c.usage.scans_this_month} sub={c.subscription ? `of ${c.subscription.max_scans_per_month}` : ""} tone="info" />
            <Stat label="Open remediation tasks" value={stats.data?.open_remediation_tasks} tone="warn" />
          </div>

          <div className="grid cols-2" style={{ marginTop: 16 }}>
            <Card title="Subscription" actions={c.status !== "deleted" && <Button size="sm" onClick={() => setDialog("plan")}>Change plan</Button>}>
              {c.subscription ? (
                <div className="stack">
                  <div className="row"><Badge tone="info">{title(c.subscription.plan)}</Badge><span className="muted small">since {fmtDate(c.subscription.starts_at)}</span></div>
                  {[["Users", c.usage.users, c.subscription.max_users], ["Assets", c.usage.assets, c.subscription.max_assets], ["Scans this month", c.usage.scans_this_month, c.subscription.max_scans_per_month]].map(([l, u, m]) => (
                    <div key={l}><div className="row small muted" style={{ justifyContent: "space-between" }}><span>{l}</span><span>{u} / {m}</span></div><Bar used={u} max={m} /></div>
                  ))}
                </div>
              ) : <div className="banner warn" style={{ margin: 0 }}>No active subscription. Nothing new can be created until one is assigned.</div>}
            </Card>
            <Administrators company={c} onChanged={refresh} />
          </div>

          <div style={{ marginTop: 16 }}><CeilingCard key={c.permission_ceiling.join()} company={c} onSaved={refresh} /></div>

          <div className="grid cols-2" style={{ marginTop: 16 }}>
            <Card title="Users by role"><Async state={stats}>{(s) => (
              Object.keys(s.users_by_role).length === 0 ? <div className="muted">No active users.</div> :
                <dl className="kv">{Object.entries(s.users_by_role).map(([r, n]) => <Fragment key={r}><dt>{ROLE_LABEL[r] || r}</dt><dd>{n}</dd></Fragment>)}</dl>
            )}</Async></Card>
            <Card title="Findings"><Async state={stats}>{(s) => (
              Object.keys(s.vulnerabilities_by_severity).length === 0 ? <div className="muted">No vulnerabilities recorded yet.</div> :
                <dl className="kv">{Object.entries(s.vulnerabilities_by_severity).map(([r, n]) => <Fragment key={r}><dt>{title(r)}</dt><dd>{n}</dd></Fragment>)}</dl>
            )}</Async></Card>
          </div>

          {(dialog === "approve" || dialog === "plan") && <PlanModal company={c} approve={dialog === "approve"} onClose={close} onDone={refresh} />}
          {dialog === "reject" && (
            <ConfirmModal danger title="Reject registration" confirmLabel="Reject" onClose={close} message="The registrant is told the registration was not approved."
              onConfirm={() => (reason.trim().length < 3 ? Promise.reject(new Error("Enter a reason (at least 3 characters)")) : act("reject")())}>
              <Field label="Reason"><textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
            </ConfirmModal>
          )}
          {["suspend", "deactivate", "activate"].includes(dialog) && (
            <ConfirmModal danger={dialog !== "activate"} title={`${title(dialog)} ${c.name}`} confirmLabel={title(dialog)} onClose={close}
              message={dialog === "activate" ? "Users can sign in again." : "All active sessions in this company end immediately and nobody can sign in."}
              onConfirm={act(dialog)}>
              <Field label="Reason (optional)"><input value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
            </ConfirmModal>
          )}
          {dialog === "delete" && (
            <ConfirmModal danger title={`Delete ${c.name}`} confirmLabel="Delete company" onClose={close}
              message="This closes the company permanently. Findings, reports and the audit trail are retained under the retention policy."
              onConfirm={() => del(`/companies/${c.id}`, { confirm_name: confirmName }).then(() => { refresh(); })}>
              <Field label={`Type "${c.name}" to confirm`}><input value={confirmName} onChange={(e) => setConfirmName(e.target.value)} /></Field>
            </ConfirmModal>
          )}
        </>
      );
    }}</Async>
  );
}
