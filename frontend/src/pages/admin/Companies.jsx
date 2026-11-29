import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { get, post } from "../../api/client.js";
import { Async, Badge, Button, Card, Field, Modal, PageHead, Table, useAction, useAsync } from "../../components/ui.jsx";
import { STATUS_TONE, fmtDate, title } from "../../lib/format.js";

export const BUILTIN_PLANS = ["trial", "standard", "enterprise"];

export function usePlanNames() {
  const cfg = useAsync(() => get("/config/plans"), []);
  const custom = Object.keys(cfg.data?.plans || {});
  return [...new Set([...BUILTIN_PLANS, ...custom])];
}

function CreateCompany({ onClose, onCreated }) {
  const plans = usePlanNames();
  const [f, setF] = useState({ name: "", legal_name: "", contact_email: "", plan: "trial", admin_email: "", admin_full_name: "" });
  const [run, pending] = useAction();
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const submit = async () => {
    const r = await run(() => post("/companies", { ...f, legal_name: f.legal_name || null }), "Company created and administrator invited");
    if (r.ok) onCreated(r.data);
  };
  return (
    <Modal title="Register a company" onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={pending} onClick={submit}>Create company</Button></>}>
      <p className="muted" style={{ marginTop: 0 }}>The company is active immediately. Its first administrator receives an email invitation to set a password.</p>
      <Field label="Company name"><input value={f.name} onChange={set("name")} autoFocus /></Field>
      <Field label="Legal name (optional)"><input value={f.legal_name} onChange={set("legal_name")} /></Field>
      <Field label="Contact email"><input type="email" value={f.contact_email} onChange={set("contact_email")} /></Field>
      <Field label="Subscription plan">
        <select value={f.plan} onChange={set("plan")}>{plans.map((p) => <option key={p} value={p}>{title(p)}</option>)}</select>
      </Field>
      <Field label="Administrator name"><input value={f.admin_full_name} onChange={set("admin_full_name")} /></Field>
      <Field label="Administrator email"><input type="email" value={f.admin_email} onChange={set("admin_email")} /></Field>
    </Modal>
  );
}

export default function Companies() {
  const nav = useNavigate();
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const [creating, setCreating] = useState(false);
  const list = useAsync(() => get("/companies", { status, limit: 200 }), [status]);

  return (
    <>
      <PageHead title="Companies" subtitle="Every organization on the platform, with isolated data and its own subscription">
        <Button variant="primary" onClick={() => setCreating(true)}>+ Register company</Button>
      </PageHead>
      <Card flush actions={
        <>
          <input className="search" placeholder="Search name or contact…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search companies" />
          <select className="inline-select" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
            <option value="">All statuses</option>
            {["pending", "active", "suspended", "deactivated", "rejected", "deleted"].map((s) => <option key={s} value={s}>{title(s)}</option>)}
          </select>
        </>
      }>
        <Async state={list}>{(rows) => {
          const needle = q.trim().toLowerCase();
          const shown = needle ? rows.filter((r) => `${r.name} ${r.contact_email}`.toLowerCase().includes(needle)) : rows;
          return (
            <Table rows={shown} onRowClick={(r) => nav(`/admin/companies/${r.id}`)} empty="No companies match." columns={[
              { key: "name", header: "Company", render: (r) => <strong>{r.name}</strong> },
              { key: "status", header: "Status", render: (r) => <Badge tone={STATUS_TONE[r.status]}>{title(r.status)}</Badge> },
              { key: "contact_email", header: "Contact" },
              { key: "user_count", header: "Users" },
              { key: "created_at", header: "Registered", render: (r) => fmtDate(r.created_at) },
            ]} />
          );
        }}</Async>
      </Card>
      {creating && <CreateCompany onClose={() => setCreating(false)} onCreated={(c) => nav(`/admin/companies/${c.id}`)} />}
    </>
  );
}
