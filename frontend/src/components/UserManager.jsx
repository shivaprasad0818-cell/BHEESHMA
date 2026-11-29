import { useMemo, useState } from "react";
import { get, patch, post, put } from "../api/client.js";
import { useAuth } from "../auth/AuthContext.jsx";
import { ROLE_LABEL, ROLE_LEVEL, TENANT_ROLES, fmtDate, title } from "../lib/format.js";
import { Async, Badge, Button, Card, ConfirmModal, Field, Modal, PageHead, Table, Tabs, useAction, useAsync } from "./ui.jsx";

const PAGE = 25;

// Roles the signed-in user may hand out. The server enforces the same rules;
// this only keeps the UI from offering choices that would be refused.
function useAssignableRoles(mode) {
  const { user } = useAuth();
  const meta = useAsync(() => get("/meta/roles"), []);
  const company = useAsync(() => (mode === "company" ? get("/companies/me") : Promise.resolve(null)), [mode]);
  return useMemo(() => {
    if (mode === "platform") return TENANT_ROLES;
    if (!meta.data || !company.data) return [];
    const ceiling = new Set(company.data.permission_ceiling);
    return meta.data.roles
      .filter((r) => r.level > ROLE_LEVEL[user.role] && r.permissions.every((p) => ceiling.has(p)))
      .map((r) => r.name);
  }, [mode, meta.data, company.data, user.role]);
}

function CreateUser({ mode, roles, companies, onClose, onCreated }) {
  const [f, setF] = useState({ organization_id: "", email: "", full_name: "", role: roles[roles.length - 1] || "viewer" });
  const [run, pending] = useAction();
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const submit = async () => {
    const body = { email: f.email, full_name: f.full_name, role: f.role, ...(mode === "platform" ? { organization_id: f.organization_id } : {}) };
    const r = await run(() => post("/users", body), "User created; an invitation email was sent");
    if (r.ok) onCreated();
  };
  return (
    <Modal title="Create user" onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={pending} onClick={submit}>Create & invite</Button></>}>
      {mode === "platform" && (
        <Field label="Company"><select value={f.organization_id} onChange={set("organization_id")}>
          <option value="">Select a company…</option>
          {companies.filter((c) => c.status === "active").map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
        </select></Field>
      )}
      <Field label="Full name"><input value={f.full_name} onChange={set("full_name")} autoFocus /></Field>
      <Field label="Email"><input type="email" value={f.email} onChange={set("email")} /></Field>
      <Field label="Role" help={mode === "company" ? "Only roles at or below your level, within your company's permission ceiling." : undefined}>
        <select value={f.role} onChange={set("role")}>{roles.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}</select>
      </Field>
    </Modal>
  );
}

function UserDrawer({ mode, roles, user, companyName, onClose, onChanged }) {
  const { user: me } = useAuth();
  const manageable = mode === "platform" || (user.id !== me.id && ROLE_LEVEL[user.role] > ROLE_LEVEL[me.role]);
  const [tab, setTab] = useState("manage");
  const [role, setRole] = useState(user.role);
  const [name, setName] = useState(user.full_name);
  const [confirm, setConfirm] = useState(null);
  const [run, pending] = useAction();
  const sessions = useAsync(() => get(`/users/${user.id}/sessions`), [user.id]);
  const history = useAsync(() => get(`/users/${user.id}/login-history`), [user.id]);
  const after = (msg) => async (fn) => { const r = await run(fn, msg); if (r.ok) onChanged(); return r; };
  const roleOptions = roles.includes(user.role) ? roles : [user.role, ...roles];

  return (
    <Modal wide title={user.full_name} onClose={onClose}>
      <div className="row" style={{ marginBottom: 14 }}>
        <span className="muted">{user.email}</span>
        <Badge tone="info">{ROLE_LABEL[user.role] || user.role}</Badge>
        <Badge tone={user.is_active ? "ok" : ""}>{user.is_active ? "Active" : "Deactivated"}</Badge>
        {user.locked && <Badge tone="crit">Locked</Badge>}
        {user.mfa_enabled && <Badge tone="ok">MFA</Badge>}
        {mode === "platform" && <span className="muted small">{companyName || "Platform account"}</span>}
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "manage", label: "Manage" }, { id: "sessions", label: "Sessions" }, { id: "history", label: "Login history" }]} />

      {tab === "manage" && !manageable && (
        <div className="banner">{user.id === me.id ? "This is your own account. Manage it from My account." : "You can only manage users below your own role level."}</div>
      )}
      {tab === "manage" && manageable && (
        <div className="stack">
          <div className="grid cols-2">
            <div>
              <Field label="Full name"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
              <Button loading={pending} disabled={name === user.full_name} onClick={() => after("Name updated")(() => patch(`/users/${user.id}`, { full_name: name }))}>Save name</Button>
            </div>
            <div>
              <Field label="Role"><select value={role} onChange={(e) => setRole(e.target.value)}>
                {roleOptions.map((r) => <option key={r} value={r} disabled={!roles.includes(r)}>{ROLE_LABEL[r]}</option>)}
              </select></Field>
              <Button loading={pending} disabled={role === user.role} onClick={() => after("Role changed")(() => put(`/users/${user.id}/role`, { role }))}>Change role</Button>
            </div>
          </div>
          <div className="row">
            {user.locked && <Button onClick={() => after("Account unlocked")(() => post(`/users/${user.id}/unlock`))}>Unlock account</Button>}
            <Button onClick={() => setConfirm("revoke")}>Sign out everywhere</Button>
            <Button onClick={() => setConfirm("reset")}>Send password reset</Button>
            <Button variant={user.is_active ? "danger" : "primary"} onClick={() => setConfirm("toggle")}>{user.is_active ? "Deactivate" : "Activate"} account</Button>
          </div>
          <div className="muted small">Permissions come from the role and the company's permission ceiling. To revoke access, change the role, sign the user out, or deactivate the account.</div>
        </div>
      )}
      {tab === "sessions" && (
        <Async state={sessions}>{(rows) => <Table rows={rows} empty="No active sessions." columns={[
          { key: "device", header: "Device", render: (r) => <span className="small">{(r.device || "unknown").slice(0, 60)}</span> },
          { key: "ip", header: "IP", render: (r) => <code>{r.ip || "—"}</code> },
          { key: "created_at", header: "Signed in", render: (r) => fmtDate(r.created_at) },
        ]} />}</Async>
      )}
      {tab === "history" && (
        <Async state={history}>{(rows) => <Table rows={rows} rowKey="at" empty="No sign-in activity recorded." columns={[
          { key: "at", header: "When", render: (r) => fmtDate(r.at) },
          { key: "action", header: "Event", render: (r) => title(r.action) },
          { key: "outcome", header: "Outcome", render: (r) => <Badge tone={r.outcome === "success" ? "ok" : "crit"}>{r.outcome}</Badge> },
          { key: "ip", header: "IP", render: (r) => <code>{r.ip || "—"}</code> },
        ]} />}</Async>
      )}

      {confirm === "revoke" && <ConfirmModal title="Sign out everywhere" message={`End every session for ${user.email}. They must sign in again.`} confirmLabel="Sign out"
        onClose={() => setConfirm(null)} onConfirm={() => post(`/users/${user.id}/revoke-sessions`).then(() => { sessions.reload(); onChanged(); })} />}
      {confirm === "reset" && <ConfirmModal title="Send password reset" message={`A reset link is emailed to ${user.email}. You never see the link.`} confirmLabel="Send"
        onClose={() => setConfirm(null)} onConfirm={() => post(`/users/${user.id}/reset-password`)} />}
      {confirm === "toggle" && <ConfirmModal danger={user.is_active} title={`${user.is_active ? "Deactivate" : "Activate"} account`}
        message={user.is_active ? `${user.email} is signed out and can no longer sign in.` : `${user.email} can sign in again.`} confirmLabel={user.is_active ? "Deactivate" : "Activate"}
        onClose={() => setConfirm(null)} onConfirm={() => patch(`/users/${user.id}`, { is_active: !user.is_active }).then(() => { onChanged(); onClose(); })} />}
    </Modal>
  );
}

export default function UserManager({ mode }) {
  const platform = mode === "platform";
  const roles = useAssignableRoles(mode);
  const [f, setF] = useState({ q: "", organization_id: "", role: "", is_active: "", locked: "" });
  const [page, setPage] = useState(0);
  const [creating, setCreating] = useState(false);
  const [selected, setSelected] = useState(null);
  const companies = useAsync(() => (platform ? get("/companies", { limit: 200 }) : Promise.resolve([])), [platform]);
  const list = useAsync(() => get("/users", { ...f, limit: PAGE, offset: page * PAGE }), [f.q, f.organization_id, f.role, f.is_active, f.locked, page]);
  const names = Object.fromEntries((companies.data || []).map((c) => [c.id, c.name]));
  const set = (k) => (e) => { setF({ ...f, [k]: e.target.value }); setPage(0); };

  return (
    <>
      <PageHead title={platform ? "Users" : "Team"} subtitle={platform ? "Accounts across every company" : "People in your company and what they can do"}>
        <Button variant="primary" disabled={!platform && roles.length === 0} onClick={() => setCreating(true)}>+ {platform ? "Create user" : "Invite team member"}</Button>
      </PageHead>
      <Card flush actions={<div className="row">
        <input className="search" placeholder="Search name or email…" value={f.q} onChange={set("q")} aria-label="Search users" />
        {platform && (
          <select className="inline-select" value={f.organization_id} onChange={set("organization_id")} aria-label="Company">
            <option value="">All companies</option>{(companies.data || []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
        )}
        <select className="inline-select" value={f.role} onChange={set("role")} aria-label="Role">
          <option value="">All roles</option>{TENANT_ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
        </select>
        <select className="inline-select" value={f.is_active} onChange={set("is_active")} aria-label="Account status">
          <option value="">Any status</option><option value="true">Active</option><option value="false">Deactivated</option>
        </select>
        <select className="inline-select" value={f.locked} onChange={set("locked")} aria-label="Lock state">
          <option value="">Any lock state</option><option value="true">Locked</option><option value="false">Not locked</option>
        </select>
      </div>}>
        <Async state={list}>{(rows) => (
          <>
            <Table rows={rows} onRowClick={setSelected} empty="No users match these filters." columns={[
              { key: "full_name", header: "User", render: (r) => <div><strong>{r.full_name}</strong><div className="muted small">{r.email}</div></div> },
              ...(platform ? [{ key: "organization_id", header: "Company", render: (r) => names[r.organization_id] || <span className="muted">Platform</span> }] : []),
              { key: "role", header: "Role", render: (r) => <Badge tone="info">{ROLE_LABEL[r.role] || r.role}</Badge> },
              { key: "is_active", header: "Status", render: (r) => <div className="row">
                <Badge tone={r.is_active ? "ok" : ""}>{r.is_active ? "Active" : "Deactivated"}</Badge>{r.locked && <Badge tone="crit">Locked</Badge>}
                {!r.email_verified && <Badge tone="warn">Invite pending</Badge>}</div> },
              { key: "last_login_at", header: "Last sign-in", render: (r) => fmtDate(r.last_login_at) },
            ]} />
            <div className="row" style={{ padding: 14, justifyContent: "space-between" }}>
              <span className="muted small">Page {page + 1}</span>
              <div className="row"><Button size="sm" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</Button>
                <Button size="sm" disabled={rows.length < PAGE} onClick={() => setPage(page + 1)}>Next</Button></div>
            </div>
          </>
        )}</Async>
      </Card>
      {creating && <CreateUser mode={mode} roles={roles} companies={companies.data || []} onClose={() => setCreating(false)} onCreated={() => { setCreating(false); list.reload(); }} />}
      {selected && <UserDrawer key={selected.id} mode={mode} roles={roles} user={selected} companyName={names[selected.organization_id]}
        onClose={() => setSelected(null)} onChanged={() => list.reload()} />}
    </>
  );
}
