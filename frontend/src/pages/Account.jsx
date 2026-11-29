import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { del, get, post } from "../api/client.js";
import { useAuth } from "../auth/AuthContext.jsx";
import { Async, Badge, Button, Card, Field, Modal, PageHead, Table, useAction, useAsync } from "../components/ui.jsx";
import { ROLE_LABEL, fmtDate } from "../lib/format.js";

export default function Account() {
  const { user, reload } = useAuth();
  const [params] = useSearchParams();
  const sessions = useAsync(() => get("/auth/sessions"), []);
  const [mfa, setMfa] = useState(null); // {secret, otpauth_uri}
  const [code, setCode] = useState("");
  const [disable, setDisable] = useState({ open: false, password: "", code: "" });
  const [run, pending] = useAction();

  const startMfa = async () => { const r = await run(() => post("/auth/mfa/setup")); if (r.ok) setMfa(r.data); };
  const enableMfa = async () => {
    const r = await run(() => post("/auth/mfa/enable", { code }), "Two-factor authentication enabled");
    if (r.ok) { setMfa(null); setCode(""); reload(); }
  };
  const disableMfa = async () => {
    const r = await run(() => post("/auth/mfa/disable", { password: disable.password, code: disable.code }), "Two-factor authentication disabled");
    if (r.ok) { setDisable({ open: false, password: "", code: "" }); reload(); }
  };

  return (
    <>
      <PageHead title="My account" subtitle="Sign-in security and active devices" />
      {params.get("mfa") === "required" && !user.mfa_enabled && (
        <div className="banner warn">Your organization requires two-factor authentication. Set it up below to continue safely.</div>
      )}
      <div className="grid cols-2">
        <Card title="Profile">
          <dl className="kv">
            <dt>Name</dt><dd>{user.full_name}</dd>
            <dt>Email</dt><dd>{user.email}</dd>
            <dt>Role</dt><dd>{ROLE_LABEL[user.role] || user.role}</dd>
            <dt>Permissions</dt><dd>{user.permissions.length} granted</dd>
          </dl>
        </Card>
        <Card title="Two-factor authentication" actions={<Badge tone={user.mfa_enabled ? "ok" : "warn"}>{user.mfa_enabled ? "Enabled" : "Not enabled"}</Badge>}>
          {user.mfa_enabled ? (
            <Button variant="danger" onClick={() => setDisable({ ...disable, open: true })}>Disable two-factor</Button>
          ) : mfa ? (
            <div className="stack">
              <p style={{ margin: 0 }}>Add this key to your authenticator app, then enter the 6-digit code to confirm.</p>
              <code style={{ wordBreak: "break-all" }}>{mfa.secret}</code>
              <a href={mfa.otpauth_uri} className="small">Open in authenticator app</a>
              <Field label="Confirmation code"><input inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} /></Field>
              <div className="row"><Button variant="primary" loading={pending} onClick={enableMfa}>Enable</Button><Button onClick={() => setMfa(null)}>Cancel</Button></div>
            </div>
          ) : (
            <Button variant="primary" loading={pending} onClick={startMfa}>Set up two-factor</Button>
          )}
        </Card>
      </div>
      <div style={{ marginTop: 16 }}>
        <Card title="Active sessions" flush>
          <Async state={sessions}>{(rows) => (
            <Table rows={rows} columns={[
              { key: "device", header: "Device", render: (r) => <span className="small">{(r.device || "unknown").slice(0, 70)}</span> },
              { key: "ip", header: "IP address", render: (r) => <code>{r.ip || "—"}</code> },
              { key: "created_at", header: "Signed in", render: (r) => fmtDate(r.created_at) },
              { key: "current", header: "", render: (r) => r.current
                ? <Badge tone="info">This device</Badge>
                : <Button size="sm" variant="danger" onClick={async () => { await run(() => del(`/auth/sessions/${r.id}`), "Session revoked"); sessions.reload(); }}>Revoke</Button> },
            ]} />
          )}</Async>
        </Card>
      </div>
      {disable.open && (
        <Modal title="Disable two-factor" onClose={() => setDisable({ ...disable, open: false })}
          footer={<><Button onClick={() => setDisable({ ...disable, open: false })}>Cancel</Button><Button variant="danger" loading={pending} onClick={disableMfa}>Disable</Button></>}>
          <Field label="Password"><input type="password" value={disable.password} onChange={(e) => setDisable({ ...disable, password: e.target.value })} /></Field>
          <Field label="Authentication code"><input inputMode="numeric" maxLength={6} value={disable.code} onChange={(e) => setDisable({ ...disable, code: e.target.value })} /></Field>
        </Modal>
      )}
    </>
  );
}
