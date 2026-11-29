import { useState } from "react";
import { get, patch, post } from "../../api/client.js";
import { useAuth } from "../../auth/AuthContext.jsx";
import { Async, Badge, Button, Card, Check, ConfirmModal, Field, Modal, PageHead, Table, Tabs, useAction, useAsync } from "../../components/ui.jsx";
import { ASSET_TYPES, STATUS_TONE, TARGET_HINT, fmtDate, title } from "../../lib/format.js";
import { AuthzDetail, AuthzTable, RequestModal } from "./Authorizations.jsx";

const ENVS = ["production", "staging", "development", "testing"];

function CreateAsset({ onClose, onCreated }) {
  const [f, setF] = useState({ name: "", asset_type: "domain", target: "", business_owner: "", environment: "production", criticality: 3 });
  const [run, pending] = useAction();
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const submit = async () => {
    const r = await run(() => post("/assets", { ...f, criticality: Number(f.criticality), business_owner: f.business_owner || null }), "Asset registered");
    if (r.ok) onCreated(r.data);
  };
  return (
    <Modal title="Register asset" onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={pending} onClick={submit}>Register</Button></>}>
      <Field label="Name"><input value={f.name} onChange={set("name")} autoFocus /></Field>
      <Field label="Type"><select value={f.asset_type} onChange={set("asset_type")}>{Object.entries(ASSET_TYPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
      <Field label="Target" help="Loopback, link-local and cloud-metadata addresses are never accepted. Private ranges are only for internal networks."><input value={f.target} onChange={set("target")} placeholder={TARGET_HINT[f.asset_type]} /></Field>
      <div className="grid cols-2">
        <Field label="Environment"><select value={f.environment} onChange={set("environment")}>{ENVS.map((e) => <option key={e} value={e}>{title(e)}</option>)}</select></Field>
        <Field label="Business criticality (1–5)"><input type="number" min="1" max="5" value={f.criticality} onChange={set("criticality")} /></Field>
      </div>
      <Field label="Business owner (optional)"><input value={f.business_owner} onChange={set("business_owner")} /></Field>
      <div className="muted small">Registering an asset does not authorize scanning. Ownership must be verified first, then a scan authorization approved.</div>
    </Modal>
  );
}

function Verification({ asset, onChanged }) {
  const { user } = useAuth();
  const can = (p) => user.permissions.includes(p);
  const [method, setMethod] = useState(asset.verification_methods[0] || "");
  const [man, setMan] = useState({ document_ref: "", statement: "" });
  const [run, pending] = useAction();
  const call = (path, body, msg) => run(() => post(`/assets/${asset.id}/${path}`, body), msg).then((r) => { if (r.ok) onChanged(r.data); return r; });
  const v = asset.verification, st = asset.authorization_status;
  if (asset.retired) return <div className="banner">Retired assets cannot be verified. Restore the asset first.</div>;
  return (
    <div className="stack">
      {st === "verified" && (
        <div className="banner ok">Ownership verified by {title(v.method)} on {fmtDate(v.verified_at)}.{v.document_ref ? ` Document: ${v.document_ref}.` : ""}</div>)}
      {st === "revoked" && <div className="banner error">Verification was revoked. Scans are blocked until ownership is proven again.</div>}
      {st === "pending" && v?.instructions && (
        <div className="banner warn">
          <strong>Publish this proof, then press Check now.</strong>
          {v.method === "dns_txt" ? (
            <div className="stack" style={{ marginTop: 8 }}>
              <div><div className="muted small">TXT record name</div><code>{v.instructions.record_name}</code></div>
              <div><div className="muted small">TXT record value</div><code>{v.instructions.record_value}</code></div>
            </div>) : (
            <div className="stack" style={{ marginTop: 8 }}>
              <div><div className="muted small">Serve this file over HTTP at</div><code>{v.instructions.url}</code></div>
              <div><div className="muted small">File content</div><code>{v.instructions.file_content}</code></div>
            </div>)}
        </div>)}
      {can("asset.update") && st === "pending" && <div><Button variant="primary" loading={pending} onClick={() => call("verification/check", undefined, "Ownership verified")}>Check now</Button></div>}
      {can("asset.update") && st !== "verified" && asset.verification_methods.length > 0 && (
        <div className="row">
          <select className="inline-select" value={method} onChange={(e) => setMethod(e.target.value)} aria-label="Verification method">
            {asset.verification_methods.map((m) => <option key={m} value={m}>{m === "dns_txt" ? "DNS TXT record" : "HTTP file"}</option>)}</select>
          <Button loading={pending} onClick={() => call("verification", { method }, "Verification started")}>{st === "pending" ? "Restart with a new token" : "Start verification"}</Button>
        </div>)}
      {st !== "verified" && asset.verification_methods.length === 0 && <div className="muted small">This asset has no public host name, so DNS and HTTP checks do not apply. An approver attests ownership against a signed document.</div>}
      {st !== "verified" && can("asset.update") && can("scan.approve") && (
        <Card title="Manual attestation (approvers)">
          <Field label="Document reference"><input value={man.document_ref} onChange={(e) => setMan({ ...man, document_ref: e.target.value })} placeholder="Letter of authorization, contract or ticket ID" /></Field>
          <Field label="Statement"><textarea rows={2} value={man.statement} onChange={(e) => setMan({ ...man, statement: e.target.value })} placeholder="Who confirmed ownership, and how" /></Field>
          <Button loading={pending} disabled={man.document_ref.length < 3 || man.statement.length < 10} onClick={() => call("verification/manual", man, "Ownership attested")}>Record attestation</Button>
        </Card>)}
      {st === "verified" && can("asset.update") && can("scan.approve") && (
        <div><Button variant="danger" onClick={() => call("verification/revoke", undefined, "Verification revoked")}>Revoke verification</Button>
          <div className="muted small" style={{ marginTop: 6 }}>Revoking cancels every open scan authorization for this asset.</div></div>)}
    </div>
  );
}

function Details({ asset, onChanged, onClose }) {
  const { user } = useAuth();
  const edit = user.permissions.includes("asset.update");
  const [f, setF] = useState({ name: asset.name, business_owner: asset.business_owner || "", environment: asset.environment, criticality: asset.criticality });
  const [confirm, setConfirm] = useState(false);
  const [run, pending] = useAction();
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  return (
    <div className="stack">
      <div className="grid cols-2">
        <Field label="Name"><input value={f.name} disabled={!edit} onChange={set("name")} /></Field>
        <Field label="Business owner"><input value={f.business_owner} disabled={!edit} onChange={set("business_owner")} /></Field>
        <Field label="Environment"><select value={f.environment} disabled={!edit} onChange={set("environment")}>{ENVS.map((e) => <option key={e} value={e}>{title(e)}</option>)}</select></Field>
        <Field label="Criticality (1–5)"><input type="number" min="1" max="5" value={f.criticality} disabled={!edit} onChange={set("criticality")} /></Field>
      </div>
      <div className="muted small">Type and target cannot be edited, because ownership was proven for them. Retire the asset and register a new one instead.</div>
      {edit && (
        <div className="row">
          <Button variant="primary" loading={pending} onClick={async () => { const r = await run(() => patch(`/assets/${asset.id}`, { ...f, criticality: Number(f.criticality), business_owner: f.business_owner || null }), "Asset updated"); if (r.ok) onChanged(r.data); }}>Save changes</Button>
          {asset.retired
            ? <Button onClick={async () => { const r = await run(() => post(`/assets/${asset.id}/restore`), "Asset restored; verify ownership again"); if (r.ok) onChanged(r.data); }}>Restore asset</Button>
            : <Button variant="danger" onClick={() => setConfirm(true)}>Retire asset</Button>}
        </div>)}
      {confirm && <ConfirmModal danger title="Retire asset" confirmLabel="Retire" message={`${asset.name} stops appearing in lists and all open scan authorizations for it are cancelled. Its history is kept.`}
        onClose={() => setConfirm(false)} onConfirm={() => post(`/assets/${asset.id}/retire`).then((r) => { onChanged(r); onClose(); })} />}
    </div>
  );
}

function AssetDrawer({ asset: initial, onClose, onChanged }) {
  const { user } = useAuth();
  const [asset, setAsset] = useState(initial);
  const [tab, setTab] = useState("verification");
  const [requesting, setRequesting] = useState(false);
  const [sel, setSel] = useState(null);
  const canAuthz = user.permissions.includes("scan.create") || user.permissions.includes("scan.approve");
  const authz = useAsync(() => (canAuthz ? get("/scan-authorizations", { asset_id: asset.id }) : Promise.resolve([])), [asset.id, asset.authorization_status]);
  const changed = (a) => { setAsset(a); onChanged(); };
  const tabs = [{ id: "verification", label: "Ownership" }, { id: "details", label: "Details" }, ...(canAuthz ? [{ id: "authz", label: "Scan authorizations" }] : [])];
  return (
    <Modal wide title={asset.name} onClose={onClose}>
      <div className="row" style={{ marginBottom: 14 }}>
        <code>{asset.target}</code><Badge tone="info">{ASSET_TYPES[asset.asset_type]}</Badge>
        <Badge tone={STATUS_TONE[asset.authorization_status]}>{title(asset.authorization_status)}</Badge>
        {asset.retired && <Badge>Retired</Badge>}
      </div>
      <Tabs value={tab} onChange={setTab} tabs={tabs} />
      {tab === "verification" && <Verification asset={asset} onChanged={changed} />}
      {tab === "details" && <Details asset={asset} onChanged={changed} onClose={onClose} />}
      {tab === "authz" && (
        <div className="stack">
          {user.permissions.includes("scan.create") && <div><Button variant="primary" disabled={asset.authorization_status !== "verified" || asset.retired} onClick={() => setRequesting(true)}>Request scan authorization</Button>
            {asset.authorization_status !== "verified" && <span className="muted small"> Verify ownership first.</span>}</div>}
          <Async state={authz}>{(rows) => <AuthzTable rows={rows} onOpen={setSel} />}</Async>
        </div>)}
      {requesting && <RequestModal asset={asset} onClose={() => setRequesting(false)} onCreated={() => { setRequesting(false); authz.reload(); }} />}
      {sel && <AuthzDetail item={sel} onClose={() => setSel(null)} onChanged={authz.reload} />}
    </Modal>
  );
}

export default function Assets() {
  const { user } = useAuth();
  const [f, setF] = useState({ q: "", asset_type: "", verification: "", include_retired: false });
  const [creating, setCreating] = useState(false);
  const [sel, setSel] = useState(null);
  const list = useAsync(() => get("/assets", { ...f, include_retired: f.include_retired || "", limit: 200 }), [f.q, f.asset_type, f.verification, f.include_retired]);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  return (
    <>
      <PageHead title="Assets" subtitle="What your company may test. Ownership must be verified before any scan is authorized.">
        {user.permissions.includes("asset.create") && <Button variant="primary" onClick={() => setCreating(true)}>+ Register asset</Button>}
      </PageHead>
      <Card flush actions={<div className="row">
        <input className="search" placeholder="Search name or target…" value={f.q} onChange={set("q")} aria-label="Search assets" />
        <select className="inline-select" value={f.asset_type} onChange={set("asset_type")} aria-label="Type"><option value="">All types</option>{Object.entries(ASSET_TYPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <select className="inline-select" value={f.verification} onChange={set("verification")} aria-label="Verification"><option value="">Any verification</option>{["verified", "pending", "unverified", "revoked"].map((s) => <option key={s} value={s}>{title(s)}</option>)}</select>
        <Check label="Show retired" checked={f.include_retired} onChange={(v) => setF({ ...f, include_retired: v })} />
      </div>}>
        <Async state={list}>{(rows) => (
          <Table rows={rows} onRowClick={setSel} empty={f.q || f.asset_type || f.verification ? "No assets match these filters." : "No assets registered yet."} columns={[
            { key: "name", header: "Asset", render: (r) => <div><strong>{r.name}</strong>{r.retired && <> <Badge>Retired</Badge></>}<div className="muted small mono">{r.target}</div></div> },
            { key: "asset_type", header: "Type", render: (r) => ASSET_TYPES[r.asset_type] },
            { key: "environment", header: "Environment", render: (r) => title(r.environment) },
            { key: "criticality", header: "Criticality", render: (r) => <Badge tone={r.criticality >= 4 ? "crit" : ""}>{r.criticality} / 5</Badge> },
            { key: "authorization_status", header: "Ownership", render: (r) => <Badge tone={STATUS_TONE[r.authorization_status]}>{title(r.authorization_status)}</Badge> },
            { key: "last_scan_at", header: "Last scan", render: (r) => fmtDate(r.last_scan_at) },
          ]} />)}
        </Async>
      </Card>
      {creating && <CreateAsset onClose={() => setCreating(false)} onCreated={(a) => { setCreating(false); list.reload(); setSel(a); }} />}
      {sel && <AssetDrawer key={sel.id} asset={sel} onClose={() => setSel(null)} onChanged={list.reload} />}
    </>
  );
}
