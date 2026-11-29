import { useEffect, useState } from "react";
import { get, put } from "../../api/client.js";
import { Async, Badge, Button, Card, Check, Field, PageHead, Table, Tabs, useAction, useAsync } from "../../components/ui.jsx";
import { ROLE_LABEL } from "../../lib/format.js";

// Field definitions mirror the validated schemas on the server.
const SCHEMAS = {
  security: [
    { name: "password_min_length", label: "Minimum password length", type: "number", min: 12, max: 64, help: "Applies to registration and password resets. Cannot go below 12." },
    { name: "max_failed_logins", label: "Failed sign-ins before lockout", type: "number", min: 3, max: 20 },
    { name: "lockout_minutes", label: "Lockout duration (minutes)", type: "number", min: 1, max: 1440 },
  ],
  api: [
    { name: "login_attempts_per_ip_per_minute", label: "Auth requests per IP per minute", type: "number", min: 3, max: 1000, help: "Sign-in, registration and password-reset requests above this are answered with 429." },
  ],
  scanner: [
    { name: "max_concurrent_scans", label: "Max concurrent scans", type: "number", min: 1, max: 100 },
    { name: "default_timeout_seconds", label: "Default scan timeout (s)", type: "number", min: 60, max: 86400 },
    { name: "max_timeout_seconds", label: "Maximum scan timeout (s)", type: "number", min: 60, max: 86400 },
    { name: "nmap_enabled", label: "Enable Nmap network scanning", type: "bool" },
    { name: "zap_enabled", label: "Enable OWASP ZAP web scanning", type: "bool" },
    { name: "zap_url", label: "ZAP API URL", type: "text", placeholder: "http://zap:8080" },
    { name: "zap_api_key", label: "ZAP API key", type: "secret" },
    { name: "sslyze_enabled", label: "Enable SSLyze TLS analysis", type: "bool" },
    { name: "bandit_enabled", label: "Enable Bandit (Python static analysis)", type: "bool" },
    { name: "semgrep_enabled", label: "Enable Semgrep", type: "bool" },
    { name: "semgrep_rules", label: "Semgrep ruleset", type: "text" },
  ],
  ai: [
    { name: "enabled", label: "Enable AI vulnerability analysis", type: "bool" },
    { name: "provider", label: "Provider", type: "readonly" },
    { name: "model", label: "Model name", type: "text", placeholder: "e.g. a Gemini model id" },
    { name: "api_key", label: "Gemini API key", type: "secret" },
    { name: "max_output_tokens", label: "Max output tokens", type: "number", min: 256, max: 8192 },
    { name: "daily_org_quota", label: "Analyses per company per day", type: "number", min: 1, max: 5000 },
  ],
};

function SettingsForm({ category, onSaved }) {
  const data = useAsync(() => get(`/config/${category}`), [category]);
  const [form, setForm] = useState(null);
  const [clear, setClear] = useState({});
  const [run, pending] = useAction();
  const fields = SCHEMAS[category];
  useEffect(() => { if (data.data) { setForm({ ...data.data }); setClear({}); } }, [data.data]);

  const save = async () => {
    const body = {};
    fields.forEach((f) => {
      if (f.type === "readonly") return;
      if (f.type === "secret") { if (clear[f.name]) body[f.name] = ""; else if (form[f.name]) body[f.name] = form[f.name]; return; }
      if (f.type === "number") body[f.name] = Number(form[f.name]);
      else if (f.type === "text") body[f.name] = form[f.name] === "" ? null : form[f.name];
      else body[f.name] = form[f.name];
    });
    if (category === "ai") body.model = form.model || "";
    const r = await run(() => put(`/config/${category}`, body), "Settings saved");
    if (r.ok) { data.reload(); onSaved?.(); }
  };

  return (
    <Async state={data}>{() => !form ? null : (
      <Card title={{ security: "Security policy", api: "API protection", scanner: "Scanner configuration", ai: "AI configuration" }[category]}
        actions={<Button variant="primary" loading={pending} onClick={save}>Save changes</Button>}>
        <div className="grid cols-2">
          {fields.map((f) => {
            if (f.type === "bool") return <div key={f.name} className="field"><Check label={f.label} checked={form[f.name]} onChange={(v) => setForm({ ...form, [f.name]: v })} /></div>;
            if (f.type === "secret") {
              const configured = data.data[`${f.name}_configured`];
              return (
                <Field key={f.name} label={f.label} help={configured && !clear[f.name] ? "A key is stored (encrypted). Leave blank to keep it." : "Stored encrypted; never shown again."}>
                  <input type="password" autoComplete="off" disabled={clear[f.name]} value={form[f.name] || ""} placeholder={configured ? "••••••••  configured" : "Not configured"}
                    onChange={(e) => setForm({ ...form, [f.name]: e.target.value })} />
                  {configured && <Check label="Remove the stored key" checked={clear[f.name]} onChange={(v) => setClear({ ...clear, [f.name]: v })} />}
                </Field>
              );
            }
            return (
              <Field key={f.name} label={f.label} help={f.help}>
                <input type={f.type === "number" ? "number" : "text"} min={f.min} max={f.max} placeholder={f.placeholder} disabled={f.type === "readonly"}
                  value={form[f.name] ?? ""} onChange={(e) => setForm({ ...form, [f.name]: e.target.value })} />
              </Field>
            );
          })}
        </div>
      </Card>
    )}</Async>
  );
}

function ScannerStatus({ version }) {
  const st = useAsync(() => get("/config/scanners/status"), [version]);
  return (
    <Card title="Tool readiness" actions={<Button size="sm" onClick={st.reload}>Re-check</Button>} flush>
      <Async state={st}>{(s) => (
        <>
          <Table rows={Object.entries(s).map(([name, v]) => ({ name, ...v }))} rowKey="name" columns={[
            { key: "name", header: "Tool", render: (r) => <strong>{r.name}</strong> },
            { key: "enabled", header: "Enabled", render: (r) => r.enabled ? "Yes" : "No" },
            { key: "installed", header: "Installed / reachable", render: (r) => (r.name === "zap" ? r.reachable : r.installed) ? <Badge tone="ok">Yes</Badge> : <Badge tone="crit">No</Badge> },
            { key: "ready", header: "Ready", render: (r) => <Badge tone={r.ready ? "ok" : "high"}>{r.ready ? "Ready" : "Not ready"}</Badge> },
            { key: "detail", header: "Detail", render: (r) => <span className="muted small">{r.message || r.error || r.path || r.version || ""}</span> },
          ]} />
        </>
      )}</Async>
    </Card>
  );
}

function AiStatus({ version }) {
  const st = useAsync(() => get("/config/ai/status"), [version]);
  return (
    <Async state={st}>{(s) => <div className={`banner ${s.ready ? "ok" : "warn"}`}><strong>{s.ready ? "AI analysis ready" : "AI analysis not ready"}</strong> — {s.message}</div>}</Async>
  );
}

function PlansForm() {
  const data = useAsync(() => get("/config/plans"), []);
  const [rows, setRows] = useState([]);
  const [run, pending] = useAction();
  useEffect(() => { if (data.data) setRows(Object.entries(data.data.plans).map(([name, l]) => ({ name, ...l }))); }, [data.data]);
  const upd = (i, k, v) => setRows(rows.map((r, j) => (j === i ? { ...r, [k]: v } : r)));
  const save = async () => {
    const plans = Object.fromEntries(rows.map((r) => [r.name.trim(), { max_assets: Number(r.max_assets), max_scans_per_month: Number(r.max_scans_per_month), max_users: Number(r.max_users) }]));
    const r = await run(() => put("/config/plans", { plans }), "Plans saved");
    if (r.ok) data.reload();
  };
  return (
    <Card title="Subscription plans" actions={<><Button size="sm" onClick={() => setRows([...rows, { name: "", max_assets: 10, max_scans_per_month: 20, max_users: 5 }])}>+ Add plan</Button><Button size="sm" variant="primary" loading={pending} onClick={save}>Save plans</Button></>}>
      <p className="muted" style={{ marginTop: 0 }}>Built-in plans <code>trial</code>, <code>standard</code> and <code>enterprise</code> always exist. Add a plan here, or reuse a built-in name to override its limits. Existing subscriptions keep the limits they were created with.</p>
      <Async state={data}>{() => (
        <Table rows={rows.map((r, i) => ({ ...r, i }))} rowKey="i" empty="No custom plans yet." columns={[
          { key: "name", header: "Plan name", render: (r) => <input value={r.name} placeholder="e.g. gold" onChange={(e) => upd(r.i, "name", e.target.value)} /> },
          { key: "max_users", header: "Users", render: (r) => <input type="number" min="1" value={r.max_users} onChange={(e) => upd(r.i, "max_users", e.target.value)} /> },
          { key: "max_assets", header: "Assets", render: (r) => <input type="number" min="0" value={r.max_assets} onChange={(e) => upd(r.i, "max_assets", e.target.value)} /> },
          { key: "max_scans_per_month", header: "Scans / month", render: (r) => <input type="number" min="0" value={r.max_scans_per_month} onChange={(e) => upd(r.i, "max_scans_per_month", e.target.value)} /> },
          { key: "x", header: "", render: (r) => <Button size="sm" variant="ghost" onClick={() => setRows(rows.filter((_, j) => j !== r.i))}>Remove</Button> },
        ]} />
      )}</Async>
    </Card>
  );
}

function DatabaseInfo() {
  const db = useAsync(() => get("/config/database"), []);
  return (
    <Async state={db}>{(d) => (
      <Card title="Database" actions={<Badge tone={d.reachable ? "ok" : "crit"}>{d.reachable ? "Connected" : "Unreachable"}</Badge>}>
        <div className="banner" style={{ marginTop: 0 }}>{d.message}</div>
        <dl className="kv">
          <dt>Engine</dt><dd>{d.dialect}{d.server_version ? ` ${d.server_version}` : ""}</dd>
          <dt>Host</dt><dd>{d.host || "—"}{d.port ? `:${d.port}` : ""}</dd>
          <dt>Database</dt><dd>{d.database}</dd>
          <dt>Role</dt><dd>{d.username || "—"}{d.superuser ? " (superuser — row-level security is bypassed!)" : ""}</dd>
          <dt>Latency</dt><dd>{d.latency_ms != null ? `${d.latency_ms} ms` : "—"}</dd>
          <dt>Tables</dt><dd>{d.tables}</dd>
          <dt>Row-level security</dt><dd>{d.row_level_security_tables?.length ? d.row_level_security_tables.join(", ") : d.note || "No tables protected"}</dd>
        </dl>
      </Card>
    )}</Async>
  );
}

function PermissionMatrix() {
  const meta = useAsync(() => get("/meta/roles"), []);
  return (
    <Card title="Role–permission matrix" flush>
      <Async state={meta}>{(m) => (
        <div className="table-wrap"><table>
          <thead><tr><th>Permission</th>{m.roles.map((r) => <th key={r.name}>{ROLE_LABEL[r.name]}</th>)}</tr></thead>
          <tbody>{m.permissions.map((p) => (
            <tr key={p.code}><td title={p.description}><code>{p.code}</code>{p.platform_only && <> <Badge tone="warn">platform</Badge></>}</td>
              {m.roles.map((r) => <td key={r.name} style={{ textAlign: "center", color: r.permissions.includes(p.code) ? "var(--ok)" : "var(--border-2)" }}>{r.permissions.includes(p.code) ? "●" : "○"}</td>)}</tr>
          ))}</tbody></table></div>
      )}</Async>
    </Card>
  );
}

export default function Config() {
  const [tab, setTab] = useState("security");
  const [version, setVersion] = useState(0);
  const bump = () => setVersion((v) => v + 1);
  return (
    <>
      <PageHead title="System configuration" subtitle="Platform-wide settings. Every change is audited by field name; secrets are never logged or shown." />
      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "security", label: "Security policy" }, { id: "api", label: "API" }, { id: "scanner", label: "Scanners" },
        { id: "ai", label: "AI" }, { id: "plans", label: "Subscription limits" }, { id: "database", label: "Database" }, { id: "matrix", label: "Permission matrix" },
      ]} />
      <div className="stack">
        {["security", "api"].includes(tab) && <SettingsForm category={tab} />}
        {tab === "scanner" && <><SettingsForm category="scanner" onSaved={bump} /><ScannerStatus version={version} /></>}
        {tab === "ai" && <><AiStatus version={version} /><SettingsForm category="ai" onSaved={bump} /></>}
        {tab === "plans" && <PlansForm />}
        {tab === "database" && <DatabaseInfo />}
        {tab === "matrix" && <PermissionMatrix />}
      </div>
    </>
  );
}
