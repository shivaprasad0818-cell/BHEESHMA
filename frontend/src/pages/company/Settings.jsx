import { useEffect, useState } from "react";
import { get, put } from "../../api/client.js";
import { Async, Badge, Bar, Button, Card, Check, Field, PageHead, useAction, useAsync } from "../../components/ui.jsx";
import { title } from "../../lib/format.js";

function Policy() {
  const state = useAsync(() => get("/companies/me/policy"), []);
  const [f, setF] = useState(null);
  const [run, pending] = useAction();
  useEffect(() => { if (state.data) setF({ require_mfa: state.data.require_mfa, max_requests_per_second: state.data.max_requests_per_second, allowed_methods: state.data.allowed_methods, ai_analysis_enabled: !!state.data.ai_analysis_enabled }); }, [state.data]);
  const toggle = (m) => setF((x) => ({ ...x, allowed_methods: x.allowed_methods.includes(m) ? x.allowed_methods.filter((y) => y !== m) : [...x.allowed_methods, m] }));
  return (
    <Card title="Security policy">
      <Async state={state}>{(d) => f && (
        <div className="stack">
          <Check label="Require multi-factor authentication for all users" checked={f.require_mfa} onChange={(v) => setF({ ...f, require_mfa: v })} />
          <Field label="Maximum scan request rate (requests/second)" help="Scans never exceed this rate against your assets.">
            <input type="number" min="1" max="50" value={f.max_requests_per_second} onChange={(e) => setF({ ...f, max_requests_per_second: Number(e.target.value) })} />
          </Field>
          <Field label="Scan methods your company allows" help="Only non-destructive methods exist. Unchecking one blocks it company-wide.">
            <div className="stack">{d.available_methods.map((m) => <Check key={m} label={title(m)} checked={f.allowed_methods.includes(m)} onChange={() => toggle(m)} />)}</div>
          </Field>
          <Field label="AI analysis" help="When on, a finding's description and scanner evidence are sent to the platform's AI provider (Gemini) when a team member asks for an analysis. Results are labelled as not verified. Off by default.">
            <Check label="Allow AI analysis of our findings" checked={f.ai_analysis_enabled} onChange={(v) => setF({ ...f, ai_analysis_enabled: v })} />
          </Field>
          <div><Button variant="primary" loading={pending} disabled={f.allowed_methods.length === 0}
            onClick={() => run(() => put("/companies/me/policy", f), "Policy saved")}>Save policy</Button></div>
        </div>)}
      </Async>
    </Card>
  );
}

export default function Settings() {
  const co = useAsync(() => get("/companies/me"), []);
  return (
    <>
      <PageHead title="Company settings" subtitle="Plan, usage, permission ceiling and scan safety policy" />
      <div className="stack" style={{ gap: 16 }}>
        <Async state={co}>{(c) => {
          const sub = c.subscription; const u = c.usage;
          return (
            <div className="grid cols-2">
              <Card title={c.name}>
                <div className="stack">
                  <div className="row"><Badge tone="ok">{title(c.status)}</Badge><span className="muted">{c.contact_email}</span></div>
                  {sub ? [["Users", u.users, sub.max_users], ["Assets", u.assets, sub.max_assets], ["Scans this month", u.scans_this_month, sub.max_scans_per_month]].map(([l, a, m]) => (
                    <div key={l}><div className="row" style={{ justifyContent: "space-between" }}><span>{l}</span><span className="muted">{a} / {m}</span></div><Bar used={a} max={m} /></div>))
                    : <div className="banner warn">No active subscription.</div>}
                  {sub && <div className="muted small">Plan: {title(sub.plan)}. Limits are set by the platform team.</div>}
                </div>
              </Card>
              <Card title="Permission ceiling">
                <div className="muted small" style={{ marginBottom: 10 }}>The most any role in your company can be granted. Set by the platform team; you cannot raise it.</div>
                <div className="row">{c.permission_ceiling.map((p) => <Badge key={p} tone="info">{title(p)}</Badge>)}</div>
              </Card>
            </div>);
        }}</Async>
        <Policy />
      </div>
    </>
  );
}
