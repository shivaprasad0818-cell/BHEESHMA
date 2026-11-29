import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { post } from "../api/client.js";
import { useAuth } from "../auth/AuthContext.jsx";
import { Button, Field } from "../components/ui.jsx";

function Shell({ title, lead, children, footer }) {
  return (
    <div className="auth-wrap">
      <div className="card auth-card">
        <div className="brand"><div className="brand-mark">B</div><div className="brand-name">BHEESHMA</div></div>
        <h1>{title}</h1>
        <p className="lead">{lead}</p>
        {children}
        {footer && <div className="auth-links">{footer}</div>}
      </div>
    </div>
  );
}

export function Login() {
  const { login } = useAuth();
  const nav = useNavigate();
  const [f, setF] = useState({ email: "", password: "", totp: "" });
  const [needMfa, setNeedMfa] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });

  async function submit(e) {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const { user, mfaSetupRequired } = await login(f.email.trim(), f.password, f.totp.trim());
      nav(mfaSetupRequired ? "/account?mfa=required" : user.dashboard, { replace: true });
    } catch (err) {
      if (err.detail === "mfa_required") { setNeedMfa(true); setError(""); }
      else setError(err.message);
    } finally { setBusy(false); }
  }

  return (
    <Shell title="Sign in" lead="AI-powered automated penetration testing platform"
      footer={<><Link to="/forgot-password">Forgot password?</Link><Link to="/register">Register a company</Link></>}>
      <form onSubmit={submit}>
        {error && <div className="banner error" role="alert">{error}</div>}
        <Field label="Email"><input type="email" autoComplete="username" required value={f.email} onChange={set("email")} autoFocus /></Field>
        <Field label="Password"><input type="password" autoComplete="current-password" required value={f.password} onChange={set("password")} /></Field>
        {needMfa && (
          <Field label="Authentication code" help="Enter the 6-digit code from your authenticator app.">
            <input inputMode="numeric" autoComplete="one-time-code" maxLength={6} required value={f.totp} onChange={set("totp")} autoFocus />
          </Field>
        )}
        <Button variant="primary" loading={busy} type="submit" style={{ width: "100%" }}>Sign in</Button>
      </form>
    </Shell>
  );
}

export function Register() {
  const [f, setF] = useState({ company_name: "", full_name: "", email: "", password: "" });
  const [state, setState] = useState({ busy: false, error: "", done: null });
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  async function submit(e) {
    e.preventDefault();
    setState({ busy: true, error: "", done: null });
    try { setState({ busy: false, error: "", done: await post("/auth/register", f) }); }
    catch (err) { setState({ busy: false, error: err.message, done: null }); }
  }
  if (state.done) {
    return (
      <Shell title="Registration received" lead="Your company is awaiting approval."
        footer={<Link to="/login">Back to sign in</Link>}>
        <div className="banner ok">{state.done.message}</div>
        {state.done.verification_email_sent === false && (
          <div className="banner warn">The verification email could not be sent. Contact the platform administrator.</div>
        )}
      </Shell>
    );
  }
  return (
    <Shell title="Register your company" lead="A platform administrator reviews every registration."
      footer={<><span /><Link to="/login">Already registered? Sign in</Link></>}>
      <form onSubmit={submit}>
        {state.error && <div className="banner error" role="alert">{state.error}</div>}
        <Field label="Company name"><input required minLength={2} value={f.company_name} onChange={set("company_name")} /></Field>
        <Field label="Your full name"><input required minLength={2} value={f.full_name} onChange={set("full_name")} /></Field>
        <Field label="Work email"><input type="email" required value={f.email} onChange={set("email")} /></Field>
        <Field label="Password" help="At least 12 characters, mixing at least three of: lowercase, uppercase, digits, symbols.">
          <input type="password" autoComplete="new-password" required value={f.password} onChange={set("password")} />
        </Field>
        <Button variant="primary" loading={state.busy} type="submit" style={{ width: "100%" }}>Submit registration</Button>
      </form>
    </Shell>
  );
}

export function ForgotPassword() {
  const [email, setEmail] = useState("");
  const [state, setState] = useState({ busy: false, error: "", done: false });
  async function submit(e) {
    e.preventDefault();
    setState({ busy: true, error: "", done: false });
    try { await post("/auth/forgot-password", { email }); setState({ busy: false, error: "", done: true }); }
    catch (err) { setState({ busy: false, error: err.message, done: false }); }
  }
  return (
    <Shell title="Reset password" lead="We will email you a reset link." footer={<Link to="/login">Back to sign in</Link>}>
      {state.done ? <div className="banner ok">If that account exists, a reset link has been sent.</div> : (
        <form onSubmit={submit}>
          {state.error && <div className="banner error" role="alert">{state.error}</div>}
          <Field label="Email"><input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} autoFocus /></Field>
          <Button variant="primary" loading={state.busy} type="submit" style={{ width: "100%" }}>Send reset link</Button>
        </form>
      )}
    </Shell>
  );
}

export function ResetPassword() {
  const [params] = useSearchParams();
  const token = params.get("token") || "";
  const [pw, setPw] = useState("");
  const [state, setState] = useState({ busy: false, error: "", done: false });
  async function submit(e) {
    e.preventDefault();
    setState({ busy: true, error: "", done: false });
    try { await post("/auth/reset-password", { token, new_password: pw }); setState({ busy: false, error: "", done: true }); }
    catch (err) { setState({ busy: false, error: err.message, done: false }); }
  }
  return (
    <Shell title="Set a new password" lead="Choose a strong password." footer={<Link to="/login">Go to sign in</Link>}>
      {!token ? <div className="banner error">This link is missing its token.</div>
        : state.done ? <div className="banner ok">Password updated. You can now sign in.</div> : (
          <form onSubmit={submit}>
            {state.error && <div className="banner error" role="alert">{state.error}</div>}
            <Field label="New password" help="At least 12 characters, mixing at least three character types.">
              <input type="password" autoComplete="new-password" required value={pw} onChange={(e) => setPw(e.target.value)} autoFocus />
            </Field>
            <Button variant="primary" loading={state.busy} type="submit" style={{ width: "100%" }}>Update password</Button>
          </form>
        )}
    </Shell>
  );
}

export function VerifyEmail() {
  const [params] = useSearchParams();
  const [state, setState] = useState({ status: "working", message: "" });
  useEffect(() => {
    const token = params.get("token");
    if (!token) { setState({ status: "error", message: "This link is missing its token." }); return; }
    post("/auth/verify-email", { token })
      .then(() => setState({ status: "ok", message: "Your email is verified." }))
      .catch((e) => setState({ status: "error", message: e.message }));
  }, [params]);
  return (
    <Shell title="Email verification" lead="" footer={<Link to="/login">Go to sign in</Link>}>
      {state.status === "working" ? <div className="row" style={{ justifyContent: "center" }}><span className="spinner" /></div>
        : <div className={`banner ${state.status}`}>{state.message}</div>}
    </Shell>
  );
}
