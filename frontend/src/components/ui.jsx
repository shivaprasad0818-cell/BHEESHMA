import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";

// ---------- data loading ----------
export function useAsync(fn, deps = []) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const [tick, setTick] = useState(0);
  const fnRef = useRef(fn);
  const quiet = useRef(false);
  fnRef.current = fn;
  useEffect(() => {
    let alive = true;
    const silent = quiet.current;
    quiet.current = false;
    if (!silent) setState((s) => ({ ...s, loading: true, error: null }));
    fnRef.current()
      .then((data) => alive && setState({ data, error: null, loading: false }))
      .catch((error) => alive && (silent ? setState((s) => ({ ...s, error: null })) : setState({ data: null, error, loading: false })));
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  // refresh() re-fetches without flashing the loading state (used for polling)
  return { ...state, reload: useCallback(() => setTick((t) => t + 1), []), refresh: useCallback(() => { quiet.current = true; setTick((t) => t + 1); }, []) };
}

// ---------- toasts ----------
const ToastCtx = createContext(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }) {
  const [items, setItems] = useState([]);
  const push = useCallback((message, tone = "ok") => {
    const id = Math.random().toString(36).slice(2);
    setItems((l) => [...l, { id, message, tone }]);
    setTimeout(() => setItems((l) => l.filter((t) => t.id !== id)), tone === "error" ? 7000 : 4000);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {items.map((t) => <div key={t.id} className={`toast ${t.tone}`}>{t.message}</div>)}
      </div>
    </ToastCtx.Provider>
  );
}

// ---------- primitives ----------
export const Spinner = () => <span className="spinner" aria-label="Loading" />;

export function Button({ variant = "", size = "", loading, children, ...rest }) {
  return (
    <button className={`btn ${variant} ${size}`.trim()} disabled={loading || rest.disabled} {...rest}>
      {loading && <Spinner />}{children}
    </button>
  );
}

export const Badge = ({ tone = "", children }) => <span className={`badge ${tone}`}>{children}</span>;

export function Card({ title, actions, flush, children, className = "" }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <div className={`card-head ${title ? "" : "bare"}`}>{title && <h2>{title}</h2>}<div className="row actions">{actions}</div></div>
      )}
      <div className={`card-body ${flush ? "flush" : ""}`}>{children}</div>
    </section>
  );
}

export function Stat({ label, value, sub, tone = "" }) {
  return (
    <div className={`card stat tone-${tone}`}>
      <div className="label">{label}</div>
      <div className="value">{value ?? "—"}</div>
      {sub && <div className="sub">{sub}</div>}
    </div>
  );
}

export function Field({ label, help, children }) {
  return (
    <div className="field">
      {label && <label>{label}</label>}
      {children}
      {help && <span className="help">{help}</span>}
    </div>
  );
}

export function Check({ label, checked, onChange, disabled }) {
  return (
    <label className="check">
      <input type="checkbox" checked={!!checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

export function Tabs({ tabs, value, onChange }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={value === t.id}
          className={`tab ${value === t.id ? "active" : ""}`} onClick={() => onChange(t.id)}>{t.label}</button>
      ))}
    </div>
  );
}

export function Modal({ title, onClose, children, footer, wide }) {
  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`modal ${wide ? "wide" : ""}`} role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-head"><h2>{title}</h2><Button variant="ghost" size="sm" onClick={onClose} aria-label="Close">✕</Button></div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

export function Table({ columns, rows, onRowClick, empty = "Nothing to show", rowKey = "id" }) {
  if (!rows?.length) return <div className="empty">{empty}</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr>{columns.map((c) => <th key={c.key}>{c.header}</th>)}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={r[rowKey] ?? i} className={onRowClick ? "clickable" : ""} onClick={onRowClick ? () => onRowClick(r) : undefined}>
              {columns.map((c) => <td key={c.key}>{c.render ? c.render(r) : r[c.key]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export const Loading = ({ rows = 3 }) => (
  <div className="stack" aria-busy="true">
    {Array.from({ length: rows }).map((_, i) => <div key={i} className="skeleton" style={{ height: 22, width: `${90 - i * 12}%` }} />)}
  </div>
);

export const ErrorBox = ({ error, retry }) => (
  <div className="banner error" role="alert">
    {error?.message || "Something went wrong"} {retry && <Button size="sm" onClick={retry} style={{ marginLeft: 10 }}>Retry</Button>}
  </div>
);

export function Async({ state, children, rows }) {
  if (state.error) return <ErrorBox error={state.error} retry={state.reload} />;
  if (state.loading && !state.data) return <Loading rows={rows} />;
  return children(state.data);
}

// Runs an async action with toast feedback and a pending flag.
export function useAction() {
  const toast = useToast();
  const [pending, setPending] = useState(false);
  const run = useCallback(async (fn, success) => {
    setPending(true);
    try {
      const out = await fn();
      if (success) toast(success, "ok");
      return { ok: true, data: out };
    } catch (e) {
      toast(e.message, "error");
      return { ok: false, error: e };
    } finally {
      setPending(false);
    }
  }, [toast]);
  return [run, pending];
}

export function ConfirmModal({ title, message, confirmLabel = "Confirm", danger, onConfirm, onClose, children }) {
  const [run, pending] = useAction();
  return (
    <Modal title={title} onClose={onClose} footer={<>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant={danger ? "danger" : "primary"} loading={pending}
        onClick={async () => { const r = await run(onConfirm); if (r.ok) onClose(); }}>{confirmLabel}</Button>
    </>}>
      <p style={{ marginTop: 0 }}>{message}</p>{children}
    </Modal>
  );
}

export const PageHead = ({ title, subtitle, children }) => (
  <div className="page-head"><div><h1>{title}</h1>{subtitle && <p>{subtitle}</p>}</div><div className="row">{children}</div></div>
);

export const Bar = ({ used, max }) => {
  const pct = max ? Math.min(100, Math.round((used / max) * 100)) : 0;
  return <div className={`bar ${pct >= 90 ? "full" : ""}`} role="progressbar" aria-valuenow={used} aria-valuemax={max}><i style={{ width: `${pct}%` }} /></div>;
};
