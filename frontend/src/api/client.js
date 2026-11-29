// API client. The access token lives in memory only; the refresh token is an
// HttpOnly cookie the browser sends to /auth/refresh. Nothing sensitive is put
// in localStorage.
// Same-origin by default (dev proxy / nginx). For a frontend hosted separately (e.g. GitHub Pages) set VITE_API_URL at build time
// to the API origin, e.g. https://bheeshma-api.vercel.app (no trailing slash, no path).
const API_ORIGIN = (import.meta.env.VITE_API_URL || "").replace(/\/+$/, "");
const BASE = `${API_ORIGIN}/api/v1`;
const CREDENTIALS = API_ORIGIN ? "include" : "same-origin";
let accessToken = null;
let refreshing = null;
let onSessionLost = () => {};

export const setAccessToken = (t) => { accessToken = t; };
export const setSessionLostHandler = (fn) => { onSessionLost = fn; };

export class ApiError extends Error {
  constructor(status, detail, payload) {
    super(formatDetail(detail) || `Request failed (${status})`);
    this.status = status;
    this.detail = detail;
    this.payload = payload;
  }
}

function formatDetail(detail) {
  if (!detail) return "";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => `${(d.loc || []).slice(1).join(".") || "value"}: ${d.msg}`).join("; ");
  }
  return JSON.stringify(detail);
}

function qs(params) {
  const q = new URLSearchParams();
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") q.set(k, v);
  });
  const s = q.toString();
  return s ? `?${s}` : "";
}

async function send(path, { method = "GET", body, params } = {}) {
  const headers = {};
  const isForm = typeof FormData !== "undefined" && body instanceof FormData;
  if (body !== undefined && !isForm) headers["Content-Type"] = "application/json";
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  let res;
  try {
    res = await fetch(`${BASE}${path}${qs(params)}`, {
      method, headers, credentials: CREDENTIALS,
      body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "Cannot reach the BHEESHMA API. Check that the backend is running.");
  }
  let payload = null;
  try { payload = await res.json(); } catch { /* empty body */ }
  if (!res.ok) throw new ApiError(res.status, payload?.detail, payload);
  return payload;
}

export async function refreshSession() {
  if (!refreshing) {
    refreshing = send("/auth/refresh", { method: "POST" })
      .then((r) => { accessToken = r.access_token; return r; })
      .finally(() => { refreshing = null; });
  }
  return refreshing;
}

const PUBLIC = ["/auth/login", "/auth/refresh", "/auth/register", "/auth/forgot-password",
  "/auth/reset-password", "/auth/verify-email"];

export async function api(path, opts = {}) {
  try {
    return await send(path, opts);
  } catch (err) {
    if (err.status === 401 && !PUBLIC.includes(path)) {
      try {
        await refreshSession();
      } catch {
        accessToken = null;
        onSessionLost();
        throw err;
      }
      return send(path, opts);
    }
    throw err;
  }
}

export const get = (path, params) => api(path, { params });
export const post = (path, body) => api(path, { method: "POST", body: body ?? {} });
export const put = (path, body) => api(path, { method: "PUT", body });
export const patch = (path, body) => api(path, { method: "PATCH", body });
export const del = (path, params) => api(path, { method: "DELETE", params });

// Authenticated file download (the token is in memory, so a plain link cannot carry it).
export async function download(path, params, filename) {
  const attempt = () => fetch(`${BASE}${path}${qs(params)}`, { headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {}, credentials: CREDENTIALS });
  let res;
  try { res = await attempt(); } catch { throw new ApiError(0, "Cannot reach the BHEESHMA API. Check that the backend is running."); }
  if (res.status === 401) { await refreshSession(); res = await attempt(); }
  if (!res.ok) { let d; try { d = (await res.json()).detail; } catch { /* not json */ } throw new ApiError(res.status, d); }
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
