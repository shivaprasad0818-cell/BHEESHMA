export const fmtDate = (ts) => {
  if (!ts) return "—";
  // The API returns UTC timestamps; naive strings are treated as UTC.
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(ts) ? ts : `${ts}Z`);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
};

export const fmtAge = (seconds) => {
  if (seconds == null) return "—";
  if (seconds < 90) return `${Math.round(seconds)}s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}m`;
  return `${(seconds / 3600).toFixed(1)}h`;
};

const ACRONYMS = new Set(["ai", "tls", "ssl", "api", "cve", "cvss", "mfa", "ip", "id", "dns", "zap", "os", "cwe", "sql", "http", "https"]);
export const title = (s) =>
  (s || "").replace(/[._]/g, " ").split(" ")
    .map((w) => (ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w.replace(/^\w/, (c) => c.toUpperCase()))).join(" ");

export const ROLE_LABEL = {
  super_admin: "Super Admin", company_admin: "Company Admin", security_manager: "Security Manager",
  penetration_tester: "Penetration Tester", security_analyst: "Security Analyst", viewer: "Viewer / Client",
};

export const TENANT_ROLES = ["company_admin", "security_manager", "penetration_tester", "security_analyst", "viewer"];

export const STATUS_TONE = {
  active: "ok", pending: "warn", suspended: "high", deactivated: "neutral", rejected: "crit", deleted: "neutral",
  queued: "neutral", running: "info", completed: "ok", failed: "crit", cancelled: "neutral", timed_out: "high",
  approved: "info", requested: "warn", rejected_scan: "crit", expired: "neutral", verified: "ok", unverified: "neutral", revoked: "crit",
};

export const SEVERITY_TONE = { high: "crit", medium: "high", low: "info" };

export const ROLE_LEVEL = { super_admin: 0, company_admin: 1, security_manager: 2, penetration_tester: 3, security_analyst: 4, viewer: 5 };

export const SEVERITY_COLOR = { critical: "#ff4d5e", high: "#ff9f43", medium: "#f5c542", low: "#4ea8ff", info: "#6b7691" };
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export const ASSET_TYPES = { domain: "Domain", ip: "IP address", server: "Server", web_app: "Web application", api: "API", internal_network: "Internal network" };
export const TARGET_HINT = {
  domain: "example.com", ip: "203.0.113.10", server: "host.example.com or a public IP", web_app: "https://app.example.com",
  api: "https://api.example.com/v1", internal_network: "10.20.0.0/24",
};
// <input type="datetime-local"> value for a Date, in local time
export const toLocalInput = (d) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);

export const FINDING_TONE = { critical: "crit", high: "high", medium: "warn", low: "info", info: "neutral" };
export const FINDING_STATUS = { open: "Open", confirmed: "Confirmed", in_remediation: "In remediation", resolved: "Resolved", accepted_risk: "Accepted risk", false_positive: "False positive" };
export const METHOD_LABEL = {
  dns_enumeration: "DNS enumeration", subdomain_discovery: "Subdomain discovery", tech_fingerprinting: "Technology fingerprinting", port_scan: "Port scan",
  service_detection: "Service detection", os_fingerprint: "OS fingerprint", web_baseline: "Web baseline (passive)", web_active_safe: "Web active (safe)",
  tls_audit: "TLS audit", static_analysis: "Static analysis (source)", dependency_check: "Dependency check",
};
