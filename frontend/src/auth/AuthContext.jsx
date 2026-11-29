import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { get, post, refreshSession, setAccessToken, setSessionLostHandler } from "../api/client.js";

const AuthContext = createContext(null);
export const useAuth = () => useContext(AuthContext);

export function AuthProvider({ children }) {
  const [state, setState] = useState({ status: "loading", user: null });

  const loadMe = useCallback(async () => {
    const user = await get("/auth/me");
    setState({ status: "authed", user });
    return user;
  }, []);

  useEffect(() => {
    setSessionLostHandler(() => { setAccessToken(null); setState({ status: "anon", user: null }); });
    // Restore the session from the refresh cookie after a page reload.
    refreshSession().then(loadMe).catch(() => setState({ status: "anon", user: null }));
  }, [loadMe]);

  const login = useCallback(async (email, password, totp_code) => {
    const res = await post("/auth/login", { email, password, ...(totp_code ? { totp_code } : {}) });
    setAccessToken(res.access_token);
    const user = await loadMe();
    return { user, mfaSetupRequired: res.mfa_setup_required };
  }, [loadMe]);

  const logout = useCallback(async () => {
    try { await post("/auth/logout"); } catch { /* already signed out */ }
    setAccessToken(null);
    setState({ status: "anon", user: null });
  }, []);

  const value = useMemo(() => ({ ...state, login, logout, reload: loadMe }), [state, login, logout, loadMe]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
