import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api as defaultApi, ApiError, type ApiClient } from "../api/client";
import type { ProjectRole, User } from "../api/types";
import { errorText } from "../components/ui";

export type AuthStatus = "loading" | "unavailable" | "anonymous" | "authenticated";

export interface Auth {
  status: AuthStatus;
  user: User | null;
  api: ApiClient;
  isAdmin: boolean;
  /** Effective role on a project: "admin" for global admins, the membership role, or null. */
  projectRole: (key: string) => "admin" | ProjectRole | null;
  /** True when the user may triage, run jobs and change settings for the project. */
  canMaintain: (key: string) => boolean;
  login: (username: string, password: string) => Promise<User>;
  logout: () => Promise<void>;
  /** Drop the local session after the server rejected the token. */
  expire: () => void;
}

const AuthContext = createContext<Auth | null>(null);

export function AuthProvider({ children, client = defaultApi, initialUser }: { children: ReactNode; client?: ApiClient; initialUser?: User }) {
  const [user, setUser] = useState<User | null>(initialUser ?? null);
  const [status, setStatus] = useState<AuthStatus>(initialUser ? "authenticated" : "loading");
  const [failure, setFailure] = useState<unknown>(null);

  useEffect(() => {
    if (status !== "loading" || initialUser) return;
    if (!client.getToken()) {
      setStatus("anonymous");
      return;
    }
    let cancelled = false;
    client.me().then(
      (me) => {
        if (cancelled) return;
        setUser(me);
        setStatus("authenticated");
      },
      (reason: unknown) => {
        if (cancelled) return;
        // The API client clears the token on 401. Other failures leave the session unverified.
        if (reason instanceof ApiError && reason.status === 401) {
          setStatus("anonymous");
          return;
        }
        setFailure(reason);
        setStatus("unavailable");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [client, initialUser, status]);

  const login = useCallback(
    async (username: string, password: string) => {
      const result = await client.login(username, password);
      let me = result.user;
      try {
        me = await client.me();
      } catch (reason) {
        if (reason instanceof ApiError && reason.status === 401) throw reason;
        // The login response already carries the user; memberships load on the next visit.
      }
      setUser(me);
      setStatus("authenticated");
      return me;
    },
    [client],
  );

  const logout = useCallback(async () => {
    try {
      await client.logout();
    } finally {
      setUser(null);
      setStatus("anonymous");
    }
  }, [client]);

  const expire = useCallback(() => {
    client.clearToken();
    setUser(null);
    setStatus("anonymous");
  }, [client]);

  const value = useMemo<Auth>(() => {
    const isAdmin = user?.role === "admin";
    const projectRole = (key: string) => {
      if (!user) return null;
      if (isAdmin) return "admin" as const;
      return user.memberships?.find((m) => m.project === key)?.role ?? null;
    };
    return {
      status,
      user,
      api: client,
      isAdmin,
      projectRole,
      canMaintain: (key: string) => {
        const role = projectRole(key);
        return role === "admin" || role === "maintainer";
      },
      login,
      logout,
      expire,
    };
  }, [status, user, client, login, logout, expire]);

  if (status === "unavailable") {
    const unreachable = !(failure instanceof ApiError) || failure.status === 0;
    return (
      <main className="login" id="main">
        <div className="card login-card">
          <h1>Could not verify your session</h1>
          <p role="alert">
            {unreachable ? "The server could not be reached." : `The server could not confirm your session. ${errorText(failure)}`}
          </p>
          <p className="muted">Your session is saved. {unreachable ? "Check your connection and try again." : "Try again in a moment."}</p>
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={() => setStatus("loading")}>
              Retry
            </button>
            <button type="button" className="btn" onClick={expire}>
              Sign in again
            </button>
          </div>
        </div>
      </main>
    );
  }

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): Auth {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside AuthProvider");
  return value;
}
