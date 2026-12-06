import React, { createContext, useContext, useEffect, useState } from "react";
import {
  apiFetch,
  clearStoredSession,
  getStoredToken,
  setStoredSession,
} from "@/lib/api";
import type { AuthUser, WorkspaceItem } from "@/types/sentinel";

interface AuthContextValue {
  user: AuthUser | null;
  workspaces: WorkspaceItem[];
  loading: boolean;
  signIn: (email: string, password: string) => Promise<void>;
  signUp: (email: string, password: string, fullName: string, workspaceName?: string) => Promise<{ emailConfirmationRequired: boolean }>;
  signOut: () => void;
  selectWorkspace: (workspaceId: string) => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceItem[]>([]);
  const [loading, setLoading] = useState(true);

  const refreshSession = async () => {
    const tok = getStoredToken();
    if (!tok) {
      setUser(null);
      setWorkspaces([]);
      setLoading(false);
      return;
    }
    try {
      const data = await apiFetch<{ user: AuthUser; workspaces: WorkspaceItem[] }>("/api/v1/auth/me");
      setUser(data.user);
      setWorkspaces(data.workspaces);
    } catch {
      clearStoredSession();
      setUser(null);
      setWorkspaces([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refreshSession();
  }, []);

  const signIn = async (email: string, password: string) => {
    const res = await apiFetch<{ access_token: string; refresh_token?: string; user: AuthUser }>("/api/v1/auth/signin", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    setStoredSession(res.access_token, res.user.workspace_id, res.refresh_token);
    await refreshSession();
  };

  const signUp = async (
    email: string,
    password: string,
    fullName: string,
    workspaceName?: string
  ) => {
    const res = await apiFetch<{
      access_token: string | null;
      refresh_token?: string | null;
      email_confirmation_required: boolean;
      workspace: { workspace_id: string };
    }>("/api/v1/auth/signup", {
      method: "POST",
      body: JSON.stringify({
        email,
        password,
        full_name: fullName,
        workspace_name: workspaceName || undefined,
      }),
    });
    if (res.access_token) {
      setStoredSession(res.access_token, res.workspace.workspace_id, res.refresh_token);
      await refreshSession();
    }
    return { emailConfirmationRequired: res.email_confirmation_required };
  };

  const signOut = () => {
    if (getStoredToken()) {
      void apiFetch("/api/v1/auth/signout", { method: "POST" }, false).catch(() => undefined);
    }
    clearStoredSession();
    setUser(null);
    setWorkspaces([]);
  };

  const selectWorkspace = async (workspaceId: string) => {
    const tok = getStoredToken();
    if (tok) {
      setStoredSession(tok, workspaceId);
      await refreshSession();
    }
  };

  return (
    <AuthContext.Provider
      value={{ user, workspaces, loading, signIn, signUp, signOut, selectWorkspace, refreshSession }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
