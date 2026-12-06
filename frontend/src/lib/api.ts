const TOKEN_KEY = "sentinel_access_token";
const REFRESH_KEY = "sentinel_refresh_token";
const WORKSPACE_KEY = "sentinel_workspace_id";

export function getStoredToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function getStoredRefreshToken(): string | null {
  return sessionStorage.getItem(REFRESH_KEY);
}

export function setStoredSession(token: string, workspaceId?: string, refreshToken?: string | null): void {
  sessionStorage.setItem(TOKEN_KEY, token);
  if (workspaceId) {
    sessionStorage.setItem(WORKSPACE_KEY, workspaceId);
  }
  if (refreshToken) {
    sessionStorage.setItem(REFRESH_KEY, refreshToken);
  }
}

export function clearStoredSession(): void {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(REFRESH_KEY);
  sessionStorage.removeItem(WORKSPACE_KEY);
}

export function getStoredWorkspaceId(): string | null {
  return sessionStorage.getItem(WORKSPACE_KEY);
}

let refreshPromise: Promise<string | null> | null = null;

async function tryRefreshAccessToken(): Promise<string | null> {
  const refreshTok = getStoredRefreshToken();
  if (!refreshTok) return null;
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const resp = await fetch("/api/v1/auth/refresh", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: refreshTok }),
        });
        if (!resp.ok) {
          clearStoredSession();
          return null;
        }
        const data = (await resp.json()) as {
          access_token: string;
          refresh_token?: string;
          user?: { workspace_id?: string };
        };
        setStoredSession(data.access_token, data.user?.workspace_id, data.refresh_token);
        return data.access_token;
      } catch {
        return null;
      } finally {
        refreshPromise = null;
      }
    })();
  }
  return refreshPromise;
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  retryOn401 = true
): Promise<T> {
  const token = getStoredToken();
  const workspaceId = getStoredWorkspaceId();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (workspaceId) {
    headers["X-Workspace-Id"] = workspaceId;
  }

  const resp = await fetch(path, { ...options, headers });
  if (resp.status === 401 && retryOn401 && !path.includes("/auth/refresh") && !path.includes("/auth/signin")) {
    const newToken = await tryRefreshAccessToken();
    if (newToken) {
      return apiFetch<T>(path, options, false);
    }
  }
  if (!resp.ok) {
    let errMsg = `HTTP ${resp.status}`;
    try {
      const body = await resp.json();
      errMsg = body.message || body.detail?.message || JSON.stringify(body);
    } catch {
      // ignore non-json error body
    }
    throw new Error(errMsg);
  }
  return (await resp.json()) as T;
}
