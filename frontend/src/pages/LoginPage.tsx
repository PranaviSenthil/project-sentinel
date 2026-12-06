import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { apiFetch } from "@/lib/api";

export function LoginPage() {
  const { signIn, signUp } = useAuth();
  const [mode, setMode] = useState<"signin" | "signup" | "reset">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setLoading(true);
    const normalizedEmail = email.trim().toLowerCase();
    const cleanedName = fullName.trim();
    const cleanedWorkspace = workspaceName.trim();
    try {
      if (mode === "signin") {
        await signIn(normalizedEmail, password);
      } else if (mode === "signup") {
        const res = await signUp(normalizedEmail, password, cleanedName, cleanedWorkspace);
        if (res.emailConfirmationRequired) {
          setNotice("Account created! Please confirm your email if required by Supabase, then sign in.");
          setMode("signin");
        }
      } else {
        await apiFetch("/api/v1/auth/reset-password", {
          method: "POST",
          body: JSON.stringify({ email: normalizedEmail }),
        });
        setNotice("Password reset instructions sent if this email is registered.");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 flex items-center justify-center p-4">
      <div className="w-full max-w-md sentinel-card p-7">
        <div className="flex items-center gap-3 mb-6">
          <div className="h-10 w-10 rounded-xl bg-sky-600 flex items-center justify-center shadow-sm">
            <ShieldCheck className="h-6 w-6 text-white" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-wide text-slate-900">PROJECT SENTINEL</h1>
            <p className="text-xs text-slate-700">Observe. Understand. Recover. Evolve.</p>
          </div>
        </div>

        <div className="flex gap-2 rounded-lg bg-slate-100 p-1 text-xs font-medium mb-5">
          {(
            [
              ["signin", "Sign In"],
              ["signup", "Create Account"],
              ["reset", "Reset Password"],
            ] as const
          ).map(([m, label]) => (
            <button
              key={m}
              type="button"
              onClick={() => {
                setMode(m);
                setError(null);
                setNotice(null);
              }}
              className={`flex-1 rounded-md py-1.5 transition-colors ${
                mode === m ? "bg-white text-sky-700 shadow-sm" : "text-slate-600 hover:text-slate-900"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="space-y-3.5">
          {mode === "signup" && (
            <>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="sentinel-input"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Workspace Name</label>
                <input
                  type="text"
                  value={workspaceName}
                  onChange={(e) => setWorkspaceName(e.target.value)}
                  placeholder="Production SRE Team"
                  className="sentinel-input"
                />
              </div>
            </>
          )}

          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="operator@company.com"
              className="sentinel-input"
            />
          </div>

          {mode !== "reset" && (
            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">Password</label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="sentinel-input"
              />
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
              {error}
            </div>
          )}
          {notice && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-700">
              {notice}
            </div>
          )}

          <button type="submit" disabled={loading} className="sentinel-btn-primary w-full">
            {loading
              ? "Authenticating..."
              : mode === "signin"
              ? "Sign In with Supabase"
              : mode === "signup"
              ? "Create Workspace Account"
              : "Send Reset Link"}
          </button>
        </form>
      </div>
    </div>
  );
}
