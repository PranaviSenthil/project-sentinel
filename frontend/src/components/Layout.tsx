import { useState } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AppWindow,
  BarChart3,
  Bell,
  Bot,
  FileText,
  FlaskConical,
  GitBranch,
  Home,
  Layers,
  LogOut,
  Menu,
  MessageSquareCode,
  Server,
  Settings,
  ShieldCheck,
  Sparkles,
  X,
  Zap,
} from "lucide-react";
import { AssistantDrawer } from "@/components/AssistantDrawer";
import { useAuth } from "@/context/AuthContext";
import { apiFetch } from "@/lib/api";

const SIDEBAR_ITEMS = [
  { to: "/", label: "Overview", icon: Home },
  { to: "/monitoring", label: "Live Monitoring", icon: Activity },
  { to: "/incidents", label: "Incidents", icon: Zap },
  { to: "/agents", label: "AI Agents", icon: Bot },
  { to: "/graph", label: "Knowledge Graph", icon: GitBranch },
  { to: "/applications", label: "Applications", icon: AppWindow },
  { to: "/infrastructure", label: "Infrastructure", icon: Server },
  { to: "/integrations", label: "Integrations", icon: Layers },
  { to: "/automation", label: "Automation", icon: ShieldCheck },
  { to: "/learning", label: "Adaptive Learning", icon: Sparkles },
  { to: "/analytics", label: "Analytics", icon: BarChart3 },
  { to: "/demo-lab", label: "Trigger & AI Lab", icon: FlaskConical },
  { to: "/audit-logs", label: "Audit Logs", icon: FileText },
  { to: "/settings", label: "Settings", icon: Settings },
];

const TOP_TABS = [
  { to: "/", label: "Command Center", icon: Server },
  { to: "/incidents", label: "Incidents", icon: Zap },
  { to: "/integrations", label: "Integrations", icon: Layers },
  { to: "/agents", label: "AI Agents", icon: Bot },
  { to: "/graph", label: "Knowledge Graph", icon: GitBranch },
  { to: "/analytics", label: "Analytics", icon: BarChart3 },
];

export function Layout({ children }: { children: React.ReactNode }) {
  const { user, workspaces, selectWorkspace, signOut } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [assistantOpen, setAssistantOpen] = useState(false);

  const { data: notifications = [] } = useQuery({
    queryKey: ["notifications"],
    queryFn: () => apiFetch<Array<{ id: string; title: string; message: string; is_read: boolean; incident_id?: string }>>("/api/v1/notifications"),
    refetchInterval: 20000,
  });

  const { data: monitorStatus } = useQuery({
    queryKey: ["monitoring-status"],
    queryFn: () => apiFetch<{ background_worker_running: boolean; monitored_applications: number }>("/api/v1/monitoring/status"),
    refetchInterval: 30000,
  });

  const unreadCount = notifications.filter((n) => !n.is_read).length;
  const initials = (user?.full_name || user?.email || "AD")
    .split(/[\s@]+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || "")
    .join("");

  const markAllRead = async () => {
    await apiFetch("/api/v1/notifications/read-all", { method: "POST" });
    await queryClient.invalidateQueries({ queryKey: ["notifications"] });
  };

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Left Sidebar matching reference */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-60 bg-white border-r border-slate-200 flex flex-col transition-transform lg:static lg:translate-x-0 ${
          mobileNavOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="h-14 px-5 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="h-8 w-8 rounded-lg bg-sky-600 flex items-center justify-center shadow-sm">
              <ShieldCheck className="h-5 w-5 text-white" />
            </div>
            <span className="text-base font-bold tracking-wider text-slate-900">SENTINEL</span>
          </div>
          <button
            type="button"
            className="lg:hidden text-slate-700"
            onClick={() => setMobileNavOpen(false)}
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {SIDEBAR_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                onClick={() => setMobileNavOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-xl px-3 py-2 text-sm font-medium transition-all ${
                    isActive
                      ? "bg-sky-50 text-sky-700 border border-sky-200 shadow-sm"
                      : "text-slate-600 hover:bg-slate-50 hover:text-slate-900 border border-transparent"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom Status Card matching reference */}
        <div className="p-3 border-t border-slate-200">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 flex items-center gap-3">
            <div className="h-9 w-9 rounded-lg bg-sky-50 border border-sky-200 flex items-center justify-center shrink-0">
              <Activity className="h-4 w-4 text-sky-600" />
            </div>
            <div className="min-w-0">
              <div className="text-xs font-bold text-slate-900">SENTINEL</div>
              <div className="text-[11px] text-slate-700">AI Monitoring</div>
              <div className="flex items-center gap-1.5 mt-0.5 text-[11px] font-medium text-emerald-700">
                <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
                <span>
                  {monitorStatus?.background_worker_running ? "Operational" : "Standby"}
                </span>
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Global Top Bar matching visual reference */}
        <header className="h-14 bg-white border-b border-slate-200 px-4 lg:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 overflow-x-auto">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden rounded-lg border border-slate-200 p-1.5 text-slate-600"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="hidden md:flex items-center gap-1">
              {TOP_TABS.map((tab) => {
                const Icon = tab.icon;
                const active = location.pathname === tab.to;
                return (
                  <button
                    key={tab.to}
                    type="button"
                    onClick={() => navigate(tab.to)}
                    className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-all border-b-2 ${
                      active
                        ? "bg-sky-50 text-sky-700 border-sky-600"
                        : "text-slate-600 border-transparent hover:bg-slate-50 hover:text-slate-900"
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {workspaces.length > 0 && (
              <select
                aria-label="Workspace selector"
                value={user?.workspace_id || ""}
                onChange={(e) => void selectWorkspace(e.target.value)}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700"
              >
                {workspaces.map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.name}
                  </option>
                ))}
              </select>
            )}

            <button
              type="button"
              onClick={() => setAssistantOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-200 bg-sky-50 px-2.5 py-1.5 text-xs font-medium text-sky-700 hover:bg-sky-100"
            >
              <MessageSquareCode className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Ask SENTINEL</span>
            </button>

            {/* Notifications */}
            <div className="relative">
              <button
                type="button"
                aria-label="Notifications"
                onClick={() => setNotifOpen(!notifOpen)}
                className="relative rounded-lg border border-slate-200 bg-white p-2 text-slate-600 hover:bg-slate-50"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -right-1 h-4 min-w-[16px] rounded-full bg-red-600 px-1 text-[10px] font-bold text-white flex items-center justify-center">
                    {unreadCount}
                  </span>
                )}
              </button>
              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl border border-slate-200 bg-white shadow-lg p-3 z-50">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-bold text-slate-900">Notifications</span>
                    <button
                      type="button"
                      onClick={() => void markAllRead()}
                      className="text-xs text-sky-600 hover:underline"
                    >
                      Mark all read
                    </button>
                  </div>
                  <div className="space-y-2 max-h-64 overflow-y-auto">
                    {notifications.length === 0 ? (
                      <p className="text-xs text-slate-700 py-3 text-center">No notifications yet.</p>
                    ) : (
                      notifications.slice(0, 8).map((n) => (
                        <div
                          key={n.id}
                          className={`rounded-lg border p-2 text-xs ${
                            n.is_read ? "border-slate-100 bg-slate-50 text-slate-700" : "border-sky-200 bg-sky-50/60 text-slate-800"
                          }`}
                        >
                          <div className="font-semibold">{n.title}</div>
                          <div className="mt-0.5 line-clamp-2">{n.message}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* User Badge & Sign Out */}
            <div className="flex items-center gap-2 pl-2 border-l border-slate-200">
              <div className="h-8 w-8 rounded-full bg-sky-100 border border-sky-200 text-sky-800 flex items-center justify-center text-xs font-bold">
                {initials || "AD"}
              </div>
              <button
                type="button"
                onClick={signOut}
                title="Sign out"
                className="rounded-lg p-1.5 text-slate-700 hover:bg-slate-100 hover:text-slate-900"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>

      <AssistantDrawer open={assistantOpen} onClose={() => setAssistantOpen(false)} />
    </div>
  );
}
