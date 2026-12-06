import { useEffect } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { Layout } from "@/components/Layout";
import { AuthProvider, useAuth } from "@/context/AuthContext";
import { AdaptiveLearningPage } from "@/pages/AdaptiveLearningPage";
import { AgentsPage } from "@/pages/AgentsPage";
import { AnalyticsPage } from "@/pages/AnalyticsPage";
import { ApplicationsPage } from "@/pages/ApplicationsPage";
import { AuditLogsPage } from "@/pages/AuditLogsPage";
import { AutomationPage } from "@/pages/AutomationPage";
import { DemoLabPage } from "@/pages/DemoLabPage";
import { IncidentsPage } from "@/pages/IncidentsPage";
import { InfrastructurePage } from "@/pages/InfrastructurePage";
import { IntegrationsPage } from "@/pages/IntegrationsPage";
import { KnowledgeGraphPage } from "@/pages/KnowledgeGraphPage";
import { LiveMonitoringPage } from "@/pages/LiveMonitoringPage";
import { LoginPage } from "@/pages/LoginPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { SettingsPage } from "@/pages/SettingsPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 5000,
    },
  },
});

function RealtimeSubscriber() {
  const qc = useQueryClient();
  const { user } = useAuth();

  useEffect(() => {
    if (!user) return;
    const es = new EventSource("/api/v1/stream/events");
    es.onmessage = () => {
      void qc.invalidateQueries({ queryKey: ["incidents"] });
      void qc.invalidateQueries({ queryKey: ["analytics-overview"] });
      void qc.invalidateQueries({ queryKey: ["notifications"] });
      void qc.invalidateQueries({ queryKey: ["telemetry"] });
      void qc.invalidateQueries({ queryKey: ["ssm-executions"] });
      void qc.invalidateQueries({ queryKey: ["resource-transitions"] });
      void qc.invalidateQueries({ queryKey: ["resources"] });
      void qc.invalidateQueries({ queryKey: ["workspace-graph"] });
      void qc.invalidateQueries({ queryKey: ["trigger-runs"] });
      void qc.invalidateQueries({ queryKey: ["trigger-run-detail"] });
    };
    return () => es.close();
  }, [qc, user]);

  return null;
}

function AuthenticatedRoutes() {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-sm text-slate-600">
        Loading SENTINEL Command Center...
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  return (
    <Layout>
      <RealtimeSubscriber />
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/monitoring" element={<LiveMonitoringPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/agents" element={<AgentsPage />} />
        <Route path="/graph" element={<KnowledgeGraphPage />} />
        <Route path="/applications" element={<ApplicationsPage />} />
        <Route path="/infrastructure" element={<InfrastructurePage />} />
        <Route path="/integrations" element={<IntegrationsPage />} />
        <Route path="/automation" element={<AutomationPage />} />
        <Route path="/learning" element={<AdaptiveLearningPage />} />
        <Route path="/analytics" element={<AnalyticsPage />} />
        <Route path="/demo-lab" element={<DemoLabPage />} />
        <Route path="/audit-logs" element={<AuditLogsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <AuthenticatedRoutes />
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
