import { Box, Cloud, Database, Globe, Server } from "lucide-react";
import type { IncidentDetail } from "@/types/sentinel";

export function DependencyMiniGraph({ incident }: { incident: IncidentDetail }) {
  const upstream = incident.dependency_context?.upstream_dependents || [];
  const downstream = incident.dependency_context?.downstream_dependencies || [];
  const primaryDown = downstream[0];
  const secondaryDown = downstream[1];

  return (
    <div className="sentinel-subcard p-4 flex flex-col justify-between min-h-[210px]">
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-700">
          Dependency Impact
        </span>
        <span className="text-[11px] font-mono text-slate-600">
          {downstream.length + upstream.length} linked
        </span>
      </div>

      <div className="flex flex-col items-center gap-2.5 my-auto">
        {/* Upstream / Entry Node */}
        <div className="flex items-center gap-1.5 rounded-lg border border-sky-200 bg-sky-50 px-3 py-1.5 text-xs font-medium text-sky-800 shadow-sm">
          <Cloud className="h-3.5 w-3.5 text-sky-600" />
          <span>{upstream[0] || "Ingress / Caller"}</span>
        </div>

        <div className="h-3 w-0.5 bg-slate-300" />

        {/* Middle Row: Peer + Target Service (highlighted) + Downstream */}
        <div className="flex flex-wrap items-center justify-center gap-2">
          {secondaryDown ? (
            <>
              <div className="flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700">
                <Globe className="h-3.5 w-3.5 text-slate-700" />
                <span className="max-w-[90px] truncate">{secondaryDown.node_id}</span>
              </div>
              <div className="h-0.5 w-3 bg-slate-300" />
            </>
          ) : null}

          <div
            className={`flex items-center gap-1.5 rounded-lg border-2 px-3 py-2 text-xs font-semibold shadow-sm ${
              incident.incident_detected
                ? "border-amber-400 bg-amber-50 text-amber-900"
                : "border-emerald-400 bg-emerald-50 text-emerald-900"
            }`}
          >
            <Box className="h-3.5 w-3.5" />
            <span className="max-w-[130px] truncate">{incident.service_name}</span>
          </div>

          <div className="h-0.5 w-3 bg-slate-300" />

          <div
            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium ${
              primaryDown?.status && ["UNHEALTHY", "STOPPED", "EXITED"].includes(primaryDown.status)
                ? "border-red-200 bg-red-50 text-red-800"
                : "border-emerald-200 bg-emerald-50 text-emerald-800"
            }`}
          >
            <Database className="h-3.5 w-3.5" />
            <span className="max-w-[100px] truncate">
              {primaryDown ? primaryDown.node_id : incident.resource_id}
            </span>
          </div>
        </div>

        <div className="h-3 w-0.5 bg-slate-300" />

        {/* Infrastructure Layer */}
        <div className="flex items-center gap-1.5 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-medium text-indigo-800">
          <Server className="h-3.5 w-3.5 text-indigo-600" />
          <span className="max-w-[170px] truncate">{incident.resource_id}</span>
        </div>
      </div>
    </div>
  );
}
