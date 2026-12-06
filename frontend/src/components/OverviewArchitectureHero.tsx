import { Link } from "react-router-dom";
import { Activity, Bot, Cloud, Database, ShieldCheck, Sparkles, Zap } from "lucide-react";

interface Props {
  resourcesHealthy: number;
  resourcesTotal: number;
  dockerHealthy: number;
  dockerTotal: number;
  ssmStatus: string;
  dbConnected: boolean;
  dbMode: string;
  activeIncidents: number;
  recoveriesSucceeded: number;
  latestStage?: string | null;
}

export function OverviewArchitectureHero({
  resourcesHealthy,
  resourcesTotal,
  dockerHealthy,
  dockerTotal,
  ssmStatus,
  dbConnected,
  dbMode,
  activeIncidents,
  recoveriesSucceeded,
  latestStage,
}: Props) {
  return (
    <div className="sentinel-card p-3.5 bg-gradient-to-br from-white via-sky-50/40 to-slate-50/80 border-sky-200/80">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full border border-sky-200 bg-sky-50 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-sky-700">
            <Sparkles className="h-3 w-3" /> Live Cloud Infrastructure &amp; AI Self-Healing Mesh
          </div>
          <h2 className="text-xs font-bold text-slate-900 mt-1">
            Continuous Closed-Loop Pipeline: Observe → Investigate → Policy Gate → Self-Heal → Verify → Learn
          </h2>
        </div>
        <div className="flex items-center gap-2">
          <Link to="/demo-lab?tab=live-trigger" className="sentinel-btn-primary text-xs py-1.5 px-3">
            <Zap className="h-3.5 w-3.5" /> Trigger &amp; AI Lab
          </Link>
        </div>
      </div>

      {/* Responsive SVG + Vector Node Architecture Diagram matching SENTINEL sky/navy palette */}
      <div className="relative rounded-xl border border-slate-200/90 bg-white/95 p-3 shadow-sm overflow-x-auto">
        <div className="min-w-[780px] relative">
          {/* Vector Signal Flow Connectors */}
          <svg
            aria-hidden="true"
            viewBox="0 0 960 72"
            className="w-full h-5 mb-1 text-sky-400"
            preserveAspectRatio="none"
          >
            <defs>
              <linearGradient id="sentinelFlowGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#0284c7" stopOpacity="0.4" />
                <stop offset="50%" stopColor="#0ea5e9" stopOpacity="0.95" />
                <stop offset="100%" stopColor="#10b981" stopOpacity="0.85" />
              </linearGradient>
              <marker id="sentinelArrow" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
                <path d="M0,0 L6,3 L0,6 Z" fill="#0ea5e9" />
              </marker>
            </defs>
            <path
              d="M 80 36 C 145 10, 200 10, 265 36 C 330 62, 395 62, 460 36 C 525 10, 595 10, 665 36 C 735 62, 810 62, 880 36"
              fill="none"
              stroke="url(#sentinelFlowGrad)"
              strokeWidth="2.5"
              strokeDasharray="6 4"
              markerEnd="url(#sentinelArrow)"
            />
            <circle cx="80" cy="36" r="4.5" fill="#0284c7" />
            <circle cx="265" cy="36" r="4.5" fill="#0ea5e9" />
            <circle cx="460" cy="36" r="4.5" fill="#0284c7" />
            <circle cx="665" cy="36" r="4.5" fill="#0f172a" />
            <circle cx="880" cy="36" r="4.5" fill="#10b981" />
          </svg>

          <div className="grid grid-cols-5 gap-3">
            {/* Node 1: AWS Client Infra */}
            <div className="rounded-xl border border-sky-200 bg-sky-50/50 p-3 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900">
                <Cloud className="h-4 w-4 text-sky-600 shrink-0" />
                <span>AWS EC2 + SHOPFLOW</span>
              </div>
              <div className="text-[11px] font-mono text-slate-600">ap-south-1 • Docker</div>
              <div className="text-[11px] font-semibold text-emerald-700">
                Docker {dockerHealthy}/{dockerTotal} • {resourcesHealthy}/{resourcesTotal} healthy
              </div>
            </div>

            {/* Node 2: SSM & Telemetry Collector */}
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900">
                <Activity className="h-4 w-4 text-sky-600 shrink-0" />
                <span>Telemetry &amp; SSM</span>
              </div>
              <div className="text-[11px] text-slate-600">HTTP + CloudWatch + SSM</div>
              <div className="text-[11px] font-semibold text-sky-700">SSM Status: {ssmStatus || "Online"}</div>
            </div>

            {/* Node 3: 4 Adaption AI Agents */}
            <div className="rounded-xl border border-sky-300 bg-sky-50/70 p-3 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900">
                <Bot className="h-4 w-4 text-sky-700 shrink-0" />
                <span>4 Adaption AI Agents</span>
              </div>
              <div className="text-[11px] text-slate-600">Detect • Hyp • Valid • Plan</div>
              <div className="text-[11px] font-semibold text-slate-800">
                {activeIncidents} active incident{activeIncidents === 1 ? "" : "s"}
              </div>
            </div>

            {/* Node 4: Deterministic Gate & Self-Heal */}
            <div className="rounded-xl border border-slate-200 bg-slate-900 text-white p-3 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-bold">
                <ShieldCheck className="h-4 w-4 text-sky-400 shrink-0" />
                <span>Policy &amp; AI Resolve</span>
              </div>
              <div className="text-[11px] text-slate-300">Allowlist • 2-Pass Verify</div>
              <div className="text-[11px] font-semibold text-emerald-300">
                {latestStage || `${recoveriesSucceeded} verified recoveries`}
              </div>
            </div>

            {/* Node 5: Supabase & Learning Loop */}
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/50 p-3 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900">
                <Database className="h-4 w-4 text-emerald-600 shrink-0" />
                <span>Supabase &amp; Learning</span>
              </div>
              <div className="text-[11px] font-mono text-slate-600">{dbMode}</div>
              <div className={`text-[11px] font-semibold ${dbConnected ? "text-emerald-700" : "text-amber-700"}`}>
                {dbConnected ? "Durable + Replay Active" : "Buffering to SQLite"}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
