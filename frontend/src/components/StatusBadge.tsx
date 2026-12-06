import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "UNKNOWN").toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: "bg-red-50 text-red-700 border-red-200",
    HIGH: "bg-orange-50 text-orange-700 border-orange-200",
    MEDIUM: "bg-amber-50 text-amber-700 border-amber-200",
    LOW: "bg-sky-50 text-sky-700 border-sky-200",
    NONE: "bg-emerald-50 text-emerald-700 border-emerald-200",
    UNKNOWN: "bg-slate-100 text-slate-600 border-slate-200",
  };
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold ${styles[s] || styles.UNKNOWN}`}
    >
      {s}
    </span>
  );
}

export function PolicyBadge({ decision }: { decision: string | null | undefined }) {
  const d = (decision || "DIAGNOSTIC_ONLY").toUpperCase();
  if (d === "ELIGIBLE_FOR_AUTO_EXECUTION") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-700">
        <ShieldCheck className="h-3.5 w-3.5" /> Auto-Recovery Eligible
      </span>
    );
  }
  if (d === "HUMAN_APPROVAL_REQUIRED") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 text-xs font-medium text-amber-700">
        <Clock className="h-3.5 w-3.5" /> Approval Required
      </span>
    );
  }
  if (d === "BLOCKED") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 text-xs font-medium text-red-700">
        <ShieldAlert className="h-3.5 w-3.5" /> Blocked
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-sky-200 bg-sky-50 px-2.5 py-0.5 text-xs font-medium text-sky-700">
      <AlertTriangle className="h-3.5 w-3.5" /> Diagnostic Only
    </span>
  );
}

export function ValidationBadge({ status }: { status: string | null | undefined }) {
  const v = (status || "PENDING").toUpperCase();
  if (v === "CONFIRMED") {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700">
        <CheckCircle2 className="h-3.5 w-3.5" /> CONFIRMED
      </span>
    );
  }
  if (v === "PROBABLE") {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-sky-200 bg-sky-50 px-2 py-0.5 text-xs font-medium text-sky-700">
        <CheckCircle2 className="h-3.5 w-3.5" /> PROBABLE
      </span>
    );
  }
  if (v === "REJECTED") {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-red-200 bg-red-50 px-2 py-0.5 text-xs font-medium text-red-700">
        <XCircle className="h-3.5 w-3.5" /> REJECTED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-amber-200 bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-700">
      <AlertTriangle className="h-3.5 w-3.5" /> {v}
    </span>
  );
}
