import {
  Activity,
  Box,
  Cloud,
  Cpu,
  Database,
  Globe,
  HardDrive,
  Layers,
  Lock,
  Radio,
  Server,
  Workflow,
} from "lucide-react";

export function ProviderIcon({ providerKey, className = "h-5 w-5" }: { providerKey: string; className?: string }) {
  const k = providerKey.toLowerCase();
  if (k.includes("aws") || k.includes("cloud")) {
    return <Cloud className={`${className} text-amber-600`} />;
  }
  if (k.includes("docker") || k.includes("worker")) {
    return <Box className={`${className} text-sky-600`} />;
  }
  if (k.includes("kubernetes")) {
    return <Layers className={`${className} text-indigo-600`} />;
  }
  if (k.includes("postgres") || k.includes("db")) {
    return <Database className={`${className} text-blue-600`} />;
  }
  if (k.includes("http") || k.includes("cdn")) {
    return <Globe className={`${className} text-emerald-600`} />;
  }
  if (k.includes("prometheus") || k.includes("adaption")) {
    return <Activity className={`${className} text-orange-600`} />;
  }
  if (k.includes("linux") || k.includes("hardware")) {
    return <Server className={`${className} text-slate-700`} />;
  }
  if (k.includes("storage")) {
    return <HardDrive className={`${className} text-violet-600`} />;
  }
  if (k.includes("iam") || k.includes("cloudtrail")) {
    return <Lock className={`${className} text-rose-600`} />;
  }
  if (k.includes("sqs") || k.includes("iot")) {
    return <Radio className={`${className} text-cyan-600`} />;
  }
  if (k.includes("github")) {
    return <Workflow className={`${className} text-slate-800`} />;
  }
  return <Cpu className={`${className} text-sky-600`} />;
}
