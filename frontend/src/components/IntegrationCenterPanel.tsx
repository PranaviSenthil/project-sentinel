import { useMemo, useState } from "react";
import { CheckCircle2, Layers, Plus, Search, XCircle } from "lucide-react";
import { ProviderIcon } from "@/components/ProviderBadge";
import type { IntegrationCatalogItem } from "@/types/sentinel";

interface ConfiguredIntegration {
  id: string;
  provider_key: string;
  display_name: string;
  category: string;
  status: string;
  capability_state: string;
  last_error?: string | null;
}

interface Props {
  catalog: IntegrationCatalogItem[];
  configured: ConfiguredIntegration[];
  onConfigureAndTest: (providerKey: string, displayName: string, category: string, config: Record<string, string>) => Promise<void>;
  horizontal?: boolean;
}

export function IntegrationCenterPanel({ catalog, configured, onConfigureAndTest, horizontal = false }: Props) {
  const [tab, setTab] = useState<"catalog" | "connected" | "wizard">("catalog");
  const [search, setSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [selectedItem, setSelectedItem] = useState<IntegrationCatalogItem | null>(null);
  const [formValues, setFormValues] = useState<Record<string, string>>({});
  const [submitting, setSubmitting] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const categories = useMemo(
    () => ["ALL", ...Array.from(new Set(catalog.map((c) => c.category)))],
    [catalog]
  );

  const connectedByProvider = useMemo(() => {
    const map = new Map<string, ConfiguredIntegration>();
    configured.forEach((c) => map.set(c.provider_key, c));
    return map;
  }, [configured]);

  const connectedCount = configured.filter((c) => c.status === "CONNECTED_AND_VERIFIED").length;

  const filteredCatalog = useMemo(() => {
    return catalog.filter((entry) => {
      if (tab === "connected" && connectedByProvider.get(entry.provider_key)?.status !== "CONNECTED_AND_VERIFIED") {
        return false;
      }
      if (categoryFilter !== "ALL" && entry.category !== categoryFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          entry.display_name.toLowerCase().includes(q) ||
          entry.category.toLowerCase().includes(q) ||
          entry.description.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [catalog, tab, categoryFilter, search, connectedByProvider]);

  const openWizard = (entry: IntegrationCatalogItem) => {
    setSelectedItem(entry);
    setFormValues({});
    setStatusMsg(null);
    setTab("wizard");
  };

  const handleWizardSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedItem) return;
    setSubmitting(true);
    setStatusMsg(null);
    try {
      await onConfigureAndTest(
        selectedItem.provider_key,
        selectedItem.display_name,
        selectedItem.category,
        formValues
      );
      setStatusMsg("Integration configured and tested.");
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to test integration.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className={`sentinel-card ${horizontal ? "p-4 gap-3" : "p-5 gap-4"} flex flex-col`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div className="h-8 w-8 rounded-lg bg-sky-50 border border-sky-200 flex items-center justify-center">
            <Layers className="h-4 w-4 text-sky-600" />
          </div>
          <h2 className="text-base font-bold text-slate-900">Universal Integration Center</h2>
          <span className="text-xs font-mono text-slate-700">• 22 Categories</span>
        </div>

        {/* Sub-tabs inline on horizontal mode */}
        <div className="flex items-center gap-1.5 rounded-lg bg-slate-100 p-1 text-xs font-medium">
          <button
            type="button"
            onClick={() => setTab("catalog")}
            className={`rounded-md px-3 py-1 transition-colors ${
              tab === "catalog" ? "bg-white text-sky-700 shadow-sm" : "text-slate-700 hover:text-slate-900"
            }`}
          >
            Catalog ({catalog.length})
          </button>
          <button
            type="button"
            onClick={() => setTab("connected")}
            className={`rounded-md px-3 py-1 transition-colors ${
              tab === "connected" ? "bg-white text-sky-700 shadow-sm" : "text-slate-700 hover:text-slate-900"
            }`}
          >
            Connected ({connectedCount})
          </button>
          <button
            type="button"
            onClick={() => {
              if (!selectedItem && catalog.length > 0) setSelectedItem(catalog[0]);
              setTab("wizard");
            }}
            className={`rounded-md px-3 py-1 transition-colors ${
              tab === "wizard" ? "bg-white text-sky-700 shadow-sm" : "text-slate-700 hover:text-slate-900"
            }`}
          >
            Setup Wizard
          </button>
        </div>
      </div>

      {tab !== "wizard" ? (
        <>
          <div className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Search className="h-4 w-4 text-slate-600 absolute left-3 top-2.5" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search integrations..."
                className="sentinel-input pl-9 py-1.5 text-xs"
              />
            </div>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="sentinel-input sm:w-48 py-1.5 text-xs"
            >
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat === "ALL" ? "All Categories" : cat}
                </option>
              ))}
            </select>
          </div>

          <div
            className={
              horizontal
                ? "grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3"
                : "grid grid-cols-1 sm:grid-cols-2 gap-3 max-h-[420px] overflow-y-auto pr-1"
            }
          >
            {filteredCatalog.slice(0, horizontal ? 4 : 8).map((entry) => {
              const liveConn = connectedByProvider.get(entry.provider_key);
              const isConnected = liveConn?.status === "CONNECTED_AND_VERIFIED";
              const isFailed = liveConn?.status === "CONNECTION_FAILED" || liveConn?.status === "UNAVAILABLE";

              return (
                <div
                  key={entry.provider_key}
                  className="rounded-xl border border-slate-200 bg-slate-50/70 hover:bg-white hover:border-sky-200 p-3.5 flex flex-col justify-between gap-3 transition-all"
                >
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div className="h-9 w-9 rounded-lg bg-white border border-slate-200 flex items-center justify-center">
                        <ProviderIcon providerKey={entry.provider_key} />
                      </div>
                      <span className="text-[10px] font-medium text-slate-600">
                        #{entry.category_number}
                      </span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-900 mt-2.5">
                      {entry.display_name}
                    </h3>
                    <p className="text-xs text-slate-700 mt-0.5 line-clamp-2">
                      {entry.capabilities.join(", ") || entry.description}
                    </p>
                  </div>

                  {isConnected ? (
                    <div className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50 py-1.5 text-xs font-medium text-emerald-700">
                      <CheckCircle2 className="h-3.5 w-3.5" /> Connected
                    </div>
                  ) : isFailed ? (
                    <button
                      type="button"
                      onClick={() => openWizard(entry)}
                      className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-red-200 bg-red-50 py-1.5 text-xs font-medium text-red-700 hover:bg-red-100"
                    >
                      <XCircle className="h-3.5 w-3.5" /> Retry Connection
                    </button>
                  ) : entry.implemented ? (
                    <button
                      type="button"
                      onClick={() => openWizard(entry)}
                      className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 bg-white py-1.5 text-xs font-medium text-slate-700 hover:border-sky-300 hover:text-sky-700"
                    >
                      <Plus className="h-3.5 w-3.5" /> Connect
                    </button>
                  ) : (
                    <span className="inline-flex items-center justify-center rounded-lg border border-slate-200 bg-slate-100 py-1.5 text-xs font-medium text-slate-700">
                      Planned
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </>
      ) : (
        <form onSubmit={handleWizardSubmit} className="sentinel-subcard p-4 space-y-3">
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">
              Integration Provider
            </label>
            <select
              value={selectedItem?.provider_key || ""}
              onChange={(e) => {
                const found = catalog.find((c) => c.provider_key === e.target.value) || null;
                setSelectedItem(found);
                setFormValues({});
              }}
              className="sentinel-input"
            >
              {catalog
                .filter((c) => c.implemented)
                .map((c) => (
                  <option key={c.provider_key} value={c.provider_key}>
                    {c.display_name} ({c.category})
                  </option>
                ))}
            </select>
          </div>

          {selectedItem?.required_config_fields.map((field) => (
            <div key={field}>
              <label className="block text-xs font-semibold text-slate-700 mb-1 capitalize">
                {field.replace(/_/g, " ")}
              </label>
              <input
                type={field.includes("dsn") || field.includes("token") ? "password" : "text"}
                value={formValues[field] || ""}
                onChange={(e) => setFormValues({ ...formValues, [field]: e.target.value })}
                placeholder={`Enter ${field}`}
                className="sentinel-input"
              />
            </div>
          ))}

          {selectedItem?.provider_key === "aws_ec2" && (
            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">
                Optional Cross-Account IAM Role ARN
              </label>
              <input
                type="text"
                value={formValues["role_arn"] || ""}
                onChange={(e) => setFormValues({ ...formValues, role_arn: e.target.value })}
                placeholder="arn:aws:iam::123456789012:role/SentinelReadOnly"
                className="sentinel-input"
              />
            </div>
          )}

          {statusMsg && (
            <div className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-800">
              {statusMsg}
            </div>
          )}

          <button type="submit" disabled={submitting} className="sentinel-btn-primary w-full">
            {submitting ? "Testing Connection..." : "Save & Test Real Connection"}
          </button>
        </form>
      )}
    </div>
  );
}
