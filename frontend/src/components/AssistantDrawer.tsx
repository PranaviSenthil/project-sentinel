import { useState } from "react";
import { MessageSquareCode, Send, X } from "lucide-react";
import { apiFetch } from "@/lib/api";

export function AssistantDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [question, setQuestion] = useState("");
  const [messages, setMessages] = useState<Array<{ role: "user" | "assistant"; text: string; meta?: string }>>([
    {
      role: "assistant",
      text: "Ask me about active incidents, resource health, blocked recovery decisions, or connected integrations in your workspace.",
    },
  ]);
  const [loading, setLoading] = useState(false);

  if (!open) return null;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!question.trim() || loading) return;
    const q = question.trim();
    setQuestion("");
    setMessages((prev) => [...prev, { role: "user", text: q }]);
    setLoading(true);
    try {
      const res = await apiFetch<{ answer: string; mode: string; model?: string }>("/api/v1/assistant/query", {
        method: "POST",
        body: JSON.stringify({ question: q }),
      });
      setMessages((prev) => [
        ...prev,
        { role: "assistant", text: res.answer, meta: res.model ? `${res.mode} • ${res.model}` : res.mode },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { role: "assistant", text: err instanceof Error ? err.message : "Assistant unavailable." },
      ]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/20 backdrop-blur-[1px]">
      <div className="w-full max-w-md bg-white border-l border-slate-200 h-full flex flex-col shadow-xl">
        <div className="h-14 px-4 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
            <MessageSquareCode className="h-4 w-4 text-sky-600" />
            SENTINEL Operational Assistant
          </div>
          <button type="button" onClick={onClose} className="text-slate-700 hover:text-slate-900">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {messages.map((m, idx) => (
            <div
              key={idx}
              className={`rounded-xl p-3 text-xs leading-relaxed ${
                m.role === "user"
                  ? "bg-sky-600 text-white ml-8"
                  : "bg-slate-50 border border-slate-200 text-slate-800 mr-6"
              }`}
            >
              <div className="whitespace-pre-wrap">{m.text}</div>
              {m.meta && <div className="mt-1.5 text-[10px] font-mono text-slate-600">{m.meta}</div>}
            </div>
          ))}
        </div>

        <form onSubmit={submit} className="p-3 border-t border-slate-200 flex gap-2">
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Why is this service unhealthy?"
            className="sentinel-input"
          />
          <button type="submit" disabled={loading} className="sentinel-btn-primary px-3">
            <Send className="h-4 w-4" />
          </button>
        </form>
      </div>
    </div>
  );
}
