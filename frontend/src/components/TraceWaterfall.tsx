import React from 'react';
import { Activity, RefreshCw, Cpu, Database, Wrench, ShieldCheck, Clock } from 'lucide-react';
import type { TraceSpan, TraceStats } from '../types/audit';

interface TraceWaterfallProps {
  traceId: string | null;
  spans: TraceSpan[];
  stats: TraceStats | null;
  onRefresh: () => void;
}

export const TraceWaterfall: React.FC<TraceWaterfallProps> = ({
  traceId,
  spans,
  stats,
  onRefresh,
}) => {
  const minStart = spans.length > 0 ? Math.min(...spans.map((s) => s.start_time)) : 0;
  const maxEnd = spans.length > 0 ? Math.max(...spans.map((s) => s.end_time)) : 1;
  const totalWindow = Math.max(maxEnd - minStart, 0.001);

  const getSpanColor = (name: string, status: string) => {
    if (status === 'ERROR') return 'bg-rose-500';
    if (name.includes('llm')) return 'bg-cyan-400';
    if (name.includes('rag')) return 'bg-indigo-400';
    if (name.includes('tool')) return 'bg-amber-400';
    if (name.includes('sandbox')) return 'bg-emerald-400';
    if (name.includes('security_gate')) return 'bg-teal-400';
    return 'bg-slate-400';
  };

  return (
    <div className="flex flex-col h-full bg-slate-950 font-mono text-xs overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-2.5 bg-slate-900 border-b border-slate-800">
        <div className="flex items-center gap-2 text-slate-300">
          <Activity className="w-4 h-4 text-cyan-400" />
          <span className="font-semibold text-xs tracking-wide">OpenTelemetry LLM Trace Waterfall</span>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="flex items-center gap-1.5 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition text-[11px]"
        >
          <RefreshCw className="w-3 h-3" />
          Refresh
        </button>
      </div>

      {/* GenAI Telemetry Summary Cards */}
      <div className="grid grid-cols-3 gap-2 p-3 border-b border-slate-800/80 bg-slate-900/40">
        <div className="bg-slate-900 border border-slate-800 rounded p-2">
          <div className="text-[10px] text-slate-500 flex items-center gap-1">
            <Cpu className="w-3 h-3 text-cyan-400" /> Tokens (In / Out)
          </div>
          <div className="text-slate-200 font-semibold mt-0.5">
            {stats ? `${stats.total_input_tokens} / ${stats.total_output_tokens}` : '0 / 0'}
          </div>
          <div className="text-[10px] text-cyan-400 mt-0.5">
            {stats && stats.mean_tokens_per_sec > 0 ? `${stats.mean_tokens_per_sec} tok/s` : 'Local GPU / Determ.'}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded p-2">
          <div className="text-[10px] text-slate-500 flex items-center gap-1">
            <Database className="w-3 h-3 text-indigo-400" /> RAG / Tool Calls
          </div>
          <div className="text-slate-200 font-semibold mt-0.5">
            {stats ? `${stats.rag_queries} RAG · ${stats.tool_calls} Tools` : '0 RAG · 0 Tools'}
          </div>
          <div className="text-[10px] text-indigo-400 mt-0.5">
            {stats ? `${stats.llm_calls} LLM call(s)` : '0 LLM calls'}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded p-2">
          <div className="text-[10px] text-slate-500 flex items-center gap-1">
            <Clock className="w-3 h-3 text-emerald-400" /> Sandbox Time
          </div>
          <div className="text-slate-200 font-semibold mt-0.5">
            {stats ? `${stats.sandbox_time_ms.toFixed(0)} ms` : '0 ms'}
          </div>
          <div className="text-[10px] text-emerald-400 mt-0.5">
            {stats ? `${stats.sandbox_runs} run(s)` : '0 runs'}
          </div>
        </div>
      </div>

      {/* Trace ID Sub-header */}
      {traceId && (
        <div className="px-4 py-1.5 bg-slate-900/60 border-b border-slate-800/60 text-[10px] text-slate-400 flex items-center justify-between">
          <span>Trace ID: <span className="text-cyan-300">{traceId.slice(0, 16)}...</span></span>
          <span>{spans.length} spans captured</span>
        </div>
      )}

      {/* Span Waterfall Timeline */}
      <div className="flex-1 overflow-y-auto p-3 space-y-2 select-text">
        {spans.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-slate-600 text-center py-10">
            <ShieldCheck className="w-6 h-6 mb-2 opacity-50" />
            <p>No OpenTelemetry spans loaded yet.</p>
            <p className="text-[11px] mt-1 text-slate-700">
              Start an audit or click Refresh to inspect /api/telemetry/traces.
            </p>
          </div>
        ) : (
          spans.map((span) => {
            const leftPct = ((span.start_time - minStart) / totalWindow) * 100;
            const widthPct = Math.max(((span.end_time - span.start_time) / totalWindow) * 100, 2);
            const barColor = getSpanColor(span.name, span.status);
            const cwe = span.attributes['security.cwe_id'] || span.attributes['rag.cwe_id'];
            const tokOut = span.attributes['gen_ai.usage.output_tokens'];
            const ragRel = span.attributes['rag.top_relevance'];
            const toolName = span.attributes['tool.name'];

            return (
              <div
                key={span.span_id}
                className="bg-slate-900/60 border border-slate-800/80 rounded p-2 hover:border-slate-700 transition"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <div className="flex items-center gap-1.5 truncate">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                        span.status === 'ERROR'
                          ? 'bg-rose-500/20 text-rose-400'
                          : 'bg-emerald-500/15 text-emerald-400'
                      }`}
                    >
                      {span.status}
                    </span>
                    <span className="text-slate-200 font-medium truncate">{span.name}</span>
                  </div>
                  <span className="text-cyan-300 text-[11px] shrink-0">
                    {span.duration_ms.toFixed(1)} ms
                  </span>
                </div>

                {/* Timeline Bar */}
                <div className="w-full h-1.5 bg-slate-800 rounded overflow-hidden relative mb-1.5">
                  <div
                    className={`h-full rounded ${barColor}`}
                    style={{
                      marginLeft: `${Math.min(leftPct, 98)}%`,
                      width: `${Math.min(widthPct, 100 - Math.min(leftPct, 98))}%`,
                    }}
                  />
                </div>

                {/* Key Attributes */}
                <div className="flex flex-wrap gap-2 text-[10px] text-slate-400">
                  {cwe !== undefined && <span className="text-amber-300">{String(cwe)}</span>}
                  {tokOut !== undefined && (
                    <span>
                      in:{String(span.attributes['gen_ai.usage.input_tokens'] ?? 0)} / out:{String(tokOut)} tok
                    </span>
                  )}
                  {ragRel !== undefined && (
                    <span className="text-indigo-300">relevance: {String(ragRel)}</span>
                  )}
                  {toolName !== undefined && (
                    <span className="text-amber-300 flex items-center gap-1">
                      <Wrench className="w-2.5 h-2.5" /> {String(toolName)}
                    </span>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
