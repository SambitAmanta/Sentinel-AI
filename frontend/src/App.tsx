import React, { useState } from 'react';
import { Header } from './components/Header';
import { VulnerabilityList } from './components/VulnerabilityList';
import { DiffViewer } from './components/DiffViewer';
import { ReasoningStream } from './components/ReasoningStream';
import { TraceWaterfall } from './components/TraceWaterfall';
import { useAuditStream } from './hooks/useAuditStream';
import type { AgentMode } from './types/audit';

export const App: React.FC = () => {
  const [repoPath, setRepoPath] = useState('eval/scenarios/py_sql_injection');
  const [agentMode, setAgentMode] = useState<AgentMode>('graph');
  const [enableRag, setEnableRag] = useState(true);
  const [rightTab, setRightTab] = useState<'stream' | 'traces'>('stream');

  const {
    status,
    logs,
    findings,
    selectedFinding,
    setSelectedFinding,
    traceId,
    traceSpans,
    traceStats,
    fetchTraces,
    startAudit,
  } = useAuditStream();

  const handleStart = () => {
    startAudit(repoPath, { agentMode, enableRag });
  };

  return (
    <div className="flex flex-col h-screen w-screen bg-slate-950 text-slate-100 overflow-hidden select-none">
      {/* Top Application Bar */}
      <Header
        repoPath={repoPath}
        setRepoPath={setRepoPath}
        agentMode={agentMode}
        setAgentMode={setAgentMode}
        enableRag={enableRag}
        setEnableRag={setEnableRag}
        status={status}
        onStartAudit={handleStart}
      />

      {/* Main Studio Body: 3-Column Layout */}
      <main className="flex-1 grid grid-cols-12 overflow-hidden">
        {/* Left: Security Triage & Actionable Findings (3 of 12 columns) */}
        <section className="col-span-12 md:col-span-3 h-full overflow-hidden">
          <VulnerabilityList
            findings={findings}
            selectedFinding={selectedFinding}
            onSelectFinding={setSelectedFinding}
          />
        </section>

        {/* Center: Monaco Side-by-Side Diff Editor (5 of 12 columns) */}
        <section className="col-span-12 md:col-span-5 h-full overflow-hidden">
          <DiffViewer finding={selectedFinding} />
        </section>

        {/* Right: Live Agent Reasoning & OpenTelemetry Trace Waterfall (4 of 12 columns) */}
        <section className="col-span-12 md:col-span-4 h-full overflow-hidden border-l border-slate-800 flex flex-col">
          <div className="flex bg-slate-900 border-b border-slate-800 px-2 pt-2 gap-1">
            <button
              type="button"
              onClick={() => setRightTab('stream')}
              className={`px-3 py-1.5 text-xs font-mono rounded-t border-t border-x transition ${
                rightTab === 'stream'
                  ? 'bg-slate-950 text-cyan-300 border-slate-800 font-semibold'
                  : 'bg-transparent text-slate-400 border-transparent hover:text-slate-200'
              }`}
            >
              Reasoning Stream
            </button>
            <button
              type="button"
              onClick={() => {
                setRightTab('traces');
                void fetchTraces(traceId);
              }}
              className={`px-3 py-1.5 text-xs font-mono rounded-t border-t border-x transition flex items-center gap-1.5 ${
                rightTab === 'traces'
                  ? 'bg-slate-950 text-cyan-300 border-slate-800 font-semibold'
                  : 'bg-transparent text-slate-400 border-transparent hover:text-slate-200'
              }`}
            >
              OTel Traces
              {traceSpans.length > 0 && (
                <span className="px-1.5 py-0.2 rounded-full bg-cyan-500/20 text-cyan-300 text-[10px]">
                  {traceSpans.length}
                </span>
              )}
            </button>
          </div>

          <div className="flex-1 overflow-hidden">
            {rightTab === 'stream' ? (
              <ReasoningStream logs={logs} status={status} />
            ) : (
              <TraceWaterfall
                traceId={traceId}
                spans={traceSpans}
                stats={traceStats}
                onRefresh={() => void fetchTraces(traceId)}
              />
            )}
          </div>
        </section>
      </main>
    </div>
  );
};

export default App;
