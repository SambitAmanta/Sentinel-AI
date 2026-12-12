import React from 'react';
import { ShieldCheck, Play, Cpu, CheckCircle2, AlertCircle, Loader2 } from 'lucide-react';
import type { AgentMode, AgentStateStatus } from '../types/audit';

interface HeaderProps {
  repoPath: string;
  setRepoPath: (path: string) => void;
  agentMode: AgentMode;
  setAgentMode: (mode: AgentMode) => void;
  enableRag: boolean;
  setEnableRag: (enabled: boolean) => void;
  status: AgentStateStatus;
  onStartAudit: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  repoPath,
  setRepoPath,
  agentMode,
  setAgentMode,
  enableRag,
  setEnableRag,
  status,
  onStartAudit,
}) => {
  const isRunning = ['STARTED', 'SCANNING', 'PLANNING', 'PATCHING', 'TESTING'].includes(status);

  const getStatusBadge = () => {
    switch (status) {
      case 'COMPLETED':
        return (
          <span className="flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
            <CheckCircle2 className="w-3.5 h-3.5" /> AUDIT RESOLVED
          </span>
        );
      case 'FAILED':
        return (
          <span className="flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-rose-500/10 text-rose-400 border border-rose-500/30">
            <AlertCircle className="w-3.5 h-3.5" /> FAILED
          </span>
        );
      case 'SCANNING':
      case 'PLANNING':
      case 'PATCHING':
      case 'TESTING':
        return (
          <span className="flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-amber-500/10 text-amber-400 border border-amber-500/30 animate-pulse">
            <Loader2 className="w-3.5 h-3.5 animate-spin" /> {status}...
          </span>
        );
      default:
        return (
          <span className="flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-slate-800 text-slate-400 border border-slate-700">
            IDLE
          </span>
        );
    }
  };

  return (
    <header className="bg-slate-900/90 border-b border-slate-800 backdrop-blur sticky top-0 z-30 px-6 py-3.5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        {/* Brand & Hardware Info */}
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-cyan-600 to-indigo-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
            <ShieldCheck className="w-6 h-6 text-white" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-bold text-white tracking-tight">SentinelAI</h1>
              <span className="text-xs px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-400 border border-indigo-500/20 font-mono">
                v0.1.0-local
              </span>
            </div>
            <p className="text-xs text-slate-400 flex items-center gap-1.5 mt-0.5">
              <Cpu className="w-3.5 h-3.5 text-cyan-400" />
              Engine: <span className="text-slate-300 font-medium">RTX 5050 8GB | Qwen2.5-Coder-7B | OTel + MCP + ChromaDB</span>
            </p>
          </div>
        </div>

        {/* Target Input & Action Controls */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Scenario Preset Selector (All 20 Scenarios) */}
          <div className="flex items-center bg-slate-950/80 border border-slate-800 rounded-lg px-2.5 py-1.5 text-sm focus-within:border-cyan-500/50 transition">
            <span className="text-xs text-slate-500 font-mono mr-1.5">Preset:</span>
            <select
              value={repoPath}
              onChange={(e) => setRepoPath(e.target.value)}
              disabled={isRunning}
              className="bg-transparent text-slate-200 text-xs font-mono focus:outline-none cursor-pointer pr-2 max-w-[230px]"
            >
              <optgroup label="Development Set (12 Scenarios)" className="bg-slate-900 text-slate-400">
                <option value="eval/scenarios/py_sql_injection" className="bg-slate-900 text-slate-200">
                  01. SQL Injection (CWE-89)
                </option>
                <option value="eval/scenarios/py_sql_multikey_regression" className="bg-slate-900 text-slate-200">
                  02. SQLi Pagination Contract (CWE-89)
                </option>
                <option value="eval/scenarios/py_command_injection" className="bg-slate-900 text-slate-200">
                  03. Command Injection Ping (CWE-78)
                </option>
                <option value="eval/scenarios/py_cmd_injection_multiturn" className="bg-slate-900 text-slate-200">
                  04. Command Injection Telemetry (CWE-78)
                </option>
                <option value="eval/scenarios/py_path_traversal" className="bg-slate-900 text-slate-200">
                  05. Path Traversal (CWE-22)
                </option>
                <option value="eval/scenarios/py_path_traversal_zip" className="bg-slate-900 text-slate-200">
                  06. Zip Slip Traversal (CWE-22)
                </option>
                <option value="eval/scenarios/py_insecure_deserialization" className="bg-slate-900 text-slate-200">
                  07. Insecure Pickle (CWE-502)
                </option>
                <option value="eval/scenarios/py_ssrf_webhook" className="bg-slate-900 text-slate-200">
                  08. SSRF Webhook (CWE-918)
                </option>
                <option value="eval/scenarios/py_weak_crypto_md5" className="bg-slate-900 text-slate-200">
                  09. Weak Crypto MD5 (CWE-327)
                </option>
                <option value="eval/scenarios/py_hardcoded_secrets" className="bg-slate-900 text-slate-200">
                  10. Hardcoded JWT Secret (CWE-798)
                </option>
                <option value="eval/scenarios/py_redos_email" className="bg-slate-900 text-slate-200">
                  11. ReDoS Email Regex (CWE-1333)
                </option>
                <option value="eval/scenarios/py_xss_template" className="bg-slate-900 text-slate-200">
                  12. XSS Stored Template (CWE-79)
                </option>
              </optgroup>
              <optgroup label="Withheld Eval Set (8 Scenarios)" className="bg-slate-900 text-slate-400">
                <option value="eval/scenarios/py_sql_customer_search" className="bg-slate-900 text-slate-200">
                  13. Customer Search SQLi (CWE-89)
                </option>
                <option value="eval/scenarios/py_cmd_tar_backup" className="bg-slate-900 text-slate-200">
                  14. Archive Backup CmdInj (CWE-78)
                </option>
                <option value="eval/scenarios/py_path_doc_download" className="bg-slate-900 text-slate-200">
                  15. Document Download Traversal (CWE-22)
                </option>
                <option value="eval/scenarios/py_insecure_deserialization_yaml" className="bg-slate-900 text-slate-200">
                  16. YAML Deserialization (CWE-502)
                </option>
                <option value="eval/scenarios/py_hardcoded_db_pass" className="bg-slate-900 text-slate-200">
                  17. Hardcoded DB Password (CWE-798)
                </option>
                <option value="eval/scenarios/py_weak_crypto_sha1" className="bg-slate-900 text-slate-200">
                  18. Weak Crypto SHA-1 (CWE-327)
                </option>
                <option value="eval/scenarios/py_ssrf_image_proxy" className="bg-slate-900 text-slate-200">
                  19. Image Proxy SSRF (CWE-918)
                </option>
                <option value="eval/scenarios/py_xss_error_banner" className="bg-slate-900 text-slate-200">
                  20. Reflected XSS Banner (CWE-79)
                </option>
              </optgroup>
            </select>
          </div>

          {/* Agent Architecture Mode */}
          <div className="flex items-center bg-slate-950/80 border border-slate-800 rounded-lg px-2 py-1 text-xs">
            <span className="text-slate-500 font-mono mr-1.5">Mode:</span>
            <select
              value={agentMode}
              onChange={(e) => setAgentMode(e.target.value as AgentMode)}
              disabled={isRunning}
              className="bg-transparent text-cyan-300 font-mono focus:outline-none cursor-pointer"
            >
              <option value="graph" className="bg-slate-900">LangGraph Loop</option>
              <option value="tool_calling" className="bg-slate-900">Tool-Calling Agent</option>
            </select>
          </div>

          {/* Vector RAG Toggle */}
          <button
            type="button"
            disabled={isRunning}
            onClick={() => setEnableRag(!enableRag)}
            className={`px-2.5 py-1.5 rounded-lg text-xs font-mono border transition ${
              enableRag
                ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40'
                : 'bg-slate-950 text-slate-500 border-slate-800'
            }`}
            title="Toggle ChromaDB CWE Vector RAG grounding"
          >
            RAG: {enableRag ? 'ON' : 'OFF'}
          </button>

          {getStatusBadge()}

          <button
            onClick={onStartAudit}
            disabled={isRunning}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium text-xs tracking-wide transition shadow-lg ${
              isRunning
                ? 'bg-slate-800 text-slate-500 cursor-not-allowed border border-slate-700'
                : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold shadow-cyan-500/25 hover:shadow-cyan-500/40 active:scale-95'
            }`}
          >
            {isRunning ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                Auditing...
              </>
            ) : (
              <>
                <Play className="w-4 h-4 fill-current" />
                Start Autonomous Audit
              </>
            )}
          </button>
        </div>
      </div>
    </header>
  );
};
