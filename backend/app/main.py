"""FastAPI application providing REST endpoints and SSE real-time streaming for SentinelAI."""
import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Dict
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from sse_starlette.sse import EventSourceResponse

from app.agent.graph import SentinelAgent
from app.agent.state import AgentState
from app.agent.tool_calling_agent import ToolCallingAgent
from app.config import settings
from app.observability import telemetry, tracer
from app.rag.vector_store import CWEVectorStore
from app.mcp.server import server as mcp_server
from app.scanners.bandit_runner import BanditScanner
from app.scanners.schemas import FindingStatus

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.VERSION,
    description="Autonomous Codebase Security Audit & Refactoring Agent API",
)

# Enable CORS for Next.js frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory session store
# session_id -> {"state": AgentState, "agent": SentinelAgent, "queue": asyncio.Queue}
sessions: Dict[str, Dict] = {}

class AuditStreamHandler:
    def __init__(self, session_id: str, queue: asyncio.Queue):
        self.session_id = session_id
        self.queue = queue

    def log_callback(self, message: str, event_type: str = "log", payload: dict = None):
        data = {
            "session_id": self.session_id,
            "type": event_type,
            "message": message,
            "payload": payload or {},
        }
        self.queue.put_nowait(data)

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "app": settings.APP_NAME,
        "version": settings.VERSION,
        "ollama_model": settings.OLLAMA_MODEL,
        "ollama_url": settings.OLLAMA_BASE_URL,
    }

@app.post("/api/audit/start")
async def start_audit(payload: dict, background_tasks: BackgroundTasks):
    repo_path = payload.get("repository_path", "eval/scenarios/py_sql_injection")
    agent_mode = payload.get("agent_mode", "graph")
    enable_rag = bool(payload.get("enable_rag", True))
    resolved_path = Path(repo_path).resolve()

    if not resolved_path.exists():
        raise HTTPException(status_code=400, detail=f"Target path does not exist: {repo_path}")

    session_id = str(uuid.uuid4())
    event_queue = asyncio.Queue()
    agent = SentinelAgent(enable_rag=enable_rag)
    state = AgentState(repository_path=str(resolved_path))

    sessions[session_id] = {
        "state": state,
        "agent": agent,
        "queue": event_queue,
        "status": "QUEUED",
        "result": None,
        "agent_mode": agent_mode,
        "enable_rag": enable_rag,
    }

    # Run agent loop in background task
    background_tasks.add_task(run_agent_session, session_id, agent, state, event_queue, agent_mode)

    return {
        "session_id": session_id,
        "repository_path": str(resolved_path),
        "agent_mode": agent_mode,
        "enable_rag": enable_rag,
        "status": "STARTED",
    }

def run_agent_session(
    session_id: str,
    agent: SentinelAgent,
    state: AgentState,
    queue: asyncio.Queue,
    agent_mode: str = "graph",
):
    sessions[session_id]["status"] = "RUNNING"
    queue.put_nowait({"type": "status_change", "status": "RUNNING", "message": f"Agent loop initialized ({agent_mode} mode)."})
    audit_start = time.time()

    try:
        accumulated_logs_len = 0
        trace_id: str | None = None
        with tracer.start_span(
            "sentinel.audit",
            {"audit.session_id": session_id, "repo.name": Path(state.repository_path).name, "agent.mode": agent_mode},
        ) as root_span:
            trace_id = format(root_span.get_span_context().trace_id, "032x")
            if agent_mode == "tool_calling":
                queue.put_nowait({"type": "log", "message": "🔍 Scanning codebase for ToolCallingAgent..."})
                scanner = BanditScanner()
                report = scanner.scan_directory(state.repository_path)
                state.findings = report.findings
                queue.put_nowait({"type": "log", "message": f"🛡️ Detected {len(state.findings)} finding(s). Starting autonomous tool-calling loop..."})

                tc_agent = ToolCallingAgent()
                for f in state.findings:
                    queue.put_nowait({"type": "status_change", "status": "PLANNING"})
                    res = tc_agent.run_autonomous_audit(
                        repo_path=state.repository_path,
                        finding_message=f.message,
                        cwe_id=f.cwe_id or "CWE-UNKNOWN",
                        file_path=f.file_path,
                        line_number=f.line_start,
                        code_snippet=f.code_snippet,
                    )
                    f.iterations_taken = res.get("turns", 1)
                    for tc in res.get("tool_calls", []):
                        t_name = tc.get("tool", "unknown")
                        t_res = tc.get("result", {})
                        queue.put_nowait({"type": "log", "message": f"🔧 Tool [{t_name}] executed (turn {tc.get('turn', 1)})"})
                        if t_name == "apply_code_patch" and t_res.get("success") and t_res.get("diff"):
                            f.suggested_fix_diff = t_res["diff"]
                            state.applied_diffs.append(t_res["diff"])
                    f.status = FindingStatus.RESOLVED if res.get("status") == "RESOLVED" else FindingStatus.FAILED
                state.status = "COMPLETED"
            else:
                for output in agent.graph.stream(state):
                    for _node_name, node_state in output.items():
                        if isinstance(node_state, dict):
                            # Sync LangGraph partial node deltas back onto the tracked session AgentState
                            for key, val in node_state.items():
                                if hasattr(state, key):
                                    setattr(state, key, val)

                            new_logs = node_state.get("logs", [])
                            if len(new_logs) > accumulated_logs_len:
                                for log_msg in new_logs[accumulated_logs_len:]:
                                    queue.put_nowait({"type": "log", "message": log_msg})
                                accumulated_logs_len = len(new_logs)

                            node_status = node_state.get("status")
                            if node_status:
                                queue.put_nowait({"type": "status_change", "status": node_status})

        total_duration_ms = round((time.time() - audit_start) * 1000, 2)
        trace_stats = tracer.get_trace_stats(trace_id=trace_id)
        sessions[session_id]["state"] = state
        sessions[session_id]["result"] = state
        sessions[session_id]["status"] = "COMPLETED"
        sessions[session_id]["trace_id"] = trace_id

        # Record run telemetry with actual execution and OpenTelemetry GenAI metrics
        resolved_count = sum(1 for f in state.findings if f.status.value == "RESOLVED")
        total_iters = sum(max(1, f.iterations_taken) for f in state.findings) if state.findings else 1
        telemetry.record_run(
            audit_id=session_id,
            target_repo=state.repository_path,
            duration_ms=total_duration_ms,
            files_scanned=len({f.file_path for f in state.findings}) or 1,
            detected=len(state.findings),
            resolved=resolved_count,
            iterations=total_iters,
            sandbox_time_ms=trace_stats["sandbox_time_ms"],
            status="COMPLETED",
            input_tokens=trace_stats["total_input_tokens"],
            output_tokens=trace_stats["total_output_tokens"],
            tokens_per_sec=trace_stats["mean_tokens_per_sec"],
            trace_id=trace_id,
        )

        # Send completion event with findings, diffs, and trace metadata
        findings_json = [f.model_dump() for f in state.findings]
        queue.put_nowait({
            "type": "completed",
            "status": "COMPLETED",
            "findings": findings_json,
            "diffs": state.applied_diffs,
            "trace_id": trace_id,
            "trace_stats": trace_stats,
        })

    except Exception as e:
        sessions[session_id]["status"] = "FAILED"
        queue.put_nowait({"type": "error", "message": f"Execution error: {str(e)}"})

@app.get("/api/audit/stream/{session_id}")
async def stream_audit(session_id: str):
    if session_id not in sessions:
        raise HTTPException(status_code=404, detail="Session not found")

    queue = sessions[session_id]["queue"]

    async def event_generator():
        while True:
            try:
                event_data = await asyncio.wait_for(queue.get(), timeout=20.0)
                yield {
                    "event": event_data.get("type", "message"),
                    "data": json.dumps(event_data),
                }
                if event_data.get("type") in ("completed", "error"):
                    break
            except asyncio.TimeoutError:
                # Keep-alive heartbeat
                yield {"event": "ping", "data": json.dumps({"type": "ping"})}

    return EventSourceResponse(event_generator())

@app.get("/api/telemetry/metrics")
def get_telemetry_metrics():
    return telemetry.get_summary()

@app.get("/api/telemetry/traces")
def get_telemetry_traces(trace_id: str | None = None):
    """Returns OpenTelemetry distributed trace waterfalls captured during agent executions."""
    spans = tracer.get_waterfall_traces(trace_id=trace_id)
    return {
        "tracer": "sentinel.ai",
        "trace_id": trace_id,
        "total_spans": len(spans),
        "stats": tracer.get_trace_stats(trace_id=trace_id),
        "spans": spans,
    }

@app.post("/api/rag/query")
def query_cwe_rag(payload: dict):
    """Semantic vector search over CWE mitigation guidelines using local ChromaDB."""
    query = payload.get("query", "")
    cwe_id = payload.get("cwe_id")
    top_k = payload.get("top_k", 2)
    store = CWEVectorStore()
    results = store.query_guidance(query=query, cwe_id=cwe_id, n_results=top_k)
    return {
        "query": query,
        "cwe_id": cwe_id,
        "results_count": len(results),
        "results": results,
        "formatted_prompt": store.format_guidance_for_prompt(results)
    }

@app.post("/api/mcp/tool")
async def invoke_mcp_tool(payload: dict):
    """Executes a tool on the SentinelAI MCP server directly via HTTP."""
    tool_name = payload.get("tool_name")
    arguments = payload.get("arguments", {})
    if not tool_name:
        raise HTTPException(status_code=400, detail="Missing tool_name parameter")
    try:
        res = await mcp_server.call_tool(tool_name, arguments)
        return {
            "tool": tool_name,
            "result": res.structured_content or (res.content[0].text if res.content else None),
            "is_error": res.is_error
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"MCP tool execution failed: {str(e)}")

@app.get("/api/audit/status/{session_id}")
def get_audit_status(session_id: str):
    if session_id not in sessions:
        raise HTTPException(status_code=404, detail="Session not found")

    session = sessions[session_id]
    state = session.get("state")
    
    findings = []
    diffs = []
    if isinstance(state, dict):
        findings = [f.model_dump() if hasattr(f, "model_dump") else f for f in state.get("findings", [])]
        diffs = state.get("applied_diffs", [])
    elif isinstance(state, AgentState):
        findings = [f.model_dump() for f in state.findings]
        diffs = state.applied_diffs

    return {
        "session_id": session_id,
        "status": session.get("status"),
        "findings": findings,
        "diffs": diffs,
    }
