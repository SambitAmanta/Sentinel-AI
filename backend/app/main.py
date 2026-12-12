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
from app.config import settings
from app.observability import telemetry, tracer
from app.rag.vector_store import CWEVectorStore
from app.mcp.server import server as mcp_server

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
    resolved_path = Path(repo_path).resolve()

    if not resolved_path.exists():
        raise HTTPException(status_code=400, detail=f"Target path does not exist: {repo_path}")

    session_id = str(uuid.uuid4())
    event_queue = asyncio.Queue()
    agent = SentinelAgent()
    state = AgentState(repository_path=str(resolved_path))

    sessions[session_id] = {
        "state": state,
        "agent": agent,
        "queue": event_queue,
        "status": "QUEUED",
        "result": None,
    }

    # Run agent loop in background task
    background_tasks.add_task(run_agent_session, session_id, agent, state, event_queue)

    return {"session_id": session_id, "repository_path": str(resolved_path), "status": "STARTED"}

def run_agent_session(session_id: str, agent: SentinelAgent, state: AgentState, queue: asyncio.Queue):
    sessions[session_id]["status"] = "RUNNING"
    queue.put_nowait({"type": "status_change", "status": "RUNNING", "message": "Agent loop initialized."})
    audit_start = time.time()

    try:
        accumulated_logs_len = 0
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
        sessions[session_id]["state"] = state
        sessions[session_id]["result"] = state
        sessions[session_id]["status"] = "COMPLETED"

        # Record run telemetry with actual execution metrics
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
            sandbox_time_ms=0.0,
            status="COMPLETED",
        )

        # Send completion event with findings and diffs
        findings_json = [f.model_dump() for f in state.findings]
        queue.put_nowait({
            "type": "completed",
            "status": "COMPLETED",
            "findings": findings_json,
            "diffs": state.applied_diffs,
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
def get_telemetry_traces():
    """Returns OpenTelemetry distributed trace waterfalls captured during agent executions."""
    return {
        "tracer": "sentinel.ai",
        "total_spans": len(tracer.get_waterfall_traces()),
        "spans": tracer.get_waterfall_traces()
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
