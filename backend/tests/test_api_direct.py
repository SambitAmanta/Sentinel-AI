"""Direct functional tests for FastAPI route handlers (socket-free)."""
import asyncio
import shutil
from pathlib import Path
from app.agent.graph import SentinelAgent
from app.agent.state import AgentState
from app.main import get_audit_status, health_check, run_agent_session, sessions


def test_health_check_direct():
    res = health_check()
    assert res["status"] == "healthy"
    assert "SentinelAI" in res["app"]


def test_status_endpoint_direct():
    sessions["mock-session-123"] = {
        "status": "COMPLETED",
        "state": AgentState(repository_path="eval/scenarios/py_sql_injection"),
    }

    res = get_audit_status("mock-session-123")
    assert res["session_id"] == "mock-session-123"
    assert res["status"] == "COMPLETED"


def test_run_agent_session_updates_state_and_completed_event(tmp_path):
    src_dir = Path("eval/scenarios/py_sql_injection")
    for f in src_dir.glob("*.py"):
        shutil.copy(f, tmp_path / f.name)

    sid = "test-sse-state-sync"
    queue: asyncio.Queue = asyncio.Queue()
    agent = SentinelAgent(force_mode="deterministic")
    state = AgentState(repository_path=str(tmp_path))
    sessions[sid] = {"state": state, "agent": agent, "queue": queue, "status": "QUEUED", "result": None}

    run_agent_session(sid, agent, state, queue)

    assert sessions[sid]["status"] == "COMPLETED"
    status_res = get_audit_status(sid)
    assert len(status_res["findings"]) >= 1
    assert len(status_res["diffs"]) >= 1
    sessions.pop(sid, None)
