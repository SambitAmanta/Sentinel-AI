"""Unit tests for SentinelAI Model Context Protocol (MCP) Server."""
import pytest
from app.mcp.server import server

@pytest.mark.asyncio
async def test_mcp_server_lists_tools():
    tools = await server.list_tools()
    tool_names = [t.name for t in tools]
    assert "scan_repository" in tool_names
    assert "get_symbol_callers" in tool_names
    assert "retrieve_cwe_mitigation" in tool_names
    assert "apply_code_patch" in tool_names
    assert "rollback_patch" in tool_names
    assert "run_sandbox_tests" in tool_names

@pytest.mark.asyncio
async def test_mcp_retrieve_cwe_tool():
    res = await server.call_tool("retrieve_cwe_mitigation", {"cwe_id": "CWE-89", "query": "sql injection parameter"})
    assert not res.is_error
    data = res.structured_content.get("result", {})
    assert data["results_count"] > 0
    assert data["cwe_id"] == "CWE-89"

@pytest.mark.asyncio
async def test_mcp_scan_repository_tool():
    res = await server.call_tool("scan_repository", {"repo_path": "eval/scenarios/py_sql_injection"})
    assert not res.is_error
    data = res.structured_content.get("result", {})
    assert data["total_findings"] >= 1
    assert data["findings"][0]["cwe_id"] == "CWE-89"

@pytest.mark.asyncio
async def test_mcp_get_symbol_callers_nested_repo(tmp_path):
    sub = tmp_path / "pkg"
    sub.mkdir()
    db_file = sub / "db.py"
    db_file.write_text("def fetch_user(uid):\n    return uid\n", encoding="utf-8")
    api_file = tmp_path / "handler.py"
    api_file.write_text("from pkg.db import fetch_user\ndef handle_req():\n    return fetch_user('1')\n", encoding="utf-8")

    res = await server.call_tool(
        "get_symbol_callers",
        {"file_path": str(db_file), "line_number": 2, "repo_path": str(tmp_path)},
    )
    assert not res.is_error
    data = res.structured_content.get("result", {})
    assert data["enclosing_symbol"] == "fetch_user"
    assert data["enclosing_kind"] == "function"
    assert "handle_req" in data["callers"]
