"""Unit tests for OpenTelemetry distributed tracing."""
import shutil
from pathlib import Path
from app.agent.graph import SentinelAgent
from app.agent.state import AgentState
from app.observability import tracer


def test_opentelemetry_custom_spans():
    with tracer.start_span("test.operation", {"user.id": "test_dev", "batch_size": 10}) as span:
        assert span is not None

    spans = tracer.get_waterfall_traces()
    matching = [s for s in spans if s["name"] == "test.operation"]
    assert len(matching) > 0
    s = matching[-1]
    assert s["status"] == "OK"
    assert s["attributes"].get("user.id") == "test_dev"
    assert s["duration_ms"] >= 0.0


def test_opentelemetry_semantic_spans():
    tracer.record_llm_span(
        model="qwen2.5-coder:7b",
        prompt_tokens=50,
        eval_tokens=100,
        eval_duration_ms=1200.0,
        temperature=0.0,
        cwe_id="CWE-89",
        prompt_eval_duration_ms=120.0,
        tokens_per_sec=83.3,
        source="live_slm",
    )
    tracer.record_tool_span(
        tool_name="get_symbol_callers",
        args={"file": "test.py"},
        result={"callers": ["main"]}
    )
    tracer.record_rag_span(
        cwe_id="CWE-89",
        query="sqlite cursor",
        results_count=2,
        top_relevance=0.88
    )

    spans = tracer.get_waterfall_traces()
    names = [s["name"] for s in spans]
    assert "sentinel.llm.inference" in names
    assert "sentinel.tool.get_symbol_callers" in names
    assert "sentinel.rag.retrieval" in names


def test_end_to_end_audit_emits_linked_waterfall(tmp_path):
    src_dir = Path("eval/scenarios/py_sql_injection")
    for f in src_dir.glob("*.py"):
        shutil.copy(f, tmp_path / f.name)

    agent = SentinelAgent(force_mode="deterministic")
    with tracer.start_span("sentinel.test_audit") as root:
        trace_id = format(root.get_span_context().trace_id, "032x")
        agent.graph.invoke(AgentState(repository_path=str(tmp_path)))

    waterfall = tracer.get_waterfall_traces(trace_id=trace_id)
    span_names = {s["name"] for s in waterfall}
    assert "sentinel.test_audit" in span_names
    assert "sentinel.node.scan_and_index" in span_names
    assert "sentinel.node.plan_and_patch" in span_names
    assert "sentinel.rag.retrieval" in span_names
    assert "sentinel.llm.inference" in span_names
    assert "sentinel.node.verify_in_sandbox" in span_names
    assert "sentinel.sandbox.execution" in span_names
    assert "sentinel.security_gate" in span_names

    stats = tracer.get_trace_stats(trace_id=trace_id)
    assert stats["llm_calls"] >= 1
    assert stats["rag_queries"] >= 1
    assert stats["sandbox_runs"] >= 1
    assert stats["sandbox_time_ms"] > 0.0
