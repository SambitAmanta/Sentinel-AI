"""OpenTelemetry Tracing and Local Telemetry Observability for SentinelAI.

Provides:
1. OpenTelemetry-compliant distributed tracing (spans, waterfalls, GenAI token metrics, tool & RAG spans).
2. Optional OTLP gRPC export when OTEL_EXPORTER_OTLP_ENDPOINT is configured.
3. In-memory and file-backed audit telemetry tracker for summary metrics.
"""
import contextlib
import json
import logging
import os
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Dict, Any, Optional

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider, ReadableSpan
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import Status, StatusCode

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 1. OpenTelemetry In-Memory & File-Backed Waterfall Exporter
# ---------------------------------------------------------------------------
class InMemoryWaterfallExporter(SpanExporter):
    """Captures OpenTelemetry spans in-memory and persists recent waterfalls to disk."""

    def __init__(self, max_spans: int = 500, persist_path: Optional[Path] = None):
        self._spans: List[Dict[str, Any]] = []
        self._max_spans = max_spans
        self.persist_path = persist_path or (
            Path(__file__).resolve().parent.parent / "telemetry_traces.json"
        )
        self._load_existing()

    def _load_existing(self):
        if self.persist_path.exists():
            try:
                data = json.loads(self.persist_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    self._spans = data[-self._max_spans:]
            except Exception:
                pass

    def _persist(self):
        try:
            self.persist_path.write_text(
                json.dumps(self._spans[-self._max_spans:], indent=2),
                encoding="utf-8",
            )
        except Exception:
            pass

    def export(self, spans: List[ReadableSpan]) -> SpanExportResult:
        for span in spans:
            duration_ms = (
                (span.end_time - span.start_time) / 1e6
                if span.end_time and span.start_time
                else 0.0
            )
            span_dict = {
                "name": span.name,
                "trace_id": format(span.context.trace_id, "032x"),
                "span_id": format(span.context.span_id, "016x"),
                "parent_span_id": format(span.parent.span_id, "016x") if span.parent else None,
                "start_time": span.start_time / 1e9 if span.start_time else time.time(),
                "end_time": span.end_time / 1e9 if span.end_time else time.time(),
                "duration_ms": round(duration_ms, 2),
                "status": span.status.status_code.name,
                "attributes": dict(span.attributes or {}),
            }
            self._spans.append(span_dict)
            if len(self._spans) > self._max_spans:
                self._spans.pop(0)
        self._persist()
        return SpanExportResult.SUCCESS

    def shutdown(self):
        self._spans.clear()

    def get_spans(self, trace_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if trace_id:
            return [s for s in self._spans if s.get("trace_id") == trace_id]
        return list(self._spans)


# ---------------------------------------------------------------------------
# 2. SentinelAI OpenTelemetry Tracer
# ---------------------------------------------------------------------------
class SentinelTracer:
    """Manages OpenTelemetry tracing for agent nodes, LLM calls, RAG, tools, and sandboxes."""

    def __init__(self, persist_path: Optional[Path] = None):
        self.exporter = InMemoryWaterfallExporter(persist_path=persist_path)
        resource = Resource.create({"service.name": "sentinel-ai", "service.version": "0.1.0"})
        self.provider = TracerProvider(resource=resource)
        self.provider.add_span_processor(SimpleSpanProcessor(self.exporter))

        # Optional OTLP gRPC export for Jaeger / Phoenix / Grafana Tempo
        otlp_endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        if otlp_endpoint:
            try:
                from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter

                self.provider.add_span_processor(
                    SimpleSpanProcessor(OTLPSpanExporter(endpoint=otlp_endpoint))
                )
            except Exception as e:
                logger.warning(f"Failed to configure OTLP exporter ({otlp_endpoint}): {e}")

        trace.set_tracer_provider(self.provider)
        self.tracer = trace.get_tracer("sentinel.ai", "1.0.0")

    @contextlib.contextmanager
    def start_span(self, name: str, attributes: Optional[Dict[str, Any]] = None):
        """Context manager creating an OpenTelemetry span with auto duration and error capture."""
        with self.tracer.start_as_current_span(name) as span:
            if attributes:
                for k, v in attributes.items():
                    if v is None:
                        continue
                    if isinstance(v, (str, int, float, bool)):
                        span.set_attribute(k, v)
                    else:
                        span.set_attribute(k, json.dumps(v))
            try:
                yield span
                span.set_status(Status(StatusCode.OK))
            except Exception as e:
                span.set_status(Status(StatusCode.ERROR, description=str(e)))
                span.record_exception(e)
                raise

    def record_llm_span(
        self,
        model: str,
        prompt_tokens: int,
        eval_tokens: int,
        eval_duration_ms: float,
        temperature: float = 0.0,
        cwe_id: Optional[str] = None,
        prompt_eval_duration_ms: float = 0.0,
        tokens_per_sec: float = 0.0,
        source: str = "ollama",
    ):
        """Records an isolated LLM inference span with OpenTelemetry GenAI semantic conventions."""
        with self.tracer.start_as_current_span("sentinel.llm.inference") as span:
            span.set_attribute("gen_ai.system", "ollama" if source == "live_slm" else source)
            span.set_attribute("gen_ai.request.model", model)
            span.set_attribute("gen_ai.request.temperature", temperature)
            span.set_attribute("gen_ai.usage.input_tokens", int(prompt_tokens))
            span.set_attribute("gen_ai.usage.output_tokens", int(eval_tokens))
            span.set_attribute("sentinel.duration_ms", round(eval_duration_ms, 2))
            span.set_attribute("sentinel.prompt_eval_duration_ms", round(prompt_eval_duration_ms, 2))
            span.set_attribute("sentinel.tokens_per_sec", round(tokens_per_sec, 2))
            span.set_attribute("sentinel.patch_source", source)
            if cwe_id:
                span.set_attribute("security.cwe_id", cwe_id)
            span.set_status(Status(StatusCode.OK))

    def record_tool_span(self, tool_name: str, args: Dict[str, Any], result: Dict[str, Any]):
        """Records a model tool calling span."""
        with self.tracer.start_as_current_span(f"sentinel.tool.{tool_name}") as span:
            span.set_attribute("tool.name", tool_name)
            span.set_attribute("tool.arguments", json.dumps(args)[:500])
            span.set_attribute("tool.result_summary", json.dumps(result)[:500])
            is_err = result.get("error") is not None or result.get("success") is False
            span.set_status(Status(StatusCode.ERROR if is_err else StatusCode.OK))

    def record_rag_span(self, cwe_id: str, query: str, results_count: int, top_relevance: float):
        """Records a Vector RAG retrieval span."""
        with self.tracer.start_as_current_span("sentinel.rag.retrieval") as span:
            span.set_attribute("rag.cwe_id", cwe_id)
            span.set_attribute("rag.query", query[:200])
            span.set_attribute("rag.results_count", results_count)
            span.set_attribute("rag.top_relevance", round(top_relevance, 4))
            span.set_status(Status(StatusCode.OK))

    def record_sandbox_span(
        self,
        repo_path: str,
        passed: bool,
        duration_ms: float,
        returncode: int = 0,
        timed_out: bool = False,
    ):
        """Records a sandbox test execution span."""
        with self.tracer.start_as_current_span("sentinel.sandbox.execution") as span:
            span.set_attribute("sandbox.repo", Path(repo_path).name)
            span.set_attribute("sandbox.passed", passed)
            span.set_attribute("sandbox.returncode", returncode)
            span.set_attribute("sandbox.timed_out", timed_out)
            span.set_attribute("sandbox.duration_ms", round(duration_ms, 2))
            span.set_status(Status(StatusCode.OK if passed else StatusCode.ERROR))

    def get_waterfall_traces(self, trace_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Returns the trace waterfall history, optionally filtered by trace_id."""
        return self.exporter.get_spans(trace_id=trace_id)

    def get_trace_stats(self, trace_id: Optional[str] = None) -> Dict[str, Any]:
        """Aggregates LLM token usage, throughput, RAG, tool, and sandbox stats across traces."""
        spans = self.get_waterfall_traces(trace_id=trace_id)
        llm_spans = [s for s in spans if s["name"] == "sentinel.llm.inference"]
        rag_spans = [s for s in spans if s["name"] == "sentinel.rag.retrieval"]
        tool_spans = [s for s in spans if s["name"].startswith("sentinel.tool.")]
        sandbox_spans = [s for s in spans if s["name"] == "sentinel.sandbox.execution"]

        total_input_tokens = sum(s["attributes"].get("gen_ai.usage.input_tokens", 0) for s in llm_spans)
        total_output_tokens = sum(s["attributes"].get("gen_ai.usage.output_tokens", 0) for s in llm_spans)
        tok_rates = [
            s["attributes"].get("sentinel.tokens_per_sec", 0.0)
            for s in llm_spans
            if s["attributes"].get("sentinel.tokens_per_sec", 0.0) > 0
        ]
        mean_tok_s = round(sum(tok_rates) / len(tok_rates), 2) if tok_rates else 0.0
        sandbox_time_ms = round(
            sum(s["attributes"].get("sandbox.duration_ms", 0.0) for s in sandbox_spans), 2
        )

        return {
            "total_spans": len(spans),
            "llm_calls": len(llm_spans),
            "total_input_tokens": total_input_tokens,
            "total_output_tokens": total_output_tokens,
            "mean_tokens_per_sec": mean_tok_s,
            "rag_queries": len(rag_spans),
            "tool_calls": len(tool_spans),
            "sandbox_runs": len(sandbox_spans),
            "sandbox_time_ms": sandbox_time_ms,
        }


# ---------------------------------------------------------------------------
# 3. Telemetry Tracker (Audit Summary History)
# ---------------------------------------------------------------------------
@dataclass
class AuditTelemetryRecord:
    audit_id: str
    target_repo: str
    timestamp: float
    total_duration_ms: float
    files_scanned: int
    vulnerabilities_detected: int
    vulnerabilities_resolved: int
    iterations_taken: int
    sandbox_test_duration_ms: float
    status: str
    input_tokens: int = 0
    output_tokens: int = 0
    tokens_per_sec: float = 0.0
    trace_id: Optional[str] = None


class TelemetryTracker:
    """Records audit telemetry locally with zero cloud dependencies."""

    def __init__(self, storage_path: Optional[Path] = None):
        self.storage_path = storage_path or Path(__file__).resolve().parent.parent / "telemetry_metrics.json"
        self._records: List[AuditTelemetryRecord] = []
        self._load_existing()

    def _load_existing(self):
        if self.storage_path.exists():
            try:
                data = json.loads(self.storage_path.read_text(encoding="utf-8"))
                for item in data:
                    self._records.append(AuditTelemetryRecord(**item))
            except Exception:
                pass

    def record_run(
        self,
        audit_id: str,
        target_repo: str,
        duration_ms: float,
        files_scanned: int,
        detected: int,
        resolved: int,
        iterations: int,
        sandbox_time_ms: float,
        status: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        tokens_per_sec: float = 0.0,
        trace_id: Optional[str] = None,
    ):
        record = AuditTelemetryRecord(
            audit_id=audit_id,
            target_repo=target_repo,
            timestamp=time.time(),
            total_duration_ms=round(duration_ms, 2),
            files_scanned=files_scanned,
            vulnerabilities_detected=detected,
            vulnerabilities_resolved=resolved,
            iterations_taken=iterations,
            sandbox_test_duration_ms=round(sandbox_time_ms, 2),
            status=status,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            tokens_per_sec=round(tokens_per_sec, 2),
            trace_id=trace_id,
        )
        self._records.append(record)
        self._persist()

    def _persist(self):
        try:
            data = [asdict(r) for r in self._records]
            self.storage_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except Exception:
            pass

    def get_summary(self) -> Dict[str, Any]:
        if not self._records:
            return {
                "total_audits": 0,
                "mean_duration_ms": 0.0,
                "resolution_rate": 100.0,
                "total_vulnerabilities_fixed": 0,
                "total_input_tokens": 0,
                "total_output_tokens": 0,
            }

        total = len(self._records)
        mean_dur = sum(r.total_duration_ms for r in self._records) / total
        total_detected = sum(r.vulnerabilities_detected for r in self._records)
        total_resolved = sum(r.vulnerabilities_resolved for r in self._records)
        rate = (total_resolved / total_detected * 100) if total_detected > 0 else 100.0
        total_in_tok = sum(r.input_tokens for r in self._records)
        total_out_tok = sum(r.output_tokens for r in self._records)

        return {
            "total_audits": total,
            "mean_duration_ms": round(mean_dur, 2),
            "resolution_rate": round(rate, 1),
            "total_vulnerabilities_fixed": total_resolved,
            "total_input_tokens": total_in_tok,
            "total_output_tokens": total_out_tok,
            "records": [asdict(r) for r in self._records[-10:]],
        }


# Global Singletons
tracer = SentinelTracer()
telemetry = TelemetryTracker()
