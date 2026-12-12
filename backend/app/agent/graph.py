"""LangGraph state machine for autonomous security refactoring and verification."""
import asyncio
import logging
from pathlib import Path
from typing import Dict, Any

from langgraph.graph import StateGraph, END
from app.agent.state import AgentState
from app.agent.model_client import LocalModelClient
from app.ast_engine.symbol_graph import SymbolGraph
from app.scanners.bandit_runner import BanditScanner
from app.scanners.schemas import FindingStatus, Severity
from app.sandbox.patch_engine import PatchEngine
from app.sandbox.runner import TestRunner
from app.observability import tracer
from app.rag.vector_store import CWEVectorStore

logger = logging.getLogger(__name__)

class SentinelAgent:
    """Orchestrates the autonomous security audit and self-healing refactoring loop."""

    def __init__(
        self,
        bandit_exec: str = None,
        pytest_exec: str = None,
        force_mode: str = None,
        enable_grounding: bool = True,
        enable_import_injection: bool = True,
        enable_rag: bool = True,
    ):
        self.enable_grounding = enable_grounding
        self.enable_import_injection = enable_import_injection
        self.enable_rag = enable_rag
        self.scanner = BanditScanner(bandit_executable=bandit_exec)
        self.symbol_graph = SymbolGraph()
        self.patch_engine = PatchEngine(enable_import_injection=enable_import_injection)
        self.test_runner = TestRunner(pytest_executable=pytest_exec)
        self.model_client = LocalModelClient(force_mode=force_mode)
        self.vector_store = CWEVectorStore() if enable_rag else None
        self.graph = self._build_graph()

    def _build_graph(self):
        workflow = StateGraph(AgentState)

        workflow.add_node("scan_and_index", self.node_scan_and_index)
        workflow.add_node("select_finding", self.node_select_finding)
        workflow.add_node("plan_and_patch", self.node_plan_and_patch)
        workflow.add_node("verify_in_sandbox", self.node_verify_in_sandbox)

        workflow.set_entry_point("scan_and_index")

        workflow.add_edge("scan_and_index", "select_finding")
        
        workflow.add_conditional_edges(
            "select_finding",
            self.route_after_select,
            {
                "continue": "plan_and_patch",
                "done": END,
            },
        )

        workflow.add_edge("plan_and_patch", "verify_in_sandbox")

        workflow.add_conditional_edges(
            "verify_in_sandbox",
            self.route_after_verify,
            {
                "retry": "plan_and_patch",
                "next": "select_finding",
            },
        )

        return workflow.compile()

    def node_scan_and_index(self, state: AgentState) -> Dict[str, Any]:
        repo_path = Path(state.repository_path).resolve()
        with tracer.start_span("sentinel.node.scan_and_index", {"repo.name": repo_path.name}) as span:
            state.add_log(f"🔍 Ingesting codebase and parsing AST: {repo_path.name}")
            
            # AST Symbol Indexing
            indexed_files = self.symbol_graph.index_directory(repo_path)
            state.add_log(f"🌲 Tree-sitter indexed {indexed_files} source files into symbol call graph.")

            # Static Vulnerability Scanning
            report = self.scanner.scan_directory(repo_path)
            state.findings = report.findings
            span.set_attribute("scan.indexed_files", indexed_files)
            span.set_attribute("scan.findings_count", len(report.findings))
            state.add_log(f"🛡️ Security scan complete: found {len(report.findings)} actionable vulnerabilities.")
            state.status = "SCAN_COMPLETE"

            return {"findings": state.findings, "status": state.status, "logs": state.logs}

    def node_select_finding(self, state: AgentState) -> Dict[str, Any]:
        if state.current_finding_index >= len(state.findings):
            state.add_log("🎉 All security findings processed! Audit complete.")
            state.status = "COMPLETED"
            return {"status": state.status, "logs": state.logs}

        finding = state.findings[state.current_finding_index]
        state.iteration = 0
        state.last_test_error = None
        state.add_log(f"🎯 Targeted Finding [{finding.id}]: {finding.message} in {finding.file_path}:{finding.line_start}")
        state.status = "PLANNING"
        return {"current_finding_index": state.current_finding_index, "iteration": 0, "status": state.status, "logs": state.logs}

    def route_after_select(self, state: AgentState) -> str:
        if state.current_finding_index >= len(state.findings):
            return "done"
        return "continue"

    def node_plan_and_patch(self, state: AgentState) -> Dict[str, Any]:
        finding = state.findings[state.current_finding_index]
        repo_path = Path(state.repository_path).resolve()
        target_file = repo_path / finding.file_path

        with tracer.start_span(
            "sentinel.node.plan_and_patch",
            {
                "finding.id": finding.id,
                "security.cwe_id": finding.cwe_id or "UNKNOWN",
                "agent.attempt": state.iteration + 1,
            },
        ):
            state.add_log(f"🧠 Context retrieval: resolving callers for {finding.file_path}:{finding.line_start}")
            ctx = self.symbol_graph.get_context_for_vulnerability(finding.file_path, finding.line_start)
            enclosing = ctx.get("enclosing_symbol")
            caller_objs = ctx.get("callers", [])
            callers = [
                f"{c.name}({', '.join(c.parameters)})" if c.parameters else c.name
                for c in caller_objs
            ]
            enclosing_code = (
                enclosing.content
                if (enclosing and enclosing.content and len(enclosing.content) <= 2500)
                else None
            )

            # Grounding: Extract imports and driver context from target file (can be disabled via ablation)
            file_imports = []
            driver_context = None
            if self.enable_grounding and target_file.exists():
                try:
                    f_lines = target_file.read_text(encoding="utf-8").splitlines()
                    file_imports = [l.strip() for l in f_lines if l.startswith("import ") or l.startswith("from ")][:5]
                    if any("sqlite3" in l for l in file_imports):
                        driver_context = "sqlite3 (parameter placeholder: '?', pass params as tuple: cursor.execute(sql, (param,)))"
                    elif any("psycopg" in l or "mysql" in l for l in file_imports):
                        driver_context = "relational db (parameter placeholder: '%s')"
                except Exception:
                    pass

            # Local Vector RAG: Retrieve CWE mitigation patterns from ChromaDB
            rag_guidance = None
            if self.enable_rag and self.vector_store:
                rag_query = f"{finding.message}\n{finding.code_snippet[:300]}"
                rag_items = self.vector_store.query_guidance(
                    query=rag_query,
                    cwe_id=finding.cwe_id,
                    n_results=1,
                )
                if rag_items:
                    rag_guidance = self.vector_store.format_guidance_for_prompt(rag_items)
                    top_score = rag_items[0].get("relevance_score", 0.0)
                    state.add_log(
                        f"📚 Vector RAG retrieved {len(rag_items)} CWE mitigation pattern(s) (relevance: {top_score:.2f})."
                    )

            state.add_log(f"✍️ Synthesizing patch (Attempt {state.iteration + 1}/{state.max_iterations})...")
            
            patch_data = self.model_client.generate_patch(
                vulnerability_message=finding.message,
                cwe_id=finding.cwe_id,
                code_snippet=finding.code_snippet,
                enclosing_symbol_name=enclosing.name if enclosing else None,
                callers=callers,
                test_failure_trace=state.last_test_error,
                driver_context=driver_context,
                file_imports=file_imports,
                enclosing_code=enclosing_code,
                rag_guidance=rag_guidance,
            )

            target_code = patch_data.get("target_code", "")
            replacement_code = patch_data.get("replacement_code", "")

            success, diff = self.patch_engine.apply_replacement(target_file, target_code, replacement_code)

            if success:
                finding.suggested_fix_diff = diff
                state.applied_diffs.append(diff)
                state.last_patch_error = None
                state.add_log(f"✨ Applied patch to {finding.file_path}. Unified diff generated.")
            else:
                state.last_patch_error = diff
                state.add_log(f"⚠️ Failed to apply replacement to {finding.file_path}: {diff}")

            state.status = "TESTING"
            return {
                "applied_diffs": state.applied_diffs,
                "last_patch_error": state.last_patch_error,
                "status": state.status,
                "logs": state.logs,
            }

    def node_verify_in_sandbox(self, state: AgentState) -> Dict[str, Any]:
        repo_path = Path(state.repository_path).resolve()
        finding = state.findings[state.current_finding_index]
        with tracer.start_span(
            "sentinel.node.verify_in_sandbox",
            {
                "finding.id": finding.id,
                "security.cwe_id": finding.cwe_id or "UNKNOWN",
                "agent.attempt": state.iteration + 1,
            },
        ):
            if state.last_patch_error:
                state.iteration += 1
                state.last_test_error = (
                    f"Patch Engine rejected patch before test execution: {state.last_patch_error}. "
                    "Ensure target_code matches the verbatim source lines and replacement_code is syntactically valid Python."
                )
                state.add_log(f"❌ Patch validation FAILED on Attempt {state.iteration}: {state.last_patch_error}")
                if state.iteration >= state.max_iterations:
                    state.add_log(f"🛑 Max self-healing iterations reached for [{finding.id}]. Marking FAILED.")
                    finding.status = FindingStatus.FAILED
                    finding.iterations_taken = state.iteration
                    state.current_finding_index += 1
                return {
                    "findings": state.findings,
                    "current_finding_index": state.current_finding_index,
                    "iteration": state.iteration,
                    "last_test_error": state.last_test_error,
                    "last_patch_error": None,
                    "logs": state.logs,
                }

            state.add_log("🧪 Executing test suite in sandbox verification runner...")

            result = self.test_runner.run_tests(repo_path)
            finding.test_stdout = result.stdout

            if result.passed:
                # Security Gate: Re-scan target file with Bandit / AST scanner to confirm vulnerability was eliminated
                with tracer.start_span(
                    "sentinel.security_gate",
                    {"finding.id": finding.id, "security.cwe_id": finding.cwe_id or "UNKNOWN"},
                ) as gate_span:
                    post_scan = self.scanner.scan_directory(repo_path)
                    matching_findings = [
                        f for f in post_scan.findings 
                        if f.file_path == finding.file_path and (f.check_id == finding.check_id or (f.cwe_id == finding.cwe_id and f.severity in (Severity.CRITICAL, Severity.HIGH)))
                    ]
                    gate_span.set_attribute("security_gate.passed", len(matching_findings) == 0)
                if matching_findings:
                    state.iteration += 1
                    state.last_test_error = f"Security Gate Failed: Vulnerability {finding.check_id} ({finding.cwe_id}) still detected by static analyzer on line {matching_findings[0].line_start}."
                    state.add_log(f"⚠️ Security Gate REJECTED patch on Attempt {state.iteration}: {finding.check_id} still present in static analysis.")
                    self.patch_engine.rollback_file(repo_path / finding.file_path)
                    if state.iteration >= state.max_iterations:
                        state.add_log(f"🛑 Max self-healing iterations reached for [{finding.id}]. Marking FAILED.")
                        finding.status = FindingStatus.FAILED
                        finding.iterations_taken = state.iteration
                        state.current_finding_index += 1
                else:
                    state.add_log(f"✅ Sandbox verification & Security Gate PASSED in {result.duration_ms}ms! Zero regressions.")
                    finding.status = FindingStatus.RESOLVED
                    finding.iterations_taken = state.iteration + 1
                    state.current_finding_index += 1
                    state.last_test_error = None
            else:
                state.iteration += 1
                state.last_test_error = result.error_summary
                state.add_log(f"❌ Tests FAILED on Attempt {state.iteration}: {result.error_summary}")

                # Roll back failed patch so the next self-healing attempt starts from clean state
                self.patch_engine.rollback_file(repo_path / finding.file_path)

                if state.iteration >= state.max_iterations:
                    state.add_log(f"🛑 Max self-healing iterations reached for [{finding.id}]. Marking FAILED.")
                    finding.status = FindingStatus.FAILED
                    finding.iterations_taken = state.iteration
                    state.current_finding_index += 1

            return {
                "findings": state.findings,
                "current_finding_index": state.current_finding_index,
                "iteration": state.iteration,
                "last_test_error": state.last_test_error,
                "logs": state.logs,
            }

    def route_after_verify(self, state: AgentState) -> str:
        # If the finding was marked resolved or failed, current_finding_index was incremented
        if state.last_test_error and state.iteration < state.max_iterations:
            return "retry"
        return "next"
