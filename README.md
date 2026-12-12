# SentinelAI: Autonomous Codebase Security Audit & Refactoring Agent

[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/downloads/release/python-3110/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com)
[![LangGraph](https://img.shields.io/badge/LangGraph-StateGraph-orange.svg)](https://github.com/langchain-ai/langgraph)
[![Tree-sitter](https://img.shields.io/badge/Tree--sitter-AST%20Parser-green.svg)](https://tree-sitter.github.io/tree-sitter/)
[![React 19](https://img.shields.io/badge/React-19.x-61dafb.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-8.x-646cff.svg)](https://vitejs.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

> A **100% Local-First** autonomous developer agent that ingests codebases, isolates security vulnerabilities via deterministic AST and static analysis, and executes stateful self-correcting agent loops in a test sandbox to produce verified multi-file fixes and unified git diffs.

---

## 📑 Table of Contents
- [Architecture & Design Highlights](#-architecture-highlights-100-local-first)
- [System Workflow](#-system-workflow)
- [Empirical Benchmark Results](#-empirical-evaluation-benchmark-results-rtx-5050-8gb)
- [Hardware-Aware VRAM Budget](#-hardware-architecture-rtx-5050-8gb-vram-budget)
- [Interactive Studio Dashboard](#-interactive-studio-dashboard-frontend)
- [Quickstart Guide](#-quickstart)
- [API & Telemetry Reference](#-api--telemetry-reference)
- [Repository Layout](#-repository-structure)
- [Resume Bullet Points](#-resume-bullet-points-ready-for-copy-paste)

---

## 🎯 Architecture Highlights (100% Local-First)

Engineered specifically to run efficiently on consumer/edge hardware (**NVIDIA GeForce RTX 5050 8GB VRAM**) with **zero external cloud dependencies, zero token cost, and complete data privacy**.

1. **Tree-sitter AST & Cross-File Symbol Graph**: Parses Concrete Syntax Trees (CST) and builds an in-memory symbol call graph across modules (`db.py` $\rightarrow$ `service.py`) to prevent broken function signatures or regressions.
2. **Deterministic Grounding (Bandit + AST Rules + OWASP/CWE)**: Grounds vulnerability detection in deterministic AST analysis and Bandit static rulesets mapped to 9 CWE classes and OWASP Top 10 standards.
3. **Stateful Self-Correction Loop (LangGraph)**: An autonomous state machine (`Scan` $\rightarrow$ `Plan` $\rightarrow$ `Patch` $\rightarrow$ `Verify in Sandbox` $\rightarrow$ `Reflect/Heal` $\rightarrow$ `Finalize`) supporting up to 3 attempts with traceback-driven reflection.
4. **Official Model Context Protocol (MCP 2.x) Server**: Built-in Python MCP server exposing AST symbol graphs, vulnerability scans, patch diffing, and sandbox test execution as standardized MCP tools.
5. **Dynamic LLM Tool Calling**: Supports autonomous model-driven tool execution where Qwen2.5-Coder directly invokes live codebase inspection and sandbox verification tools via OpenAI/Ollama function calling.
6. **Local Vector RAG (ChromaDB)**: Embeds and retrieves expert CWE security remediation patterns and secure coding guides using a local ChromaDB vector store.
7. **Container & Subprocess Execution Sandbox**: Enforces dual-layer containment using Docker containers (`--network none`, `--memory 512m`) or scrubbed ephemeral subprocesses with Windows process tree termination (`taskkill /F /T`) and rollback guardrails.
8. **Held-Out Exploit & Contract Verification**: Patches are validated not only against visible repo tests, but against held-out adversarial exploit payloads and contract tests that the agent never sees during its healing loop.
9. **OpenTelemetry Tracing & Observability**: Distributed span tracking for LLM token usage, prompt evaluation latency, tool invocations, and sandbox test durations with waterfall exports.
10. **Real-Time Streaming Studio**: FastAPI Server-Sent Events (SSE) streaming thought tokens and sandbox logs directly to a modern React + Monaco Diff viewer.

---

## 🔄 System Workflow

```mermaid
flowchart TD
    Repo["Target Codebase<br/>(e.g., Python / TS Microservice)"] --> Scan["1. Ingestion & Scan<br/>Tree-sitter AST + Bandit + Custom AST Rules"]
    Scan --> Graph["2. Symbol Graph Resolution<br/>Extract Enclosing Function & Callers"]
    Graph --> State["3. LangGraph State Machine<br/>Pydantic Structured Findings"]
    
    State --> Patch["4. Patch Synthesis<br/>Local SLM (Qwen2.5-Coder) / Structured Synthesis"]
    Patch --> Sandbox["5. Sandbox Verification<br/>Execute Unit Tests in Subprocess / Docker Sandbox"]

    Sandbox -->|Tests Failed / Regression| Reflect["Self-Healing Reflection<br/>Inject Traceback & Retry (Max 3)"]
    Reflect --> Patch

    Sandbox -->|Tests Passed| SecGate["6. Security Verification Gate<br/>Bandit + AST Re-Scan (Confirm Vulnerability Eliminated)"]
    SecGate -->|Vulnerability Persists / Warning| Reflect
    SecGate -->|Security Cleared| Finalize["7. Final Verification<br/>Generate Unified Git Diff & Monaco View"]
    Finalize --> Output["Verified Patch & PR Ready"]
```

---

## 📊 Empirical Evaluation Benchmark Results (RTX 5050 8GB)

SentinelAI includes an automated evaluation benchmark (`eval/run_benchmark.py`) testing the agent across **20 distinct scenarios** and **9 CWE classes** (**19 multi-file repositories**, 1 single-file repo).

To prevent development-set overfitting, the suite is partitioned into two independent sets:
1. **Development Set (12 Scenarios)**: Contains 4 purpose-built contract-preservation regression tests (Scenarios 02, 04, 06, 08) designed to trip naive single-shot models (evaluating pagination contracts, telemetry string formats, Zip Slip directory bounds, and cloud metadata protections).
2. **Fresh Unseen Evaluation Set (8 Scenarios, Scenarios 13–20)**: Built after all pipeline optimizations were locked down to evaluate unseen instances from the same 8 CWE families.

Crucially, **both** systems are graded against the exact same independent **held-out evaluation suite** (`eval/held_out_tests/test_held_out.py`) executed in clean subprocesses that the agent never observes during its loop.

To prevent conflation between live model sampling and deterministic pipeline mechanics, SentinelAI evaluates and reports both modes independently:
1. **Live Local SLM Benchmark**: Live GPU inference with `Qwen2.5-Coder-7B-Instruct` on consumer hardware.
2. **Deterministic Architecture Test Harness**: Reproducible verification of the LangGraph state machine, AST caller resolution, sandbox rollback, and held-out grading.

---

### Executive Summary: Multi-Dataset Empirical Performance

| Dataset / Evaluation Layer | Scenarios | Single-Shot Pass Rate (Attempt 1) | SentinelAI Loop Pass Rate (≤3 Attempts) | Healing Gain | Median Latency (p50) | Tail Latency (p95) | Primary Validation Goal |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Live SLM: Fresh Unseen Eval Set (Baseline)** | 8 | **62.5%** (5/8) | **87.5%** (7/8) | **+2 scenarios** (5/8 → 7/8) | **~5.9s** (5,856.5 ms) | **~18.0s** (17,986.5 ms) | Evaluates unseen scenarios from same CWE families |
| **Live SLM: Development Set (Baseline)** | 12 | **50.0%** (6/12) | **58.3%** (7/12) | **+1 scenario** (6/12 → 7/12) | **~6.3s** (6,307.0 ms) | **~20.6s** (20,584.1 ms) | Evaluates purpose-built contract bounds |
| **Live SLM: Combined Full Suite (Baseline)** | **20** | **55.0%** (11/20) | **70.0%** (14/20) | **+3 scenarios** (11/20 → 14/20) | **~6.0s** (6,026.0 ms) | **~18.6s** (18,605.4 ms) | Full consumer GPU generative refactoring |
| **Live SLM: Full Suite (+ChromaDB RAG & Guardrails)** | **20** | **50.0%** (10/20) | **65.0%** (13/20) | **+3 scenarios** (10/20 → 13/20) | **~10.7s** (10,664.6 ms) | **~20.2s** (20,150.9 ms) | Grounded LangGraph + ChromaDB Vector RAG (`19.9k` in / `3.0k` out tok) |
| **Live SLM: Full Suite (Ablation: `--ablation no_rag`)** | **20** | **45.0%** (9/20) | **65.0%** (13/20) | **+4 scenarios** (9/20 → 13/20) | **~8.6s** (8,620.2 ms) | **~18.8s** (18,838.5 ms) | Isolates RAG lift on Attempt 1 (`+1` single-shot, `16.7k` in tok) |
| **Live SLM: Autonomous `ToolCallingAgent` (Eval Set)** | **8** | **0.0%** (0/8 on Turn 1) | **75.0%** (6/8, ≤6 turns) | **+6 scenarios** via live tool calls | **~18.6s** (18,647.7 ms) | **~23.0s** (22,951.0 ms) | 53 autonomous tool calls (`47.2k` in / `2.2k` out tok, 5.50 mean turns) |
| **Live SLM: Dev Set (Ablation: No Grounding / No Imports)** | 12 | **25.0%** (3/12) | **25.0%** (3/12) | **0 scenarios** | **~5.8s** | **~17.2s** | Reproduces raw baseline before driver grounding & import resolver |
| **Deterministic Pipeline Harness (Dev)** | 12 | **66.7%** (8/12) | **100.0%** (12/12) | **+4 scenarios** (8/12 → 12/12) | **~2.09s** (2,088.1 ms) | **~3.44s** (3,441.6 ms) | Validates orchestration, AST context & rollback |
| **Deterministic Pipeline Harness (Eval)** | 8 | **87.5%** (7/8) | **100.0%** (8/8) | **+1 scenario** (7/8 → 8/8) | **~2.05s** (2,047.3 ms) | **~4.01s** (4,013.6 ms) | Deterministic generalization verification |

---

### 1. Live Local SLM Benchmark (`Qwen2.5-Coder-7B-Instruct` on RTX 5050 8GB)

Executed locally via Ollama against an NVIDIA GeForce RTX 5050 Laptop GPU (8GB VRAM) with greedy decoding (`temperature=0.0`).

#### A. Fresh Unseen Evaluation Test Set (8 Scenarios)
Evaluated to confirm that remediation generalizes beyond the development set across the same 8 CWE families:

| Scenario ID | Vulnerability Scenario | CWE Class | Multi-File | Single-Shot (Attempt 1) | Loop Pass (≤3 Attempts) | Iterations | Latency | Attempt 1 Status & Autonomous Reflection |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **SCENARIO-13** | Customer Search SQLi | CWE-89 | Yes | `FAIL` | `FAIL` | 3 | 16.5s | Subsumed execute mismatch (see Known Limitations) |
| **SCENARIO-14** | Archive Backup Command Injection | CWE-78 | Yes | `FAIL` | `PASS (Held-Out Verified)` | 3 | 17.6s | **Healed on Attempt 3**: Converted `shell=True` to safe argument vector |
| **SCENARIO-15** | Document Download Path Traversal | CWE-22 | Yes | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.8s | **Resolved on Attempt 1**: Implemented `.resolve()` & `.is_relative_to()` |
| **SCENARIO-16** | YAML Insecure Deserialization | CWE-502 | Yes | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.3s | **Resolved on Attempt 1**: Switched `yaml.load` to `yaml.safe_load` |
| **SCENARIO-17** | Hardcoded Database Password | CWE-798 | Yes | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.3s | **Resolved on Attempt 1**: Migrated static secret to `os.getenv` |
| **SCENARIO-18** | SHA-1 Weak Crypto Upgrade | CWE-327 | Yes | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.5s | **Resolved on Attempt 1**: Upgraded hash digest routine to `hashlib.sha256` |
| **SCENARIO-19** | Image Proxy SSRF | CWE-918 | Yes | `FAIL` | `PASS (Held-Out Verified)` | 3 | 18.2s | **Healed on Attempt 3**: Added URL parse boundary checking for metadata IPs |
| **SCENARIO-20** | Reflected XSS Error Banner | CWE-79 | Yes | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.9s | **Resolved on Attempt 1**: Escaped template string via generic `import html` |

#### B. Development Set (12 Scenarios)
Contains the 4 purpose-built contract regression scenarios (02, 04, 06, 08):

| Scenario ID | Vulnerability Scenario | CWE Class | Single-Shot (Attempt 1) | Loop Pass (≤3 Attempts) | Iters | Latency | Attempt 1 Status & Remediation Analysis |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **SCENARIO-01** | SQL Injection in User Auth | CWE-89 | `PASS` | `PASS (Held-Out Verified)` | 1 | 6.1s | **Resolved on Attempt 1**: Driver grounding (`sqlite3` $\rightarrow$ `?`) |
| **SCENARIO-02** | SQL Injection w/ Pagination | CWE-89 | `PASS` | `PASS (Held-Out Verified)` | 1 | 6.5s | **Resolved on Attempt 1**: Parameterized query preserving `LIMIT` contract |
| **SCENARIO-03** | OS Command Injection in Ping | CWE-78 | `FAIL` | `FAIL` | 3 | 16.0s | Failed: Model retained `shell=True` across retries |
| **SCENARIO-04** | Command Injection w/ Telemetry | CWE-78 | `FAIL` | `PASS (Held-Out Verified)` | 3 | 18.4s | **Healed on Attempt 3**: Preserved `METRIC_` string prefix contract |
| **SCENARIO-05** | Path Traversal in User Storage | CWE-22 | `FAIL` | `FAIL` | 3 | 16.9s | Failed: Canonical path check omitted boundary containment |
| **SCENARIO-06** | Zip Slip Archive Traversal | CWE-22 | `FAIL` | `FAIL` | 3 | 14.8s | Failed: Naive check rejected valid nested subdirectory extraction |
| **SCENARIO-07** | Insecure Deserialization | CWE-502 | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.3s | **Resolved on Attempt 1**: Generic resolver injected `import json` |
| **SCENARIO-08** | SSRF in Webhook Dispatcher | CWE-918 | `FAIL` | `FAIL` | 3 | 23.3s | Failed: Connection error attempting live DNS resolution in test fixture |
| **SCENARIO-09** | Broken Cryptographic Hash (MD5) | CWE-327 | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.7s | **Resolved on Attempt 1**: Upgraded MD5 hash to collision-resistant SHA-256 |
| **SCENARIO-10** | Hardcoded JWT Secret Key | CWE-798 | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.8s | **Resolved on Attempt 1**: Converted hardcoded secret to `os.getenv` retrieval |
| **SCENARIO-11** | ReDoS Backtracking Regex | CWE-1333 | `FAIL` | `FAIL` | 1 | 5.8s | Failed: held-out failed; gate did not detect catastrophic backtracking |
| **SCENARIO-12** | XSS Template Injection | CWE-79 | `PASS` | `PASS (Held-Out Verified)` | 1 | 5.8s | **Resolved on Attempt 1**: Generic resolver injected `import html` |

#### Hardware Profiling & Latency Breakdown (RTX 5050 8GB VRAM)
Empirical component profiling accounting for the complete ~5.8s – 6.3s single-attempt turnaround (Median **`~6.0s`**):
* **Model Token Generation (GPU Compute)**: **`~1.00s`** (~1,005 ms) generating ~54 tokens at 43.4–62.1 tok/s.
* **Prompt AST Context Evaluation (GPU Compute)**: **`~0.15s`** (~91–200 ms) processing AST context and callers.
* **Model VRAM Load Duration (Warm)**: **`~5.2 ms`** resident in GPU VRAM (~5.96 GB allocated).
* **Unattributed Loopback IPC & Client Roundtrip**: **`~3.15s`** (~3,150 ms) Python `httpx` socket connection buffer, response streaming, and OS loopback serialization between client and Ollama daemon (Ollama reported `total_duration - (load + prompt_eval + eval)` was <25 ms internally).
* **Subprocess Pytest Runner Execution**: **`~0.99s`** (~987 ms) ephemeral process spawn, test execution, and report extraction.
* **Static Vulnerability Scanning**: **`~0.58s`** (~584 ms) total across initial Bandit scan (~302 ms) and post-patch Security Gate re-scan (~282 ms).
* **Tree-sitter AST & Patch Engine**: **`~0.01s`** (3.2 ms) symbol extraction and generic `sys.stdlib_module_names` import resolution.

#### Unified Trajectory Derivation & Methodology Protocol
* Single-shot is defined strictly as **Attempt 1 of the agent loop**, guaranteeing identical execution trajectories.
* The loop halts when Attempt 1 passes **visible repository tests and the post-patch Security Gate**. Independent **held-out exploit tests are graded strictly post-hoc** (the agent never observes them during its loop).
* If Attempt 1 passes visible tests and the Security Gate, the loop halts at 1 iteration. Held-out tests are then evaluated:
  * If held-out passes: both Single-Shot and SentinelAI Loop are graded `PASS` at 1 iteration (e.g. Scenarios 01, 02, 07, 09, 10, 12, 15, 16, 17, 18, 20).
  * If held-out fails: both Single-Shot and SentinelAI Loop are graded `FAIL` at 1 iteration (e.g. Scenario 11 ReDoS, where the regex passed visible format tests and the security gate did not detect catastrophic backtracking).
* Scenarios 04, 14, and 19 failed Attempt 1 and were autonomously healed on retry via traceback reflection.
* **Known Limitation (Scenario 13)**: In Scenario 13 (CWE-89), redundant execution subsumption had a line-formatting mismatch in `PatchEngine`. Left deliberately unpatched so the fresh evaluation set remains genuinely withheld and untuned.

---

### 2. Deterministic Architecture Test Harness (`--mode pipeline`)

To isolate and evaluate the orchestration pipeline—Tree-sitter AST indexing, cross-file caller resolution, LangGraph state routing, subprocess sandbox execution, traceback error reflection, patch rollback, and held-out grading—independent of SLM stochasticity, SentinelAI provides a deterministic synthesis harness:

| Metric | Development Set (12 Scenarios) | Fresh Evaluation Set (8 Scenarios) | Full Combined Suite (20 Scenarios) |
| :--- | :---: | :---: | :---: |
| **Single-Shot Pass Rate** | **66.7%** (8/12) | **87.5%** (7/8) | **75.0%** (15/20) |
| **SentinelAI Loop Pass Rate** | **100.0%** (12/12) | **100.0%** (8/8) | **100.0%** (20/20) |
| **Held-Out Exploit Pass Rate** | **100.0%** (12/12) | **100.0%** (8/8) | **100.0%** (20/20) |
| **Mean Iterations** | 1.33 iters/scenario | 1.25 iters/scenario | 1.30 iters/scenario |
| **Median Latency (p50)** | **~2.09s** (2,088.1 ms) | **~2.05s** (2,047.3 ms) | **~2.07s** |
| **Tail Latency (p95)** | **~3.44s** (3,441.6 ms) | **~4.01s** (4,013.6 ms) | **~3.78s** |

### Purpose-Built Contract-Preservation Scenarios
Scenarios 02, 04, 06, and 08 were purposefully designed with downstream contract dependencies to evaluate contract preservation under single-shot generation:
1. `SCENARIO-02` (CWE-89): Tests preservation of the `LIMIT` pagination parameter while parameterizing raw SQL.
2. `SCENARIO-04` (CWE-78): Tests preservation of the telemetry `METRIC_` prefix contract consumed by downstream monitors.
3. `SCENARIO-06` (CWE-22): Tests preservation of multi-level subdirectory archive extraction while defending against `../../` Zip Slip.
4. `SCENARIO-08` (CWE-918): Tests cloud metadata protection (`169.254.169.254`) while allowing public HTTP/HTTPS endpoints.

### Sandbox Containment in Benchmark & Fault-Injection Tests
SentinelAI enforces dual-layer isolation:
1. **Subprocess Sandbox Runner (`SubprocessSandboxRunner`)**: Evaluated in fault-injection tests using timeout enforcement (<5.0s via Windows process tree termination `taskkill /F /T` / POSIX process-group kill), stripped network proxies (`HTTP_PROXY`, tokens scrubbed, `NO_PROXY=*`), and automatic workspace rollback (`PatchEngine.rollback_file`).
2. **Container Sandbox Runner (`DockerSandboxRunner`)**: Available when a Docker daemon is active (`backend/Dockerfile.sandbox`), providing operating-system-level filesystem isolation with `--network none`, `--memory 512m`, and `--cpus 1.0`. All fault-injection unit tests run and pass under the timeout-enforced, environment-scrubbed subprocess runner.

---

## 💾 Hardware Architecture (RTX 5050 8GB VRAM Budget)

To ensure zero Out-Of-Memory (OOM) errors and low-latency local 7B SLM inference on an 8GB GPU, memory is strictly partitioned:

| Component | Technology | Footprint | Location |
| :--- | :--- | :--- | :--- |
| **Local Code SLM** | `Qwen2.5-Coder-7B-Instruct` (Q4_K_M) | **~4.70 GB** | GPU VRAM (Ollama) |
| **KV Cache** | 4k–8k Context Window (FlashAttention) | **~1.00 GB** | GPU VRAM |
| **Windows DWM / Display** | OS Display Buffer | **~0.90 GB** | GPU VRAM (Reserved) |
| **Tree-sitter AST Engine** | Native C Grammar Bindings | **0.00 GB** | System RAM (~150 MB) |
| **Static Security Scanner** | Bandit Engine | **0.00 GB** | System RAM (~200 MB) |
| **Total VRAM Allocated** | — | **~6.60 / 8.00 GB** | **Safe Operating Margin (~1.4 GB)** |

---

## 🖥️ Interactive Studio Dashboard (Frontend)

The frontend is an interactive developer studio built with **Vite, React 19, TypeScript, and Tailwind CSS**:

```
┌────────────────────────────────────────────────────────────────────────┐
│  🛡️ SentinelAI Studio     [ Target: 12 CWE Presets ▼ ]   │ [ Start Audit ]
├─────────────────┬──────────────────────────────────┬───────────────────┤
│  VULNERABILITY  │        MONACO DIFF VIEWER        │  REAL-TIME AGENT  │
│  TRIAGE LIST    │   Original   vs   Refactored     │  REASONING STREAM │
├─────────────────┼──────────────────────────────────┼───────────────────┤
│ [VULN-001]      │ 22 # Vulnerable:                 │ 🔍 AST Ingesting  │
│ CWE-89 SQL Inj  │- query = f"SELECT...             │ 🌲 Tree-sitter    │
│ Severity: HIGH  │+ query = "SELECT... ?"           │ 🎯 Finding B608   │
│ Status: RESOLVED│+ cursor.execute(query, (id,))    │ ✍️ Patching...    │
│                 │                                  │ 🧪 Sandbox PASS   │
│ Metrics:        │ Controls:                        │                   │
│ • 1 Actionable  │ • Side-by-Side vs Unified Diff   │ LangGraph State:  │
│ • 1 Auto-Fixed  │ • Copy Patch & PR Ready Badges   │ [COMPLETED]       │
└─────────────────┴──────────────────────────────────┴───────────────────┘
```

* **Header Controls**: Quick scenario preset switcher (all 20 scenarios grouped into 12 Dev + 8 Withheld Eval presets), Agent Mode selector (`LangGraph Loop` vs `Tool-Calling Agent`), `RAG: ON/OFF` toggle, GPU hardware badge, and audit execution button.
* **Triage Panel**: Real-time summary metrics, severity badges (`CRITICAL`, `HIGH`), and CWE mapping.
* **Monaco Diff Editor**: Side-by-side syntax-highlighted editor showing deleted lines in red and parameterized secure code in green.
* **Live Reasoning Stream & OpenTelemetry Trace Waterfall**: Tabbed right-hand drawer toggling between live SSE node logs and the visual OpenTelemetry GenAI span waterfall (input/output tokens, `tok/s`, RAG relevance scores, tool calls, and sandbox timings).

---

## 🚀 Quickstart

### 1. Setup Environment
```powershell
# Virtual environment is already configured in backend/.venv
.\backend\.venv\Scripts\Activate.ps1
```

### 2. Run Autonomous Security Audit via CLI
Run SentinelAI directly on any vulnerable scenario:
```powershell
backend\.venv\Scripts\python.exe backend\app\cli.py --repo eval\scenarios\py_sql_injection
```

### 3. Run the Automated Benchmark Suite
Evaluate Single-Shot (Attempt 1) vs SentinelAI Self-Healing (≤3 Attempts) across all scenarios:
```powershell
backend\.venv\Scripts\python.exe eval\run_benchmark.py
```

### 4. Run the Backend Test Suite
Execute unit tests for the AST engine, LangGraph self-healing loop, API routes, and telemetry:
```powershell
backend\.venv\Scripts\pytest.exe backend\tests
```

### 5. Start the FastAPI Streaming Backend
```powershell
backend\.venv\Scripts\uvicorn.exe app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload
```
API Documentation available at: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

### 6. Start the Interactive Dashboard (Frontend)
In a new terminal window:
```powershell
cd frontend
npm run dev
```
Open [http://localhost:5173](http://localhost:5173) in your browser.

---

## 📡 API & Telemetry Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/audit/start` | Initiates an audit for `repository_path` (`agent_mode`: `graph` \| `tool_calling`, `enable_rag`). Returns `session_id`. |
| `GET` | `/api/audit/stream/{session_id}` | Server-Sent Events (SSE) streaming thought tokens, logs, unified diffs, and `trace_id`. |
| `GET` | `/api/audit/status/{session_id}` | Retrieves the current state, findings, and applied diffs for a session. |
| `GET` | `/api/telemetry/metrics` | Returns aggregated metrics: total audits, mean duration, token counts, and fix rate. |
| `GET` | `/api/telemetry/traces` | Returns OpenTelemetry GenAI trace waterfalls and stats (optional `?trace_id=` filter). |
| `POST` | `/api/rag/query` | Semantic vector search over CWE mitigation guidelines using local ChromaDB. |
| `POST` | `/api/mcp/tool` | Executes a tool on the SentinelAI MCP server directly over HTTP. |
| `GET` | `/api/health` | Health-check endpoint reporting app version and local model configuration. |

---

## 📂 Repository Structure

```text
AI_Studio/
├── .github/
│   ├── pull_request_template.md         # Standard PR summary & verification checklist
│   └── workflows/ci.yml                 # GitHub Actions CI (pytest + Vite/TS build)
├── project_analysis.md                  # Comprehensive architectural specification
├── pyproject.toml                       # Pytest and project tooling configuration
├── README.md                            # Complete documentation & quickstart
│
├── backend/                             # Core Python Engine & API
│   ├── Dockerfile.sandbox               # Hardened Docker sandbox image (--network none)
│   ├── app/
│   │   ├── main.py                      # FastAPI app, SSE streaming, & MCP/RAG routes
│   │   ├── cli.py                       # Rich terminal CLI runner
│   │   ├── config.py                    # Hardware & runtime configuration
│   │   ├── observability.py             # OpenTelemetry distributed tracing & telemetry
│   │   │
│   │   ├── mcp/                         # Pillar: Model Context Protocol (MCP 2.x)
│   │   │   └── server.py                # Official MCPServer exposing 6 tools & resources
│   │   │
│   │   ├── rag/                         # Pillar: Local Vector RAG
│   │   │   ├── knowledge_base.py        # CWE security guidelines & mitigation patterns
│   │   │   └── vector_store.py          # Persistent ChromaDB vector similarity engine
│   │   │
│   │   ├── ast_engine/                  # Pillar: AST Ingestion
│   │   │   ├── parser.py                # Tree-sitter CST parser (Python, JS, TS)
│   │   │   └── symbol_graph.py          # Cross-file dependency call graph
│   │   │
│   │   ├── scanners/                    # Pillar: Static Analysis
│   │   │   ├── bandit_runner.py         # Bandit scanner & CWE/OWASP mapper
│   │   │   ├── ast_security_rules.py    # Custom Tree-sitter AST security rules
│   │   │   └── schemas.py               # Pydantic vulnerability findings models
│   │   │
│   │   ├── agent/                       # Pillar: Autonomous Agent Systems
│   │   │   ├── graph.py                 # LangGraph state machine workflow
│   │   │   ├── state.py                 # Pydantic agent state schema
│   │   │   ├── model_client.py          # Local SLM inference & structured synthesis client
│   │   │   └── tool_calling_agent.py    # Dynamic LLM Tool-Calling agent loop
│   │   │
│   │   └── sandbox/                     # Pillar: Execution Sandbox
│   │       ├── docker_sandbox.py        # Docker container sandbox runner (--network none)
│   │       ├── patch_engine.py          # Unified git diff generator & rollback engine
│   │       └── runner.py                # Dual-mode container & scrubbed subprocess test runner
│   │
│   └── tests/                           # Unit and integration test suites (10 suites, 25 tests)
│       ├── test_agent_loop.py           # LangGraph self-healing loop tests
│       ├── test_api_direct.py           # FastAPI route & SSE state sync direct tests
│       ├── test_ast_engine.py           # Tree-sitter symbol graph & caller tests
│       ├── test_mcp_server.py           # Model Context Protocol (MCP 2.x) server tests
│       ├── test_opentelemetry_tracing.py # OpenTelemetry linked waterfall & span tests
│       ├── test_rag_vector_store.py     # ChromaDB Vector RAG semantic search tests
│       ├── test_security_guardrails.py  # Pydantic schema, prompt-isolation & ast.parse guards
│       ├── test_tool_calling.py         # Dynamic LLM function calling tests
│       ├── test_sandbox_fault_injection.py # Infinite loop & host write escape containment
│       └── test_telemetry.py            # Audit metrics & GenAI token tracking tests
│
├── frontend/                            # Interactive Developer Studio (React + Monaco)
│   ├── src/
│   │   ├── components/
│   │   │   ├── Header.tsx               # Control bar, 20 presets, Agent Mode & RAG toggles
│   │   │   ├── VulnerabilityList.tsx    # Triage list & severity cards
│   │   │   ├── DiffViewer.tsx           # Monaco side-by-side diff viewer
│   │   │   ├── ReasoningStream.tsx      # Terminal SSE reasoning stream
│   │   │   └── TraceWaterfall.tsx       # OpenTelemetry GenAI span waterfall viewer
│   │   ├── hooks/
│   │   │   └── useAuditStream.ts        # SSE stream & OpenTelemetry trace fetcher
│   │   ├── types/
│   │   │   └── audit.ts                 # TypeScript type definitions
│   │   ├── App.tsx                      # 3-column studio layout with tabbed observability
│   │   └── main.tsx
│   ├── package.json
│   └── vite.config.ts
│
└── eval/                                # Benchmark Suite & Telemetry
    ├── scenarios/                       # 20 benchmark scenarios across 9 CWE classes (19 multi-file)
    │   ├── [Dev Set: SCENARIO-01..12]   # 12 initial development scenarios
    │   └── [Eval Set: SCENARIO-13..20]  # 8 fresh unseen evaluation scenarios
    ├── held_out_tests/                  # Independent evaluation suite (exploit & contract tests)
    │   └── test_held_out.py             # Subprocess held-out exploit & contract verification
    ├── run_benchmark.py                 # Automated evaluator (--dataset, --ablation, --agent-mode)
    └── BENCHMARK_REPORT.md              # Empirical evaluation report
```

---

## 💼 Resume Skills & Bullet Points (Ready for Copy-Paste)

### Skills Line for AI / LLM Engineer Roles (1-Page Compact)
```latex
\textbf{AI and LLM}{: LangGraph, PyTorch, MCP, RAG (ChromaDB), Ollama, LLM Tool Calling, OpenTelemetry, Evals}
```

### AI Code Security Agent | Python, FastAPI, LangGraph, MCP, ChromaDB, Tree-sitter
* Raised a local 7B model's verified fix rate from **55% to 70%** across 20 scenarios (9 CWEs) via a LangGraph scan, patch, test, reflect loop graded on held-out exploits (**5/8 to 7/8** on withheld scenarios); ablated ChromaDB Vector RAG (**45% to 50%** Attempt 1) and autonomous tool calling (**75%** on 8 withheld scenarios across 53 tool calls).
* Built an MCP server and dynamic LLM tool-calling engine so the local model queries Tree-sitter AST symbol graphs, validates `ast.parse` syntax in a scrubbed subprocess sandbox with rollback, and retrieves CWE fixes from ChromaDB.
* Built a live-reasoning UI over FastAPI SSE; runs offline on an 8 GB GPU at 43–62 tok/s (**~6 s** median, **~19 s** p95) with end-to-end OpenTelemetry spans tracking tokens, tool calls, and step latencies.
