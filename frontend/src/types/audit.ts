export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type FindingStatus = 'DETECTED' | 'PLANNING' | 'PATCHING' | 'VERIFYING' | 'RESOLVED' | 'FAILED';

export type AgentMode = 'graph' | 'tool_calling';

export interface VulnerabilityFinding {
  id: string;
  check_id: string;
  cwe_id: string | null;
  owasp_category: string | null;
  severity: Severity;
  file_path: string;
  line_start: number;
  line_end: number;
  col_start?: number | null;
  col_end?: number | null;
  message: string;
  code_snippet: string;
  suggested_fix_diff: string | null;
  status: FindingStatus;
  iterations_taken: number;
  test_stdout?: string | null;
}

export type AgentStateStatus = 'IDLE' | 'STARTED' | 'SCANNING' | 'PLANNING' | 'PATCHING' | 'TESTING' | 'COMPLETED' | 'FAILED';

export interface TraceSpan {
  name: string;
  trace_id: string;
  span_id: string;
  parent_span_id: string | null;
  start_time: number;
  end_time: number;
  duration_ms: number;
  status: string;
  attributes: Record<string, unknown>;
}

export interface TraceStats {
  total_spans: number;
  llm_calls: number;
  total_input_tokens: number;
  total_output_tokens: number;
  mean_tokens_per_sec: number;
  rag_queries: number;
  tool_calls: number;
  sandbox_runs: number;
  sandbox_time_ms: number;
}

export interface StreamEvent {
  type: string;
  message?: string;
  status?: string;
  findings?: VulnerabilityFinding[];
  diffs?: string[];
  trace_id?: string;
  trace_stats?: TraceStats;
  payload?: Record<string, unknown>;
}
