import { useState, useCallback, useRef, useEffect } from 'react';
import type {
  VulnerabilityFinding,
  AgentStateStatus,
  AgentMode,
  StreamEvent,
  TraceSpan,
  TraceStats,
} from '../types/audit';

export interface StartAuditOptions {
  agentMode?: AgentMode;
  enableRag?: boolean;
}

export function useAuditStream() {
  const [status, setStatus] = useState<AgentStateStatus>('IDLE');
  const [logs, setLogs] = useState<string[]>([]);
  const [findings, setFindings] = useState<VulnerabilityFinding[]>([]);
  const [diffs, setDiffs] = useState<string[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<VulnerabilityFinding | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [traceId, setTraceId] = useState<string | null>(null);
  const [traceSpans, setTraceSpans] = useState<TraceSpan[]>([]);
  const [traceStats, setTraceStats] = useState<TraceStats | null>(null);
  const [error, setError] = useState<string | null>(null);

  const eventSourceRef = useRef<EventSource | null>(null);

  const fetchTraces = useCallback(async (targetTraceId?: string | null) => {
    try {
      const url = targetTraceId
        ? `/api/telemetry/traces?trace_id=${encodeURIComponent(targetTraceId)}`
        : '/api/telemetry/traces';
      const res = await fetch(url);
      if (!res.ok) return;
      const data = await res.json();
      setTraceSpans(data.spans || []);
      if (data.stats) {
        setTraceStats(data.stats);
      }
    } catch {
      // ignore offline trace polling error
    }
  }, []);

  const startAudit = useCallback(async (repoPath: string, options: StartAuditOptions = {}) => {
    const { agentMode = 'graph', enableRag = true } = options;

    setStatus('STARTED');
    setLogs([`🚀 Initializing audit session [${agentMode} | RAG=${enableRag ? 'ON' : 'OFF'}]: ${repoPath}...`]);
    setFindings([]);
    setDiffs([]);
    setSelectedFinding(null);
    setTraceId(null);
    setTraceSpans([]);
    setTraceStats(null);
    setError(null);

    if (eventSourceRef.current) {
      eventSourceRef.current.close();
    }

    try {
      const res = await fetch('/api/audit/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          repository_path: repoPath,
          agent_mode: agentMode,
          enable_rag: enableRag,
        }),
      });

      if (!res.ok) {
        throw new Error(`Failed to start audit: ${res.statusText}`);
      }

      const data = await res.json();
      const newSessionId = data.session_id;
      setSessionId(newSessionId);
      setStatus('SCANNING');

      const es = new EventSource(`/api/audit/stream/${newSessionId}`);
      eventSourceRef.current = es;

      const handleCompleted = (payload: StreamEvent) => {
        setStatus('COMPLETED');
        if (payload.findings) {
          setFindings(payload.findings);
          if (payload.findings.length > 0) {
            setSelectedFinding(payload.findings[0]);
          }
        }
        if (payload.diffs) {
          setDiffs(payload.diffs);
        }
        if (payload.trace_id) {
          setTraceId(payload.trace_id);
          void fetchTraces(payload.trace_id);
        }
        if (payload.trace_stats) {
          setTraceStats(payload.trace_stats);
        }
        es.close();
      };

      es.onmessage = (event) => {
        try {
          const payload: StreamEvent = JSON.parse(event.data);
          if (payload.type === 'log' && payload.message) {
            setLogs((prev) => [...prev, payload.message!]);
          } else if (payload.type === 'completed') {
            handleCompleted(payload);
          }
        } catch {
          // ignore non-json keepalive
        }
      };

      es.addEventListener('log', (event: MessageEvent) => {
        try {
          const payload: StreamEvent = JSON.parse(event.data);
          if (payload.message) {
            setLogs((prev) => [...prev, payload.message!]);
          }
        } catch {
          // fallback
        }
      });

      es.addEventListener('status_change', (event: MessageEvent) => {
        try {
          const payload: StreamEvent = JSON.parse(event.data);
          if (payload.status) {
            setStatus(payload.status as AgentStateStatus);
          }
          if (payload.message) {
            setLogs((prev) => [...prev, payload.message!]);
          }
        } catch {
          // fallback
        }
      });

      es.addEventListener('completed', (event: MessageEvent) => {
        try {
          const payload: StreamEvent = JSON.parse(event.data);
          handleCompleted(payload);
        } catch {
          // fallback
        }
      });

      es.addEventListener('error', (event) => {
        console.error('SSE Error:', event);
        es.close();
      });

    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error starting audit';
      setError(msg);
      setStatus('FAILED');
      setLogs((prev) => [...prev, `❌ Error: ${msg}`]);
    }
  }, [fetchTraces]);

  useEffect(() => {
    return () => {
      eventSourceRef.current?.close();
    };
  }, []);

  return {
    status,
    logs,
    findings,
    diffs,
    selectedFinding,
    setSelectedFinding,
    sessionId,
    traceId,
    traceSpans,
    traceStats,
    fetchTraces,
    error,
    startAudit,
  };
}
