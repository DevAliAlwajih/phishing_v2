import type { BatchState, Row, ServerEvent } from "./types";

export type Action =
  | { type: "reset" }
  | { type: "upload_started"; filenames: string[] }
  | { type: "upload_failed"; error: string }
  | { type: "stream_failed"; error: string }
  | { type: "event"; event: ServerEvent };

export const initialState: BatchState = { phase: "idle", rows: [] };

/**
 * Events can arrive out of order across files and may be replayed after a
 * reconnect, so every update is keyed by file index and idempotent: a finished
 * row is never downgraded back to "running".
 */
export function reducer(state: BatchState, a: Action): BatchState {
  switch (a.type) {
    case "reset":
      return initialState;
    case "upload_started":
      return {
        phase: "uploading",
        rows: a.filenames.map<Row>((filename, index) => ({ index, filename, status: "waiting" })),
      };
    case "upload_failed":
      return { ...state, phase: "failed", error: a.error };
    case "stream_failed":
      // Keep results already received; only mark unfinished rows as lost.
      return {
        ...state,
        phase: "failed",
        error: a.error,
        rows: state.rows.map((r) =>
          r.status === "done" || r.status === "error" ? r : { ...r, status: "error", error: "connection lost" },
        ),
      };
    case "event":
      return applyEvent(state, a.event);
  }
}

function applyEvent(state: BatchState, e: ServerEvent): BatchState {
  switch (e.type) {
    case "batch_queued":
    case "batch_started":
      return { ...state, phase: "streaming" };
    case "file_started":
      return patch(state, e.index, (r) => (isTerminal(r) ? r : { ...r, status: "running" }));
    case "file_result":
      return patch(state, e.index, (r) => ({
        ...r,
        status: e.status === "error" ? "error" : "done",
        verdict: e.verdict,
        summary: e.summary,
        error: e.error,
        elapsedMs: e.elapsedMs,
      }));
    case "batch_done":
      return { ...state, phase: "finished", counts: e.counts };
  }
}

const isTerminal = (r: Row) => r.status === "done" || r.status === "error";

function patch(state: BatchState, index: number, fn: (r: Row) => Row): BatchState {
  if (index < 0 || index >= state.rows.length) return state; // ignore bogus index
  return { ...state, rows: state.rows.map((r) => (r.index === index ? fn(r) : r)) };
}
