import { describe, expect, it } from "vitest";
import { initialState, reducer } from "./reducer";
import type { Verdict, BatchState, ServerEvent } from "./types";

const ev = (e: Partial<ServerEvent> & Pick<ServerEvent, "type">): { type: "event"; event: ServerEvent } => ({
  type: "event",
  event: { seq: 0, index: 0, ...e },
});

const started = (): BatchState => reducer(initialState, { type: "upload_started", filenames: ["a.eml", "b.eml", "c.eml"] });
const verdict: Verdict = { label: "safe", score: 0.1, reasons: ["ok"], source: "heuristics" };

describe("reducer", () => {
  it("creates one waiting row per file on upload", () => {
    const s = started();
    expect(s.phase).toBe("uploading");
    expect(s.rows.map((r) => [r.filename, r.status])).toEqual([
      ["a.eml", "waiting"],
      ["b.eml", "waiting"],
      ["c.eml", "waiting"],
    ]);
  });

  it("applies results out of order, keyed by index", () => {
    let s = reducer(started(), ev({ type: "batch_started" }));
    s = reducer(s, ev({ type: "file_started", index: 2 }));
    s = reducer(s, ev({ type: "file_result", index: 2, status: "done", verdict }));
    expect(s.rows.map((r) => r.status)).toEqual(["waiting", "waiting", "done"]);
    expect(s.phase).toBe("streaming");
  });

  it("is idempotent: a replayed file_started never downgrades a finished row", () => {
    let s = reducer(started(), ev({ type: "file_result", index: 0, status: "done", verdict }));
    s = reducer(s, ev({ type: "file_started", index: 0 }));
    expect(s.rows[0].status).toBe("done");
    expect(s.rows[0].verdict).toEqual(verdict);
  });

  it("maps an error result to an error row with its message", () => {
    const s = reducer(started(), ev({ type: "file_result", index: 1, status: "error", error: "file too large" }));
    expect(s.rows[1]).toMatchObject({ status: "error", error: "file too large" });
  });

  it("ignores events with an out-of-range index", () => {
    const before = started();
    const after = reducer(before, ev({ type: "file_result", index: 99, status: "done", verdict }));
    expect(after.rows).toEqual(before.rows);
    expect(reducer(before, ev({ type: "file_result", index: -1, status: "done", verdict })).rows).toEqual(before.rows);
  });

  it("finishes with the server counts", () => {
    const s = reducer(started(), ev({ type: "batch_done", counts: { done: 2, errored: 1 } }));
    expect(s.phase).toBe("finished");
    expect(s.counts).toEqual({ done: 2, errored: 1 });
  });

  it("on stream failure keeps finished rows and marks unfinished ones lost", () => {
    let s = reducer(started(), ev({ type: "file_result", index: 0, status: "done", verdict }));
    s = reducer(s, { type: "stream_failed", error: "Lost connection" });
    expect(s.phase).toBe("failed");
    expect(s.rows[0].status).toBe("done");
    expect(s.rows[1]).toMatchObject({ status: "error", error: "connection lost" });
    expect(s.rows[2].status).toBe("error");
  });

  it("reset returns to the initial state", () => {
    expect(reducer(started(), { type: "reset" })).toEqual(initialState);
  });
});
