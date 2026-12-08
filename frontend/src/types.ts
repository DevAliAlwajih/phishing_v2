// Mirrors backend/internal/model (see README "Streaming contract").
export type Label = "safe" | "suspicious" | "phishing";

export interface Verdict {
  label: Label;
  score: number;
  reasons: string[];
  source: string;
}

export interface Summary {
  from: string;
  replyTo?: string;
  subject: string;
  spf?: string;
  dkim?: string;
  dmarc?: string;
  linkCount: number;
  linkMismatches: number;
  attachments: number;
}

export type ServerEventType =
  | "batch_queued"
  | "batch_started"
  | "file_started"
  | "file_result"
  | "batch_done";

export interface ServerEvent {
  seq: number;
  type: ServerEventType;
  index: number;
  filename?: string;
  status?: "queued" | "running" | "done" | "error";
  verdict?: Verdict;
  summary?: Summary;
  error?: string;
  total?: number;
  counts?: { done: number; errored: number };
  elapsedMs?: number;
}

export type RowStatus = "waiting" | "running" | "done" | "error";

export interface Row {
  index: number;
  filename: string;
  status: RowStatus;
  verdict?: Verdict;
  summary?: Summary;
  error?: string;
  elapsedMs?: number;
}

export interface BatchState {
  phase: "idle" | "uploading" | "streaming" | "finished" | "failed";
  rows: Row[];
  error?: string;
  counts?: { done: number; errored: number };
}
