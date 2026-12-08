import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import type { Verdict, ServerEvent } from "./types";

// Minimal EventSource double: tests push server events by hand.
class FakeES {
  static CLOSED = 2;
  static instances: FakeES[] = [];
  readyState = 1;
  onerror: (() => void) | null = null;
  closed = false;
  listeners = new Map<string, (m: MessageEvent) => void>();
  constructor(public url: string) {
    FakeES.instances.push(this);
  }
  addEventListener(type: string, fn: (m: MessageEvent) => void) {
    this.listeners.set(type, fn);
  }
  close() {
    this.closed = true;
    this.readyState = FakeES.CLOSED;
  }
  push(e: Partial<ServerEvent> & Pick<ServerEvent, "type">) {
    act(() => this.listeners.get(e.type)!(new MessageEvent(e.type, { data: JSON.stringify({ seq: 0, index: 0, ...e }) })));
  }
}

const eml = (name: string) => new File(["From: a@b.example\r\n\r\nhi"], name, { type: "message/rfc822" });
const safe: Verdict = { label: "safe", score: 0.1, reasons: ["fine"], source: "heuristics" };
const phish: Verdict = { label: "phishing", score: 0.9, reasons: ["bad"], source: "heuristics+ai" };

async function pickAndStart(names: string[]) {
  const input = document.querySelector("input[type=file]") as HTMLInputElement;
  await userEvent.upload(input, names.map(eml));
  await userEvent.click(screen.getByRole("button", { name: /Analyze/ }));
}

describe("App streaming flow", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    FakeES.instances = [];
    vi.stubGlobal("EventSource", FakeES);
    fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ batchId: "b1", total: 3, eventsUrl: "/api/batches/b1/events" }), { status: 202 }),
    );
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("uploads every file under the 'files' field and shows verdicts as they arrive", async () => {
    render(<App />);
    await pickAndStart(["a.eml", "b.eml", "c.eml"]);

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/batches");
    const sent = (init.body as FormData).getAll("files") as File[];
    expect(sent.map((f) => f.name)).toEqual(["a.eml", "b.eml", "c.eml"]);

    await waitFor(() => expect(FakeES.instances).toHaveLength(1));
    const es = FakeES.instances[0];
    expect(es.url).toBe("/api/batches/b1/events");

    es.push({ type: "batch_started", total: 3 });
    es.push({ type: "file_started", index: 0, filename: "a.eml" });
    expect(screen.getAllByText(/Analyzing/)).toHaveLength(1);

    // c finishes first: results are placed by index, not arrival order
    es.push({ type: "file_result", index: 2, status: "done", verdict: phish });
    expect(screen.getByText(/1 of 3 done/)).toBeInTheDocument();
    expect(screen.getByText("Phishing · 90%")).toBeInTheDocument();
    expect(screen.getAllByText("Queued")).toHaveLength(1); // only b.eml is still waiting (a is running, c is done)

    es.push({ type: "file_result", index: 0, status: "done", verdict: safe });
    es.push({ type: "file_result", index: 1, status: "error", error: "not a valid .eml message" });
    es.push({ type: "batch_done", counts: { done: 2, errored: 1 } });

    expect(screen.getByText(/3 of 3 done/)).toBeInTheDocument();
    expect(screen.getByText(/1 failed/)).toBeInTheDocument();
    expect(es.closed).toBe(true);
    expect(screen.getByRole("button", { name: "New batch" })).toBeInTheDocument();
  });

  it("shows the server's message and Retry-After when the upload is rate limited", async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ error: "rate limit exceeded" }), { status: 429, headers: { "Retry-After": "7" } }),
    );
    render(<App />);
    await pickAndStart(["a.eml"]);
    expect(await screen.findByRole("alert")).toHaveTextContent("rate limit exceeded — try again in 7s");
    expect(FakeES.instances).toHaveLength(0);
  });

  it("keeps finished results and reports a lost connection", async () => {
    render(<App />);
    await pickAndStart(["a.eml", "b.eml"]);
    await waitFor(() => expect(FakeES.instances).toHaveLength(1));
    const es = FakeES.instances[0];
    es.push({ type: "file_result", index: 0, status: "done", verdict: safe });
    act(() => {
      es.readyState = FakeES.CLOSED;
      es.onerror?.();
    });
    expect(screen.getByRole("alert")).toHaveTextContent("Lost connection");
    expect(screen.getByText("Safe · 10%")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument(); // the unfinished one
  });

  it("does not report an error while EventSource is just reconnecting", async () => {
    render(<App />);
    await pickAndStart(["a.eml"]);
    await waitFor(() => expect(FakeES.instances).toHaveLength(1));
    const es = FakeES.instances[0];
    act(() => {
      es.readyState = 0; // CONNECTING: the browser retries on its own
      es.onerror?.();
    });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("lists rejected files with the reason and never uploads them", async () => {
    render(<App />);
    const input = document.querySelector("input[type=file]") as HTMLInputElement;
    fireEvent.change(input, { target: { files: [new File(["x"], "notes.txt"), eml("ok.eml")] } });
    expect(await screen.findByRole("alert")).toHaveTextContent("notes.txt: not an .eml file");
    await userEvent.click(screen.getByRole("button", { name: /Analyze 1 file$/ }));
    const sent = (fetchMock.mock.calls[0][1].body as FormData).getAll("files") as File[];
    expect(sent.map((f) => f.name)).toEqual(["ok.eml"]);
  });

  it("closes the stream when the component unmounts", async () => {
    const { unmount } = render(<App />);
    await pickAndStart(["a.eml"]);
    await waitFor(() => expect(FakeES.instances).toHaveLength(1));
    unmount();
    expect(FakeES.instances[0].closed).toBe(true);
  });
});
