import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { Results } from "./Results";
import type { Row } from "./types";

const done = (over: Partial<Row> = {}): Row => ({
  index: 0,
  filename: "a.eml",
  status: "done",
  verdict: { label: "phishing", score: 0.93, reasons: ["Reply-To differs"], source: "heuristics+ai" },
  summary: {
    from: "service@paypa1.example",
    replyTo: "x@evil.example",
    subject: "Verify",
    spf: "fail",
    dkim: "none",
    dmarc: "fail",
    linkCount: 2,
    linkMismatches: 1,
    attachments: 0,
  },
  ...over,
});

describe("Results", () => {
  it("shows live status for each state", () => {
    render(
      <Results
        rows={[
          { index: 0, filename: "w.eml", status: "waiting" },
          { index: 1, filename: "r.eml", status: "running" },
          { index: 2, filename: "e.eml", status: "error", error: "x" },
          done({ index: 3, filename: "d.eml" }),
        ]}
      />,
    );
    expect(screen.getByText("Queued")).toBeInTheDocument();
    expect(screen.getByText(/Analyzing/)).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
    expect(screen.getByText("Phishing · 93%")).toBeInTheDocument();
  });

  it("only lets finished rows be expanded", () => {
    render(<Results rows={[{ index: 0, filename: "w.eml", status: "waiting" }, done({ index: 1, filename: "d.eml" })]} />);
    expect(screen.getByRole("button", { name: /w\.eml/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /d\.eml/ })).toBeEnabled();
  });

  it("explains the evidence when expanded: reply-to, auth, links", async () => {
    render(<Results rows={[done()]} />);
    await userEvent.click(screen.getByRole("button", { name: /a\.eml/ }));
    expect(screen.getByText(/x@evil\.example/)).toHaveTextContent("different domain");
    expect(screen.getByText("SPF: fail")).toBeInTheDocument();
    expect(screen.getByText("DMARC: fail")).toBeInTheDocument();
    expect(screen.getByText(/1 show a different domain than they open/)).toBeInTheDocument();
    expect(screen.getByText("Reply-To differs")).toBeInTheDocument();
  });

  it("flags verdicts that fell back to heuristics", () => {
    const fallback = done({ verdict: { label: "safe", score: 0.05, reasons: [], source: "heuristics (AI unavailable: timeout)" } });
    render(<Results rows={[fallback]} />);
    expect(screen.getByText("No AI")).toBeInTheDocument();
  });

  it("does not show the No-AI tag when the AI contributed", () => {
    render(<Results rows={[done()]} />);
    expect(screen.queryByText("No AI")).not.toBeInTheDocument();
  });

  // Email content is attacker-controlled. It must render as inert text.
  it("renders hostile strings as text, never as markup", async () => {
    const evil = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>';
    const row = done({
      filename: evil + ".eml",
      verdict: { label: "phishing", score: 1, reasons: [evil], source: "heuristics" },
      summary: { ...done().summary!, subject: evil, from: evil, replyTo: evil },
    });
    const { container } = render(<Results rows={[row]} />);
    await userEvent.click(screen.getByRole("button", { expanded: false }));
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    expect(container.textContent).toContain("<img src=x");
    expect(container.querySelector("a")).toBeNull(); // email data is never turned into a link
  });
});
