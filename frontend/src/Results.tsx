import { useState } from "react";
import type { Row, Summary } from "./types";

// Every string below comes from an attacker-controlled email. React escapes
// text children, and we never use dangerouslySetInnerHTML or turn email data
// into hrefs, so nothing in a message can execute or navigate.

const LABEL_TEXT = { safe: "Safe", suspicious: "Suspicious", phishing: "Phishing" } as const;

export function Results({ rows }: { rows: Row[] }) {
  return (
    <ul className="rows">
      {rows.map((r) => (
        <ResultRow key={r.index} row={r} />
      ))}
    </ul>
  );
}

function ResultRow({ row }: { row: Row }) {
  const [open, setOpen] = useState(false);
  const canOpen = row.status === "done" || row.status === "error";

  return (
    <li className={`row ${row.status}`} data-testid="row">
      <button
        type="button"
        className="row-head"
        aria-expanded={open}
        disabled={!canOpen}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="fname" title={row.filename}>
          {row.filename}
        </span>
        <Status row={row} />
      </button>
      {open && canOpen && <Details row={row} />}
    </li>
  );
}

function Status({ row }: { row: Row }) {
  switch (row.status) {
    case "waiting":
      return <span className="badge muted-badge">Queued</span>;
    case "running":
      return (
        <span className="badge running">
          <span className="spinner" aria-hidden /> Analyzing…
        </span>
      );
    case "error":
      return <span className="badge error">Failed</span>;
    case "done":
      if (!row.verdict) return null;
      return (
        <span className="badges">
          {row.verdict.source.startsWith("heuristics (") && (
            <span className="badge muted-badge" title={row.verdict.source}>
              No AI
            </span>
          )}
          <span className={`badge ${row.verdict.label}`}>
            {LABEL_TEXT[row.verdict.label]} · {Math.round(row.verdict.score * 100)}%
          </span>
        </span>
      );
  }
}

function Details({ row }: { row: Row }) {
  const { verdict, summary, error } = row;
  return (
    <div className="details">
      {error && <p className="err-text">{error}</p>}
      {summary && <SummaryView s={summary} />}
      {verdict && (
        <>
          <h4>Why</h4>
          <ul className="reasons">
            {verdict.reasons.map((reason, i) => (
              <li key={i}>{reason}</li>
            ))}
          </ul>
          <p className="muted small">
            Source: {verdict.source}
            {row.elapsedMs !== undefined && ` · ${(row.elapsedMs / 1000).toFixed(1)}s`}
          </p>
        </>
      )}
    </div>
  );
}

const domain = (a?: string) => (a && a.includes("@") ? a.slice(a.lastIndexOf("@") + 1) : "");

function SummaryView({ s }: { s: Summary }) {
  const replyMismatch = !!s.replyTo && domain(s.replyTo) !== domain(s.from);
  return (
    <dl className="kv">
      <dt>Subject</dt>
      <dd>{s.subject || "(none)"}</dd>
      <dt>From</dt>
      <dd>{s.from || "(missing)"}</dd>
      {s.replyTo && (
        <>
          <dt>Reply-To</dt>
          <dd className={replyMismatch ? "warn" : ""}>
            {s.replyTo}
            {replyMismatch && " ⚠ different domain"}
          </dd>
        </>
      )}
      <dt>Auth</dt>
      <dd>
        <Auth name="SPF" v={s.spf} /> <Auth name="DKIM" v={s.dkim} /> <Auth name="DMARC" v={s.dmarc} />
      </dd>
      <dt>Links</dt>
      <dd className={s.linkMismatches ? "warn" : ""}>
        {s.linkCount}
        {s.linkMismatches > 0 && ` · ${s.linkMismatches} show a different domain than they open`}
      </dd>
      <dt>Attachments</dt>
      <dd>{s.attachments}</dd>
    </dl>
  );
}

function Auth({ name, v }: { name: string; v?: string }) {
  const cls = !v ? "none" : v === "pass" ? "pass" : "bad";
  return (
    <span className={`chip ${cls}`}>
      {name}: {v || "n/a"}
    </span>
  );
}
