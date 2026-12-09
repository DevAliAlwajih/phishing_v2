# Benchmark corpus

Synthetic, labeled `.eml` files for measuring the checker. `labels.csv` is the ground truth
(`path,label,tier,notes`).

| Folder | Count | Purpose |
|---|---|---|
| `emails/phishing/` | 31 | label = phishing |
| `emails/legitimate/` | 28 | label = legitimate |
| `emails/edge/` | 13 | hostile/malformed files; `notes` says the expected safe behaviour |

Tiers (phishing and legitimate only):

- **easy** – obvious structural evidence (auth fail, Reply-To mismatch, link text != href, risky attachment) or clearly clean mail.
- **medium** – weaker evidence (SPF softfail, single signal).
- **hard** – phishing with *clean* headers and consistent links (needs content judgement), and legitimate mail that
  *looks* suspicious to naive rules (ESP click-tracking, mailing-list Reply-To, macro attachments, private-IP links).

## Limits (read before quoting numbers)

- The files are **synthetic**, written by hand/script with reserved example domains. Accuracy measured here
  says how the pipeline behaves on these patterns, not how it performs on real-world mail.
- 31 vs 28 samples is small: one file moves a percentage by ~3 points.
- Hard-tier phishing was written to defeat the header heuristics, so the heuristics-only result on that tier is
  low by construction. That is the gap the AI analyzer is meant to close.
