
# Phishing v2 — Project Summary



**Phishing v2** is an email analysis system designed to detect phishing messages.

Users can upload up to **20 raw `.eml` files**. Each email is processed independently, and its verdict is displayed as soon as the analysis finishes.

### Technology Stack

- **Backend:** Go (Standard Library Only).
- **Frontend:** React + TypeScript + Vite.
- **AI:** Additional email content analysis.
- **SSE:** Real-time result streaming.

### Main Components

| Package | Responsibility |
|---|---|
| `emlparse` | Parses email headers, MIME content, links, and attachment metadata |
| `analysis` | Detects phishing using heuristics and AI |
| `pipeline` | Manages concurrent file processing |
| `api` | Handles file uploads and event streaming |
| `model` | Defines shared data structures |
| `benchmark` | Evaluates detection performance |

### Processing Workflow

1. Upload email files.
2. Validate file count and size.
3. Parse and analyze each email using local heuristics.
4. Add AI analysis when available.
5. Stream individual results to the frontend using SSE.

### Key Features

- Concurrent email processing.
- Per-file timeouts and fault isolation.
- Heuristic fallback when AI is unavailable.
- Secure handling of untrusted email content.
- Real-time frontend updates.
- Automated Backend and Frontend tests.

### Benchmark Results

- Dataset: 59 labeled emails.
- Additional security edge cases: 13.
- Heuristic Accuracy: **79.7%**.
- Phishing Recall: **64.5%**.
- False Positive Rate: **3.6%**.
- Real-model AI benchmark results are not included in the current report.

> **Note:** The benchmark uses a small synthetic dataset and does not represent real-world detection accuracy.

### Project Status

**Day 3 — Code Freeze**

The core implementation and tests are reported as complete. The main limitation is that sophisticated phishing emails with clean headers and consistent links are difficult to detect using heuristics alone.

---

## Final Overview

Phishing v2 combines **Go** for backend processing and concurrency, **React** for the user interface, and **heuristic rules plus AI** for phishing detection.

Its main engineering goals are secure email parsing, fault isolation, concurrent processing, and real-time result streaming.
