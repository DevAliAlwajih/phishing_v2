# تقرير ما تم انجازه 
# Phishing v2

Upload up to 20 raw `.eml` files and watch a phishing verdict arrive for each one as soon as it finishes.

- Backend: Go (standard library only, no third-party deps) تم الانجاز
- Frontend: React + TypeScript (Day 2)
- Status: **Day 1** — parser, concurrent pipeline, HTTP + SSE API, heuristic analyzer

## Architecture

```
browser ──POST multipart──▶ api.create ──▶ Batch (append-only event log)
   ▲                            │                    ▲
   │                            ▼                    │ Publish(event)
   └──── GET /events (SSE) ◀── api.stream      pipeline.Run
         replay + live                          ├─ worker 1 ─┐
                                                ├─ worker 2 ─┼─▶ parse ─▶ analyze (own deadline)
                                                └─ worker N ─┘
```

| Package | Responsibility |
|---|---|
| `emlparse` | Bounded, side-effect-free parsing: headers, From/Reply-To/Return-Path, SPF/DKIM/DMARC from `Authentication-Results`, MIME walk, HTML `<a>` text-vs-href comparison, attachment metadata |
| `analysis` | Analyzers. `Heuristics` = explainable rule score. (Day 2: AI analyzer + combiner) |
| `pipeline` | Worker pool, per-file deadline, panic recovery, event emission |
| `api` | Upload limits, batch store, SSE streaming with resume |
| `model` | Shared types (`Verdict`, `Event`, `Analyzer` interface) |

### Why these choices

- **Two-step API (POST then GET events)** instead of one streaming POST: `EventSource` only does GET, and a separate stream lets the client reconnect and resume without re-uploading.
- **Append-only event log per batch**: a late or reconnecting client replays what it missed using `Last-Event-ID`. No per-subscriber state to leak.
- **One goroutine pool, one deadline per file**: a slow or dead AI call hurts only its own file. The analyzer runs in its own goroutine and the worker stops waiting at the deadline, so even an analyzer that ignores `ctx` cannot hold a worker.
- **Heuristics before AI**: headers/links/auth are cheap, deterministic and explainable; the AI adds judgement on wording. If the AI fails, the heuristic result still exists (wired up on Day  لليوم الثاني2).

## API & streaming contract

### `POST /api/batches`
`multipart/form-data`, repeated field `files` (1–20 `.eml` files, ≤ 2 MiB each).

| Result | Meaning |
|---|---|
| `202` `{"batchId","total","eventsUrl"}` | accepted, processing started |
| `400` | not multipart / no files / more than 20 files |
| `413` | total upload too large |
| `429` + `Retry-After` | too many batches running |

A single bad file never fails the request; it fails only its own `file_result`.

### `GET /api/batches/{id}/events`
`text/event-stream`. Each event has `id` (sequence number), `event` (type) and JSON `data`. Reconnect with `Last-Event-ID: <n>` to resume at `n+1`.

| `event` | When | Notable fields |
|---|---|---|
| `batch_queued` | accepted | `total` |
| `batch_started` | pipeline begins | `total` |
| `file_started` | a worker picks the file up | `index`, `filename` |
| `file_result` | file finished (terminal for that file) | `index`, `status` = `done`\|`error`, `verdict`, `summary`, `error`, `elapsedMs` |
| `batch_done` | all files terminal (always sent last) | `counts.done`, `counts.errored`, `elapsedMs` |

`verdict`: `{"label":"safe|suspicious|phishing","score":0..1,"reasons":[...],"source":"heuristics|ai|..."}`
Files complete **out of order**; use `index` to place them.
The stream closes after `batch_done`. Unknown batch → `404`.

## Security model (hostile `.eml` input)

| Threat | Control |
|---|---|
| Huge file / zip-bomb-style body | 2 MiB per file, 20-file cap, total body cap via `MaxBytesReader`, 256 KiB kept per body part |
| MIME nesting / part floods | depth ≤ 5, parts ≤ 50, reported as warnings not crashes |
| Giant base64 attachment | decoded only into `io.Discard` with a cap; attachments are never stored or opened |
| HTML/script payloads | HTML is never rendered or fetched; links are only read as text; the API serves JSON with CSP `default-src 'none'` |
| Header/log injection | control characters stripped from every header-derived string |
| Path traversal in filenames | `filepath.Base` + control-char stripping; files are never written to disk |
| Parser bug / panic | per-file `recover`; failure is that file's `error` event |
| Slow upload / connection hogging | `ReadHeaderTimeout`, `ReadTimeout`, bounded in-flight batches, 5-minute batch deadline |
| Memory growth | batches keep verdicts only (not raw bytes) and expire after 15 min |

`FuzzParse` is included: `go test ./internal/emlparse -fuzz FuzzParse -fuzztime 30s`.

## Run

```bash
# backend
cd backend
go test -race ./...
AI_API_KEY=sk-... go run ./cmd/server      # omit the key for heuristics only

# frontend (dev server proxies /api to :8080)
cd frontend
npm install
npm run dev                                 # http://localhost:5173
```

API by hand:

```bash
curl -s -F files=@a.eml -F files=@b.eml http://127.0.0.1:8080/api/batches
curl -sN http://127.0.0.1:8080/api/batches/<id>/events
```
## Frontend notes

- `reducer.ts` is a pure reducer keyed by file index. It is idempotent (replayed events after a reconnect are harmless) and never downgrades a finished row.
- `useBatch.ts` uses the browser `EventSource`, which reconnects automatically and sends `Last-Event-ID`; the server replays what was missed.
- `limits.ts` mirrors the server limits for quick feedback only; the server is the authority.

# يتبقى
## Roadmap

- **Day 3**: labeled `.eml` benchmark + reproducible accuracy / false-positive-rate script; Go and React tests; edge-case fixes; docs cleanup.
