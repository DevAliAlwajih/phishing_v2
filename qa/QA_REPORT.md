# QA Report — Phishing v2 Checker

- **Project Root:** `D:\Training-Dask\phishing_v2`
- **Date:** 2026-12-09
- **OS / Toolchain:** Windows (`go1.27.4 windows/amd64`, Node `v22.14.0`, npm `10.9.2`, no `gcc`/CGO)
- **Overall QA Status:** **CONDITIONAL / PARTIAL PASS** (Core backend, frontend unit tests/build, deterministic heuristics benchmark, live API/SSE, and security edge-case tests **PASS**; Race detector, Live AI benchmark, and Browser UI automation are **BLOCKED**; Frontend lint script is **NOT IMPLEMENTED**).

---

## Summary Counts

| Status | Count | Items |
|---|---:|---|
| **PASS** | 12 | `go test`, `go vet`, `FuzzParse`, `go build server`, `go build bench`, `npm run typecheck`, `npm test` (25 tests), `npm run build`, deterministic heuristics benchmark (59 labeled + 13 edge), live API & SSE suite, rate limiting (`429`), 13 edge-case & security tests |
| **FAIL** | 0 | None (0 executed test failures; discrepancies & code issues documented in Sections 8, 12, 13) |
| **BLOCKED** | 3 | `go test -race` (no CGO/`gcc` on Windows), live `-ai` benchmark & live AI fault-isolation (external paid/keyed APIs not authorized), browser UI verification (`chrome_devtools` MCP could not find Chrome `DevToolsActivePort`) |
| **NOT IMPLEMENTED** | 1 | Frontend `lint` script in `frontend/package.json` |
| **NOT TESTED** | 0 | All remaining unblocked stages were executed |

---

## 1. Project Structure Verified

Verified directly at `D:\Training-Dask\phishing_v2`:

- **Backend (`backend/`):**
  - `go.mod` (`module phishing_v2`, `go 1.22`, `github.com/joho/godotenv v1.5.1`)
  - `cmd/server/main.go` (HTTP + SSE server)
  - `cmd/bench/main.go` (benchmark CLI)
  - `internal/emlparse/` (`parse.go`, `links.go`, `parse_test.go` with `FuzzParse`)
  - `internal/analysis/` (`heuristics.go`, `ai.go`, `combined.go`, `fallback.go`, `heuristics_test.go`, `ai_test.go`)
  - `internal/pipeline/` (`pipeline.go`, `pipeline_test.go`)
  - `internal/api/` (`handler.go`, `batch.go`, `ratelimit.go`, `handler_test.go`, `ratelimit_test.go`)
  - `internal/benchmark/` (`corpus.go`, `metrics.go`, `benchmark_test.go`)
  - `internal/model/model.go`
  - `.env` (contains `OPENROUTER_*`, `GROQ_*`, `AI_BUDGET`, `AI_CALL_TIMEOUT`, `AI_RETRIES`, `AI_CONCURRENCY`)
- **Frontend (`frontend/`):**
  - `package.json` (`react ^18.3.1`, `vite ^7.3.8`, `typescript ~5.6.3`, `vitest ^5.1.2`)
  - Scripts: `dev`, `build`, `typecheck`, `test`, `test:watch` (no `lint` script)
  - `src/`: `App.tsx`, `Dropzone.tsx`, `Results.tsx`, `useBatch.ts`, `reducer.ts`, `limits.ts`, `types.ts`, `main.tsx`, `styles.css`, `test-setup.ts`, plus 4 test files (`App.test.tsx`, `Results.test.tsx`, `limits.test.ts`, `reducer.test.ts`).
- **Benchmark (`benchmark/`):**
  - `labels.csv` (59 labeled emails: 31 `phishing`, 28 `legitimate`)
  - `emails/phishing/` (31 `.eml`), `emails/legitimate/` (28 `.eml`), `emails/edge/` (13 `.eml`)
  - `results/`: `heuristics-baseline.md`, `heuristics-after-fixes.md`, `ai-run1.md`, `ai-run2.md`
- **Git Working Tree (`git status --short`):**
  - Untracked: `benchmark/results/ai-run1.md`, `benchmark/results/ai-run2.md`, `eml/`, `test-report/` (all preserved untouched).

---

## 2–4. Exact Commands Executed, Working Directories, and Exit Codes

| # | Command | Working Directory | Exit Code | Status |
|---|---|---|---:|---|
| 1 | `go test -count=1 -p 1 ./...` | `D:\Training-Dask\phishing_v2\backend` | `0` | **PASS** |
| 2 | `go vet ./...` | `D:\Training-Dask\phishing_v2\backend` | `0` | **PASS** |
| 3 | `go test -list 'Fuzz' ./...` | `D:\Training-Dask\phishing_v2\backend` | `0` | **PASS** |
| 4 | `go test -race -count=1 -p 1 ./...` | `D:\Training-Dask\phishing_v2\backend` | `2` | **BLOCKED** |
| 5 | `go test -fuzz=FuzzParse -fuzztime=5s ./internal/emlparse` | `D:\Training-Dask\phishing_v2\backend` | `1` *(test itself printed `PASS`; Windows temp `emlparse.test.exe` unlink lock)* | **PASS** |
| 6 | `go build -o 'D:\Training-Dask\phishing_v2\qa\bin\server.exe' ./cmd/server` | `D:\Training-Dask\phishing_v2\backend` | `0` | **PASS** |
| 7 | `go build -o 'D:\Training-Dask\phishing_v2\qa\bin\bench.exe' ./cmd/bench` | `D:\Training-Dask\phishing_v2\backend` | `0` | **PASS** |
| 8 | `npm run typecheck` | `D:\Training-Dask\phishing_v2\frontend` | `0` | **PASS** |
| 9 | `npm test` (`vitest run`) | `D:\Training-Dask\phishing_v2\frontend` | `0` | **PASS** |
| 10 | `npm run build` (`tsc --noEmit && vite build`) | `D:\Training-Dask\phishing_v2\frontend` | `0` | **PASS** |
| 11 | `..\qa\bin\bench.exe -corpus ..\benchmark -out ..\qa\heuristics-bench.md` | `D:\Training-Dask\phishing_v2\backend` | `0` | **PASS** |
| 12 | `go test -v ./internal/analysis ./internal/benchmark ./internal/pipeline ./internal/api ./internal/emlparse` | `D:\Training-Dask\phishing_v2\backend` | `0` | **PASS** |
| 13 | `node .\live_test.mjs` | `D:\Training-Dask\phishing_v2\qa` | `0` | **PASS** |
| 14 | `node .\security_test.mjs` | `D:\Training-Dask\phishing_v2\qa` | `0` | **PASS** |

---

## 5. Tests Passed

- **Backend Go Tests (`go test -count=1 -p 1 ./...`):** All 5 tested packages passed (`internal/analysis`, `internal/api`, `internal/benchmark`, `internal/emlparse`, `internal/pipeline`).
  - `internal/analysis`: 13 tests passed (including `TestAISuccess`, `TestAIRetriesOn429`, `TestAIRejectsBadOutput`, `TestScoreClampedAndReasonsCapped`, `TestCombinedFallsBackOnHang`, `TestBreakerOpensAndSkipsUpstream`, `TestBreakerHalfOpenRecovers`, `TestPromptInjectionContained`, `TestMergeKeepsHeaderEvidence`, `TestPhishingScoresHigh`, `TestLegitScoresSafe`, `TestMissingFromIsNotSafe`, `TestMailingListRoutingDoesNotDoubleCount`).
  - `internal/api`: 8 tests passed (`TestUploadAndStream`, `TestTooManyFiles`, `TestReplayWithLastEventID`, `TestUnknownBatch`, `TestOversizedUploadRejected`, `TestRateLimitReturns429`, `TestLimiterBurstThenRefill`, `TestLimiterBoundedMemory`).
  - `internal/benchmark`: 5 tests passed (`TestMetricsMath`, `TestLoadLabelsRejectsBadInput`, `TestCorpusHeuristicsRegression`, `TestEdgeFilesAreHandledSafely`, `TestEdgeParserDetails`).
  - `internal/emlparse`: 8 unit tests + `FuzzParse/seed#0` passed; `go test -fuzz=FuzzParse -fuzztime=5s` executed **230,197** fuzz inputs (70 new interesting) with **0 crashes**.
  - `internal/pipeline`: 3 tests passed (`TestBadFilesDoNotStallBatch`, `TestStreamsIncrementally`, `TestCancelStopsScheduling`).
- **Frontend Tests (`npm test`):** 4 test files, **25 tests passed** (`limits.test.ts` 5, `Results.test.tsx` 6, `App.test.tsx` 6, `reducer.test.ts` 8). `npm run typecheck` and `npm run build` both exited `0`.

---

## 6. Tests Failed

- **0** executed tests failed.

---

## 7. Tests Blocked and Why

1. **`go test -race -count=1 -p 1 ./...` — BLOCKED:**
   - Error: `go: -race requires cgo; enable cgo by setting CGO_ENABLED=1` (exit code 2); `Get-Command gcc` returned nothing.
   - Recommendation: Install MinGW-w64 (`gcc`) on Windows and set `CGO_ENABLED=1`, or run `go test -race -count=1 -p 1 ./...` inside WSL2 / Linux CI.
2. **Live External AI Benchmark (`bench.exe -ai`) & Live AI Fault-Isolation — BLOCKED:**
   - Calling external AI APIs (OpenRouter / Groq) requires explicit authorization; mocked AI unit tests in `internal/analysis/ai_test.go` (`TestAIRetriesOn429`, `TestAIRejectsBadOutput`, `TestCombinedFallsBackOnHang`, `TestBreakerOpensAndSkipsUpstream`, `TestBreakerHalfOpenRecovers`) were executed and **PASS**.
3. **Browser-Based UI Verification — BLOCKED:**
   - `chrome_devtools` MCP failed to connect: `Could not find DevToolsActivePort for chrome at C:\Users\yezen\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`.
   - Manual verification steps are provided in Section 11.

---

## 8. Benchmark Results (Observed Heuristics Run)

Executed `D:\Training-Dask\phishing_v2\qa\bin\bench.exe -corpus ..\benchmark -out ..\qa\heuristics-bench.md` on 2026-12-09 11:36 UTC.
Dataset: **59 labeled emails** (31 `phishing`, 28 `legitimate`; + 13 `edge` files not scored).

### Policy: Flag `suspicious` + `phishing`

| Tier | n | Accuracy | Precision | Recall | F1 | FPR | TP | FP | TN | FN | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 59 | 78.0% | 90.9% | 64.5% | 75.5% | 7.1% | 20 | 2 | 26 | 11 | 0 |
| easy | 28 | 100.0% | 100.0% | 100.0% | 100.0% | 0.0% | 12 | 0 | 16 | 0 | 0 |
| medium | 8 | 100.0% | 100.0% | 100.0% | 100.0% | 0.0% | 8 | 0 | 0 | 0 | 0 |
| hard | 23 | 43.5% | 0.0% | 0.0% | 0.0% | 16.7% | 0 | 2 | 10 | 11 | 0 |

- False Positives (2): `emails/legitimate/017-esp-tracked-links.eml` (score 0.45), `emails/legitimate/028-docs-share-real.eml` (score 0.45).
- Missed Phishing (11): all 11 `hard`-tier phishing emails (`021` through `031`).

### Policy: Flag `phishing` only

| Tier | n | Accuracy | Precision | Recall | F1 | FPR | TP | FP | TN | FN | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 59 | 76.3% | 100.0% | 54.8% | 70.8% | 0.0% | 17 | 0 | 28 | 14 | 0 |

> **Discrepancy Note:** `README.md` (lines 49–51) and `benchmark/results/heuristics-after-fixes.md` report **79.7% Accuracy** and **3.6% FPR** (1 FP). The current compiled binary produces **78.0% Accuracy** and **7.1% FPR** (2 FPs).
> **AI Benchmark Note:** Live `-ai` was not run (blocked by external API policy). Pre-existing `benchmark/results/ai-run2.md` recorded 69.5% accuracy and 57.1% FPR (`suspicious+phishing`), indicating AI prompt/merge tuning is still needed.

---

## 9. Live Server, API, SSE, and Performance Results

Tested against live `qa\bin\server.exe` (heuristics-only, `WORKERS=4`) via `qa\live_test.mjs`:

- `GET /api/health` → `200 ok` (**PASS**)
- `GET /api/batches/nonexistent123/events` → `404 {"error":"unknown batch"}` (**PASS**)
- Invalid multipart (`application/json`) → `400 {"error":"expected multipart/form-data"}` (**PASS**)
- Empty `files` field → `400 {"error":"no files in field \"files\""}` (**PASS**)
- 21 files (> max 20) → `400 {"error":"too many files (max 20)"}` (**PASS**)
- Oversized single file (`03-huge-3mb.eml`, 3 MB) → `202` accepted, SSE `file_result` `status=error`, `error="file too large"` (**PASS**)
- Oversized total upload (42 MB > 41 MiB cap) → `413 {"error":"upload too large"}` (**PASS**)
- 1 valid EML → `202`, SSE sequence `0:batch_queued`, `1:batch_started`, `2:file_started`, `3:file_result`, `4:batch_done` (**PASS**)
- SSE reconnect with `Last-Event-ID: 1` → replayed `2:file_started`, `3:file_result`, `4:batch_done` (**PASS**)
- 20 valid EMLs (`WORKERS=4`) → `202`, total wall-clock `21ms`, 20 `file_started`, 20 `file_result`, `outOfOrder=true`, `batch_done=true` (**PASS**)
- Per-IP rate limiting (`RATE_PER_MIN=10`, `RATE_BURST=5`, 7 rapid POSTs) → `202, 202, 202, 202, 202, 429, 429` (**PASS**)

---

## 10. Security and Edge-Case Findings

Tested all 13 `benchmark/emails/edge/*.eml` files + adversarial uploads via `qa\security_test.mjs`:

- Security headers verified on responses: `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`, `Cache-Control: no-store`.
- `01-empty.eml` & `02-binary-garbage.eml` → `status=error`, `error="not a valid .eml message"`.
- `03-huge-3mb.eml` → `status=error`, `error="file too large"`.
- `04-mime-nesting-bomb.eml`, `05-part-flood.eml`, `06-big-base64-attachment.eml`, `13-deep-line.eml` → parsed safely without panic/OOM/hang (`status=done`, `safe`, score `0.05`).
- `07-prompt-injection.eml` → `phishing`, score `0.65`.
- `08-header-control-chars.eml`, `09-traversal-filename.eml`, `12-script-in-html.eml` → `safe`, score `0.05` (React escapes text children; no `dangerouslySetInnerHTML`).
- `10-rtl-filename-spoof.eml` → `suspicious`, score `0.30`; `11-no-from.eml` → `suspicious`, score `0.35`.
- Multipart filename `../../etc/passwd\x00.eml` → rejected by Go MIME header parser (`400 malformed MIME header line`).

---

## 11. Browser Verification Results

- **Status:** **BLOCKED** (`chrome_devtools` MCP could not connect to Chrome `DevToolsActivePort`).
- **Manual Verification Steps:**
  1. Start backend (heuristics-only or with `.env`): `cd D:\Training-Dask\phishing_v2\backend; go run ./cmd/server`
  2. Start frontend: `cd D:\Training-Dask\phishing_v2\frontend; npm run dev`
  3. Open `http://localhost:5173` in Chrome.
  4. Drag/select 3 `.eml` files (`001-paypal-lookalike.eml`, `001-newsletter.eml`, `01-empty.eml`), click `Analyze 3 files`, verify live SSE updates (`Phishing`, `Safe`, `Failed`), progress bar, and `New batch` button.
  5. Test selecting 21 files (verify 20-file limit rejection notice) and mobile viewport (`375x812`) with DevTools Console/Network open.

---

## 12. Independent Skeptic Review Findings

1. **[High] README vs. Actual Benchmark Drift & AI False-Positive Rate**
   - `README.md` (lines 49–51) states **79.7% accuracy / 3.6% FPR**; actual `bench.exe` run yields **78.0% accuracy / 7.1% FPR**. Pre-existing `benchmark/results/ai-run2.md` shows **57.1% FPR** (`suspicious+phishing`).
   - Fix: Re-tune heuristic/AI scoring & merge weights, and update `README.md` after final tuning.
2. **[Medium] `Store.NewStore` Leaks a Ticker Goroutine & Has No Max-Batch Cap**
   - `backend/internal/api/batch.go:70-84` (`NewStore`): `go func() { for range time.Tick(time.Minute) { ... } }()` cannot be stopped, and `Store.m` has no entry cap.
   - Fix: Pass a `context.Context` (or `Close()` method) using `time.NewTicker`, and enforce a max-batches cap in `Store`.
3. **[Medium] `Server.create` Buffers Up to 41 MiB Before Checking `s.inflight`**
   - `backend/internal/api/handler.go:68-93` (`create`): `readFiles` reads the full multipart body before attempting `s.inflight <- struct{}{}`.
   - Fix: Check `s.inflight` availability (or reserve slot before reading body, releasing on read error).
4. **[Medium] `cmd/server/main.go` Ignores `AI_RETRIES` and `AI_CONCURRENCY` from `.env`**
   - `backend/cmd/server/main.go:44-45,64-65`: Hardcodes `MaxRetries: 0` and `MaxConcurrent: 1`, ignoring `AI_RETRIES` and `AI_CONCURRENCY` defined in `backend/.env`.
   - Fix: Read `num("AI_RETRIES", 0)` and `num("AI_CONCURRENCY", 1)` from env.
5. **[Medium] `emlparse.Parse` Trusts First `Authentication-Results` Header**
   - `backend/internal/emlparse/parse.go:110-113`: `lower1(spfRe, authHdr)` takes the first regex match; a sender-prepended forged `Authentication-Results: spf=pass` header can mask downstream `fail` headers.
   - Fix: Document trust boundary clearly or inspect all matches (preferring `fail`/`softfail` over `pass` when conflicting headers exist).
6. **[Low] Dead Slice Expression in `analysis.AI.renderEmail`**
   - `backend/internal/analysis/ai.go:219`: `strings.ReplaceAll(b.String(), "</email>", "<\u200b/email>")[:0] + fixClose(b.String())` allocates and discards a string before calling `fixClose`.
   - Fix: `return fixClose(b.String())`.

---

## 13. Missing Task Requirements

- **Frontend `lint` script:** `frontend/package.json` has no `lint` script (`NOT IMPLEMENTED`).
- **Windows CGO/GCC for `-race`:** Not installed (`BLOCKED`).
- **Live AI Benchmark & Browser UI Verification:** Blocked by external API authorization and Chrome DevTools connection (`BLOCKED`).

---

## 14. Recommended Fixes Ordered by Priority

1. **P1 (High):** Tune AI prompt / `Combined.merge` weights to reduce `heuristics+ai` false-positive rate (from 57.1% in `ai-run2.md`), and reconcile `README.md` benchmark numbers with current `bench.exe` output (78.0% acc / 7.1% FPR).
2. **P2 (Medium):** Wire `AI_RETRIES` and `AI_CONCURRENCY` in `backend/cmd/server/main.go`.
3. **P2 (Medium):** Reserve `s.inflight` before buffering 41 MiB in `api.Server.create`, and add `Stop()`/context + max-size cap to `api.Store`.
4. **P2 (Medium):** Handle conflicting `Authentication-Results` headers defensively in `emlparse.Parse`.
5. **P3 (Low):** Remove dead `ReplaceAll(...)[:0]` in `analysis.AI.renderEmail`, and add an ESLint `lint` script to `frontend/package.json`.
