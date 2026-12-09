# QA Test Report — `D:\Training-Dask\phishing_v2`

## 1. Summary

- **Verdict:** **CONDITIONAL / PARTIAL PASS** (12 PASS, 0 FAIL, 3 BLOCKED, 1 NOT IMPLEMENTED)
- **Top 3 Findings:**
  1. **Benchmark Drift & AI False-Positive Rate (High):** `README.md` reports 79.7% accuracy / 3.6% FPR, whereas running `bench.exe` on the current code produces **78.0% accuracy / 7.1% FPR** (2 FPs). Pre-existing `benchmark/results/ai-run2.md` shows **57.1% FPR** under `heuristics+ai`.
  2. **Blocked Checks (Environment/Policy):** `go test -race` is blocked on Windows (no `gcc`/CGO); live `-ai` benchmark is blocked (external APIs not authorized); browser UI verification is blocked (`chrome_devtools` could not find `DevToolsActivePort`).
  3. **Backend Code Issues (Medium):** `Store.NewStore` leaks a `time.Tick` goroutine (`internal/api/batch.go`); `Server.create` buffers up to 41 MiB before checking `inflight` (`internal/api/handler.go`); `cmd/server/main.go` ignores `AI_RETRIES` and `AI_CONCURRENCY` from `.env`.

---

## 2. Environment

- **Go:** `go version go1.27.4 windows/amd64` (no `gcc`/CGO)
- **Node / npm:** `v22.14.0` / `10.9.2`
- **API Keys:** Present in `backend/.env` (`OPENROUTER_API_KEY`, `GROQ_API_KEY`), not called externally.

---

## 3. Step Table

| Step | Status | Evidence |
|---|---|---|
| STEP 0 - PREFLIGHT | **PASS** | `backend\cmd\bench\main.go`, `benchmark\labels.csv`, 72 `.eml` files, `frontend\package.json`, and `README.md` (`Day 3 — Code Freeze`) verified. |
| STEP 1 - CHECKS | **PASS** *(partial)* | `go test`, `go vet`, `FuzzParse` (230,197 execs, 0 crashes), `go build`, `tsc --noEmit`, `npm test` (25/25), `npm run build` **PASS**. `go test -race` **BLOCKED** (no CGO/`gcc`). Frontend `lint` **NOT IMPLEMENTED**. |
| STEP 2 - BENCHMARK | **PASS** *(heuristics)* / **BLOCKED** *(AI)* | `bench.exe` (59 labeled): **78.0% acc**, **90.9% prec**, **64.5% rec**, **7.1% FPR** (`suspicious+phishing`). Live `-ai` **BLOCKED** (external API policy). |
| STEP 3 - LIVE SERVER | **PASS** | `/api/health`, 1/20/21-file uploads, 42MB `413`, SSE `batch_queued`→`batch_done`, `Last-Event-ID` replay, and `429` rate limit verified via `qa\live_test.mjs`. |
| STEP 4 - FAULT ISOLATION | **PASS** *(mocked)* / **BLOCKED** *(live AI)* | `TestCombinedFallsBackOnHang`, `TestBreakerOpensAndSkipsUpstream`, `TestBreakerHalfOpenRecovers`, `TestBadFilesDoNotStallBatch` **PASS**. |
| STEP 5 - SECURITY | **PASS** | All 13 `edge/*.eml` files, path-traversal filename, and security headers (`CSP`, `nosniff`, `no-store`) verified via `qa\security_test.mjs`. |
| STEP 6 - UI | **BLOCKED** | `chrome_devtools` MCP failed to connect (`DevToolsActivePort` missing). Manual steps documented in `qa\QA_REPORT.md`. |
| STEP 7 - SKEPTIC CHECK | **PASS** | Code review completed (benchmark drift, `NewStore` ticker leak, `inflight` order, ignored `.env` AI settings, `Authentication-Results` trust). |

---

## 4. Not Tested / Blocked

- `go test -race` (requires CGO + `gcc` on Windows or WSL2/Linux)
- Live external AI benchmark (`bench.exe -ai`) & live AI fault isolation
- Automated browser UI verification (`DevToolsActivePort` unavailable)
- `gofmt`, `npm ci`, `npm audit` (not executed); frontend `lint` (script not implemented)

---

## 5. Artifacts

- Full detailed report: [QA_REPORT.md](file:///D:/Training-Dask/phishing_v2/qa/QA_REPORT.md)
- Concise summary: [REPORT.md](file:///D:/Training-Dask/phishing_v2/test-report/REPORT.md)
