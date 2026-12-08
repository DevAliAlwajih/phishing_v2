package main

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"phishing_v2/internal/analysis"
	"phishing_v2/internal/api"
	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/model"
	"phishing_v2/internal/pipeline"

	"github.com/joho/godotenv"
)

func main() {
	if err := godotenv.Load(); err != nil {
		log.Printf("No .env file loaded: %v", err)
	} // Load .env file if it exists
	addr := env("ADDR", "127.0.0.1:8080") // loopback by default

	// Budgets: AI (per file, all retries included) < pipeline file deadline,
	// so a dead provider yields a heuristic verdict, not a file-level error.
	fileTimeout := dur("FILE_TIMEOUT", 30*time.Second)
	aiBudget := dur("AI_BUDGET", 15*time.Second)
	if aiBudget >= fileTimeout {
		log.Fatalf("AI_BUDGET (%v) must be shorter than FILE_TIMEOUT (%v)", aiBudget, fileTimeout)
	}

	var ai model.Analyzer
	if key := os.Getenv("AI_API_KEY"); key != "" {
		ai = analysis.NewAI(analysis.AIConfig{
			BaseURL:       env("AI_BASE_URL", "https://openrouter.ai/api/v1"),
			APIKey:        key,
			Model:         env("AI_MODEL", "openai/gpt-4o-mini"),
			CallTimeout:   dur("AI_CALL_TIMEOUT", 8*time.Second),
			MaxRetries:    num("AI_RETRIES", 2),
			MaxConcurrent: num("AI_CONCURRENCY", 4),
		})
		log.Printf("AI analysis enabled (model %s)", env("AI_MODEL", "openai/gpt-4o-mini"))
	} else {
		log.Printf("AI_API_KEY not set: running with heuristics only")
	}

	pipe := pipeline.New(pipeline.Config{
		Workers:     num("WORKERS", 4),
		FileTimeout: fileTimeout,
		Limits:      emlparse.DefaultLimits,
	}, analysis.Combined{AI: ai, AIBudget: aiBudget})

	s := api.NewServer(pipe, emlparse.DefaultLimits, num("MAX_BATCHES", 4))
	s.Limiter = api.NewLimiter(num("RATE_PER_MIN", 10), num("RATE_BURST", 5))

	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second, // upload phase
		IdleTimeout:       60 * time.Second,
		// No WriteTimeout: SSE responses are long-lived by design.
	}
	log.Printf("listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func num(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func dur(k string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}
