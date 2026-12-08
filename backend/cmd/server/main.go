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

	var providers []analysis.Provider

	// Primary: OpenRouter
	if key := os.Getenv("OPENROUTER_API_KEY"); key != "" {
		providers = append(providers, analysis.Provider{
			Name: "openrouter",
			Analyzer: analysis.NewAI(analysis.AIConfig{
				BaseURL:       env("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
				APIKey:        key,
				Model:         env("OPENROUTER_MODEL", "openrouter/free"),
				CallTimeout:   dur("AI_CALL_TIMEOUT", 6*time.Second),
				MaxRetries:    0,
				MaxConcurrent: 1,
			}),
		})
	}

	// Fallback: Groq
	if key := os.Getenv("GROQ_API_KEY"); key != "" {
		groqModel := os.Getenv("GROQ_MODEL")

		if groqModel == "" {
			log.Printf("GROQ_API_KEY exists but GROQ_MODEL is empty")
		} else {
			providers = append(providers, analysis.Provider{
				Name: "groq",
				Analyzer: analysis.NewAI(analysis.AIConfig{
					BaseURL:       env("GROQ_BASE_URL", "https://api.groq.com/openai/v1"),
					APIKey:        key,
					Model:         groqModel,
					CallTimeout:   dur("AI_CALL_TIMEOUT", 6*time.Second),
					MaxRetries:    0,
					MaxConcurrent: 1,
				}),
			})
		}
	}

	var ai model.Analyzer

	if len(providers) > 0 {
		ai = analysis.Fallback{
			Providers: providers,
		}
		log.Printf("AI analysis enabled with %d provider(s)", len(providers))
	} else {
		log.Printf("No AI API keys configured: running with heuristics only")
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
