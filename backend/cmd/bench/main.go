// Command bench scores the labeled corpus. Repeatable:
//
//	go run ./cmd/bench                         # heuristics only, deterministic
//	go run ./cmd/bench -ai                     # heuristics + configured AI providers
//
// AI providers use the same environment variables as cmd/server:
// OPENROUTER_API_KEY, OPENROUTER_MODEL, OPENROUTER_BASE_URL
// GROQ_API_KEY, GROQ_MODEL, GROQ_BASE_URL
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/joho/godotenv"

	"phishing_v2/internal/analysis"
	"phishing_v2/internal/benchmark"
	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/pipeline"
)

func main() {
	// Load .env just like the server does.
	// Existing process environment variables take precedence.
	_ = godotenv.Load()

	corpus := flag.String("corpus", "../benchmark", "corpus directory containing labels.csv")
	useAI := flag.Bool("ai", false, "also call configured AI providers")
	out := flag.String("out", "", "write the markdown report to this file (default: stdout)")
	workers := flag.Int("workers", 2, "parallel files (keep low for rate-limited free AI tiers)")
	flag.Parse()

	samples, err := benchmark.LoadLabels(filepath.Join(*corpus, "labels.csv"))
	if err != nil {
		fatal(err)
	}

	mode := "heuristics"
	comb := analysis.Combined{
		AIBudget: 20 * time.Second,
	}

	if *useAI {
		providers, providerNames := configuredProviders()

		if len(providers) == 0 {
			fatal(fmt.Errorf(
				"-ai requires at least one configured provider: OPENROUTER_API_KEY or GROQ_API_KEY",
			))
		}

		comb.AI = analysis.Fallback{
			Providers: providers,
		}

		mode = "heuristics+ai (" + strings.Join(providerNames, ", ") + ")"
	}

	results, err := benchmark.Run(
		context.Background(),
		*corpus,
		samples,
		comb,
		pipeline.Config{
			Workers:     *workers,
			FileTimeout: 40 * time.Second,
			Limits:      emlparse.DefaultLimits,
		},
	)
	if err != nil {
		fatal(err)
	}

	report := benchmark.Markdown(results, mode, time.Now())

	if *out == "" {
		fmt.Print(report)
		return
	}

	if err := os.WriteFile(*out, []byte(report), 0o644); err != nil {
		fatal(err)
	}

	fmt.Println("wrote", *out)
}

// configuredProviders builds AI providers using the same configuration
// and priority order as cmd/server.
func configuredProviders() ([]analysis.Provider, []string) {
	var providers []analysis.Provider
	var names []string

	// First priority: OpenRouter.
	if key := os.Getenv("OPENROUTER_API_KEY"); key != "" {
		modelName := env("OPENROUTER_MODEL", "openrouter/free")

		ai := analysis.NewAI(analysis.AIConfig{
			BaseURL:       env("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
			APIKey:        key,
			Model:         modelName,
			CallTimeout:   6 * time.Second,
			MaxRetries:    0,
			MaxConcurrent: 1,
		})

		providers = append(providers, analysis.Provider{
			Name:     "openrouter",
			Analyzer: ai,
		})

		names = append(names, "openrouter:"+modelName)
	}

	// Second priority: Groq.
	if key := os.Getenv("GROQ_API_KEY"); key != "" {
		modelName := os.Getenv("GROQ_MODEL")

		if modelName == "" {
			fmt.Fprintln(os.Stderr, "bench: GROQ_API_KEY is set but GROQ_MODEL is empty; skipping Groq")
		} else {
			ai := analysis.NewAI(analysis.AIConfig{
				BaseURL:       env("GROQ_BASE_URL", "https://api.groq.com/openai/v1"),
				APIKey:        key,
				Model:         modelName,
				CallTimeout:   6 * time.Second,
				MaxRetries:    0,
				MaxConcurrent: 1,
			})

			providers = append(providers, analysis.Provider{
				Name:     "groq",
				Analyzer: ai,
			})

			names = append(names, "groq:"+modelName)
		}
	}

	return providers, names
}

func env(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "bench:", err)
	os.Exit(1)
}
