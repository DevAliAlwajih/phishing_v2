// Command bench scores the labeled corpus. Repeatable:
//
//	go run ./cmd/bench                       # heuristics only, deterministic
//	AI_API_KEY=... go run ./cmd/bench -ai    # heuristics + AI (non-deterministic)
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"phishing_v2/internal/analysis"
	"phishing_v2/internal/benchmark"
	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/model"
	"phishing_v2/internal/pipeline"
)

func main() {
	corpus := flag.String("corpus", "../benchmark", "corpus directory containing labels.csv")
	useAI := flag.Bool("ai", false, "also call the AI (needs AI_API_KEY; same AI_* variables as the server)")
	out := flag.String("out", "", "write the markdown report to this file (default: stdout)")
	workers := flag.Int("workers", 2, "parallel files (keep low for rate-limited free AI tiers)")
	flag.Parse()

	samples, err := benchmark.LoadLabels(filepath.Join(*corpus, "labels.csv"))
	if err != nil {
		fatal(err)
	}

	mode := "heuristics"
	comb := analysis.Combined{AIBudget: 20 * time.Second}
	if *useAI {
		key := os.Getenv("AI_API_KEY")
		if key == "" {
			fatal(fmt.Errorf("-ai needs AI_API_KEY"))
		}
		modelName := env("AI_MODEL", "openai/gpt-4o-mini")
		var ai model.Analyzer = analysis.NewAI(analysis.AIConfig{
			BaseURL: env("AI_BASE_URL", "https://openrouter.ai/api/v1"), APIKey: key, Model: modelName,
			CallTimeout: 10 * time.Second, MaxRetries: 2, MaxConcurrent: *workers,
		})
		comb.AI = ai
		mode = "heuristics+ai (" + modelName + ")"
	}

	results, err := benchmark.Run(context.Background(), *corpus, samples, comb, pipeline.Config{
		Workers: *workers, FileTimeout: 40 * time.Second, Limits: emlparse.DefaultLimits,
	})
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

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fatal(err error) { fmt.Fprintln(os.Stderr, "bench:", err); os.Exit(1) }
