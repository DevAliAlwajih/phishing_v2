// Package benchmark runs a labeled .eml corpus through the same pipeline the
// server uses and computes accuracy, precision, recall and false-positive rate.
package benchmark

import (
	"context"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"phishing_v2/internal/model"
	"phishing_v2/internal/pipeline"
)

type Sample struct {
	Path  string // relative to the corpus root, forward slashes
	Label string // phishing | legitimate | edge
	Tier  string // easy | medium | hard | -
	Notes string
}

type Result struct {
	Sample
	Status  model.Status
	Pred    model.Label
	Score   float64
	Source  string
	Err     string
	Elapsed time.Duration
}

// LoadLabels reads labels.csv (header: path,label,tier,notes).
func LoadLabels(csvPath string) ([]Sample, error) {
	f, err := os.Open(csvPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	recs, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(recs) < 2 || len(recs[0]) < 4 || recs[0][0] != "path" {
		return nil, fmt.Errorf("%s: unexpected header", csvPath)
	}
	var out []Sample
	for _, r := range recs[1:] {
		if len(r) < 4 {
			return nil, fmt.Errorf("%s: short row %v", csvPath, r)
		}
		switch r[1] {
		case "phishing", "legitimate", "edge":
		default:
			return nil, fmt.Errorf("%s: unknown label %q", csvPath, r[1])
		}
		out = append(out, Sample{Path: r[0], Label: r[1], Tier: r[2], Notes: r[3]})
	}
	return out, nil
}

// Run sends every sample through pipeline.Run (parse limits, per-file
// deadline, panic recovery and all) and returns one Result per sample, in
// the order of `samples`.
func Run(ctx context.Context, root string, samples []Sample, an model.Analyzer, cfg pipeline.Config) ([]Result, error) {
	files := make([]pipeline.File, len(samples))
	for i, s := range samples {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(s.Path)))
		if err != nil {
			return nil, err
		}
		files[i] = pipeline.File{Name: filepath.Base(s.Path), Data: data}
	}

	results := make([]Result, len(samples))
	var mu sync.Mutex
	pipeline.New(cfg, an).Run(ctx, files, func(e model.Event) {
		if e.Type != "file_result" {
			return
		}
		r := Result{Sample: samples[e.Index], Status: e.Status, Err: e.Error, Elapsed: time.Duration(e.Elapsed) * time.Millisecond}
		if e.Verdict != nil {
			r.Pred, r.Score, r.Source = e.Verdict.Label, e.Verdict.Score, e.Verdict.Source
		}
		mu.Lock()
		results[e.Index] = r
		mu.Unlock()
	})
	for i, r := range results { // a sample that never reported is a harness bug
		if r.Status == "" {
			return nil, fmt.Errorf("no result for %s", samples[i].Path)
		}
	}
	return results, nil
}
