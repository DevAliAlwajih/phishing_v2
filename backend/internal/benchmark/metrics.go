package benchmark

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"phishing_v2/internal/model"
)

// Policy decides which verdicts count as "flagged" (a positive prediction).
type Policy struct {
	Name    string
	Flagged func(model.Label) bool
}

var (
	// ReviewPolicy: suspicious OR phishing is flagged. For a security tool a
	// "suspicious" mail should reach a human, so this is the primary view.
	ReviewPolicy = Policy{"flag suspicious + phishing", func(l model.Label) bool { return l != model.LabelSafe }}
	// StrictPolicy: only an explicit "phishing" verdict counts.
	StrictPolicy = Policy{"flag phishing only", func(l model.Label) bool { return l == model.LabelPhishing }}
)

// Confusion counts, with positive = phishing. Errors are files the pipeline
// could not analyze; they are reported but not forced into the matrix.
type Confusion struct{ TP, FP, TN, FN, Errors int }

func (c Confusion) Total() int { return c.TP + c.FP + c.TN + c.FN }

func ratio(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}
func (c Confusion) Accuracy() float64  { return ratio(c.TP+c.TN, c.Total()) }
func (c Confusion) Precision() float64 { return ratio(c.TP, c.TP+c.FP) }
func (c Confusion) Recall() float64    { return ratio(c.TP, c.TP+c.FN) }

// FPR is the false-positive rate: legitimate mail wrongly flagged.
func (c Confusion) FPR() float64 { return ratio(c.FP, c.FP+c.TN) }

// Evaluate returns confusion matrices for "all" and for every tier.
// Edge samples are ignored (they test safety, not accuracy).
func Evaluate(rs []Result, p Policy) map[string]Confusion {
	out := map[string]Confusion{}
	add := func(key string, r Result) {
		c := out[key]
		switch {
		case r.Status != model.StatusDone:
			c.Errors++
		case r.Label == "phishing" && p.Flagged(r.Pred):
			c.TP++
		case r.Label == "phishing":
			c.FN++
		case p.Flagged(r.Pred):
			c.FP++
		default:
			c.TN++
		}
		out[key] = c
	}
	for _, r := range rs {
		if r.Label == "edge" {
			continue
		}
		add("all", r)
		add(r.Tier, r)
	}
	return out
}

// Mistakes lists misclassified samples under a policy.
func Mistakes(rs []Result, p Policy) (missed, falseAlarms []Result) {
	for _, r := range rs {
		if r.Label == "edge" || r.Status != model.StatusDone {
			continue
		}
		flagged := p.Flagged(r.Pred)
		if r.Label == "phishing" && !flagged {
			missed = append(missed, r)
		}
		if r.Label == "legitimate" && flagged {
			falseAlarms = append(falseAlarms, r)
		}
	}
	return
}

func pct(f float64) string { return fmt.Sprintf("%.1f%%", f*100) }

// Markdown renders a report. mode is e.g. "heuristics" or "heuristics+ai (model x)".
func Markdown(rs []Result, mode string, when time.Time) string {
	var b strings.Builder
	counts := map[string]int{}
	for _, r := range rs {
		counts[r.Label]++
	}
	fmt.Fprintf(&b, "# Benchmark report\n\n- Mode: **%s**\n- Date: %s\n- Corpus: %d phishing, %d legitimate (+%d edge files, not scored)\n\n",
		mode, when.UTC().Format("2006-01-02 15:04 UTC"), counts["phishing"], counts["legitimate"], counts["edge"])

	for _, p := range []Policy{ReviewPolicy, StrictPolicy} {
		ev := Evaluate(rs, p)
		fmt.Fprintf(&b, "## Policy: %s\n\n| Tier | n | Accuracy | Precision | Recall | **False-positive rate** | TP | FP | TN | FN | Errors |\n|---|---|---|---|---|---|---|---|---|---|---|\n", p.Name)
		keys := []string{"all", "easy", "medium", "hard"}
		for _, k := range keys {
			c, ok := ev[k]
			if !ok {
				continue
			}
			fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | **%s** | %d | %d | %d | %d | %d |\n",
				k, c.Total(), pct(c.Accuracy()), pct(c.Precision()), pct(c.Recall()), pct(c.FPR()), c.TP, c.FP, c.TN, c.FN, c.Errors)
		}
		missed, fa := Mistakes(rs, p)
		b.WriteString("\n")
		list := func(title string, xs []Result) {
			if len(xs) == 0 {
				fmt.Fprintf(&b, "%s: none\n\n", title)
				return
			}
			sort.Slice(xs, func(i, j int) bool { return xs[i].Path < xs[j].Path })
			fmt.Fprintf(&b, "%s (%d):\n\n", title, len(xs))
			for _, r := range xs {
				fmt.Fprintf(&b, "- `%s` (%s) → %s, score %.2f, source %s\n", r.Path, r.Tier, r.Pred, r.Score, r.Source)
			}
			b.WriteString("\n")
		}
		list("Missed phishing", missed)
		list("False alarms", fa)
	}

	degraded, errs := 0, 0
	for _, r := range rs {
		if r.Label == "edge" {
			continue
		}
		if r.Status == model.StatusError {
			errs++
		} else if strings.HasPrefix(r.Source, "heuristics (") {
			degraded++
		}
	}
	fmt.Fprintf(&b, "## Run health\n\n- Files that errored: %d\n- Verdicts that fell back to heuristics because the AI was unavailable: %d\n", errs, degraded)
	return b.String()
}
