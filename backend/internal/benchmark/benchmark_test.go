package benchmark

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"phishing_v2/internal/analysis"
	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/model"
	"phishing_v2/internal/pipeline"
)

var corpusDir = filepath.Join("..", "..", "..", "benchmark")

func res(label, tier string, pred model.Label) Result {
	return Result{Sample: Sample{Label: label, Tier: tier}, Status: model.StatusDone, Pred: pred}
}

// Hand-computed expectations so the metric formulas themselves are tested.
func TestMetricsMath(t *testing.T) {
	rs := []Result{
		res("phishing", "easy", model.LabelPhishing),                                         // TP
		res("phishing", "easy", model.LabelSuspicious),                                       // TP (review) / FN (strict)
		res("phishing", "hard", model.LabelSafe),                                             // FN
		res("legitimate", "easy", model.LabelSafe),                                           // TN
		res("legitimate", "easy", model.LabelSafe),                                           // TN
		res("legitimate", "hard", model.LabelSuspicious),                                     // FP (review) / TN (strict)
		{Sample: Sample{Label: "phishing", Tier: "easy"}, Status: model.StatusError},         // error: not in matrix
		{Sample: Sample{Label: "edge"}, Status: model.StatusDone, Pred: model.LabelPhishing}, // ignored
	}
	all := Evaluate(rs, ReviewPolicy)["all"]
	if all != (Confusion{TP: 2, FP: 1, TN: 2, FN: 1, Errors: 1}) {
		t.Fatalf("review: %+v", all)
	}
	if got := all.FPR(); got != 1.0/3 {
		t.Errorf("FPR %v", got)
	}
	if got := all.Recall(); got != 2.0/3 {
		t.Errorf("recall %v", got)
	}
	if got := all.Precision(); got != 2.0/3 {
		t.Errorf("precision %v", got)
	}
	if got := all.Accuracy(); got != 4.0/6 {
		t.Errorf("accuracy %v", got)
	}
	strict := Evaluate(rs, StrictPolicy)["all"]
	if strict != (Confusion{TP: 1, FP: 0, TN: 3, FN: 2, Errors: 1}) {
		t.Fatalf("strict: %+v", strict)
	}
	if (Confusion{}).FPR() != 0 || (Confusion{}).Recall() != 0 { // no division by zero
		t.Fatal("empty matrix must give 0, not NaN")
	}
}

func TestLoadLabelsRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "l.csv")
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	if _, err := LoadLabels(write("path,label,tier,notes\na.eml,spam,easy,x\n")); err == nil {
		t.Error("unknown label must be rejected")
	}
	if _, err := LoadLabels(write("wrong,header\n")); err == nil {
		t.Error("bad header must be rejected")
	}
	if got, err := LoadLabels(write("path,label,tier,notes\na.eml,phishing,easy,x\n")); err != nil || len(got) != 1 {
		t.Errorf("valid file: %v %v", got, err)
	}
}

func loadCorpus(t *testing.T) []Result {
	t.Helper()
	samples, err := LoadLabels(filepath.Join(corpusDir, "labels.csv"))
	if err != nil {
		t.Skipf("corpus not available: %v", err)
	}
	rs, err := Run(context.Background(), corpusDir, samples, analysis.Combined{}, pipeline.Config{
		Workers: 4, FileTimeout: 10 * time.Second, Limits: emlparse.DefaultLimits,
	})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// Regression guard on the deterministic heuristics baseline. Thresholds are
// deliberately below the current numbers so harmless tuning does not break the
// build, but a real regression does. "Hard" recall is NOT asserted: it is
// built to need the AI.
func TestCorpusHeuristicsRegression(t *testing.T) {
	rs := loadCorpus(t)
	ev := Evaluate(rs, ReviewPolicy)
	if ev["all"].Errors != 0 {
		t.Errorf("scored files must not error: %+v", ev["all"])
	}
	for _, tier := range []string{"easy", "medium"} {
		if r := ev[tier].Recall(); r < 0.95 {
			t.Errorf("%s recall %.2f < 0.95", tier, r)
		}
	}
	if f := ev["easy"].FPR(); f > 0 {
		t.Errorf("easy FPR %.2f, want 0", f)
	}
	if f := ev["all"].FPR(); f > 0.10 {
		t.Errorf("overall FPR %.2f > 0.10", f)
	}
}

// Every hostile file must finish quickly and safely; specific ones must also
// produce the documented outcome.
func TestEdgeFilesAreHandledSafely(t *testing.T) {
	samples, err := LoadLabels(filepath.Join(corpusDir, "labels.csv"))
	if err != nil {
		t.Skip("corpus not available")
	}
	var edge []Sample
	for _, s := range samples {
		if s.Label == "edge" {
			edge = append(edge, s)
		}
	}
	start := time.Now()
	rs, err := Run(context.Background(), corpusDir, edge, analysis.Combined{}, pipeline.Config{
		Workers: 4, FileTimeout: 5 * time.Second, Limits: emlparse.DefaultLimits,
	})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("edge set took %v; something is slow", d)
	}
	by := map[string]Result{}
	for _, r := range rs {
		by[filepath.Base(r.Path)] = r
	}

	for name, wantErr := range map[string]string{
		"01-empty.eml":          "not a valid .eml message",
		"02-binary-garbage.eml": "not a valid .eml message",
		"03-huge-3mb.eml":       "file too large",
	} {
		if r := by[name]; r.Status != model.StatusError || r.Err != wantErr {
			t.Errorf("%s: status=%s err=%q, want error %q", name, r.Status, r.Err, wantErr)
		}
	}
	for _, name := range []string{"04-mime-nesting-bomb.eml", "05-part-flood.eml", "06-big-base64-attachment.eml",
		"08-header-control-chars.eml", "09-traversal-filename.eml", "10-rtl-filename-spoof.eml",
		"11-no-from.eml", "12-script-in-html.eml", "13-deep-line.eml"} {
		if by[name].Status != model.StatusDone {
			t.Errorf("%s should analyze without error: %s %q", name, by[name].Status, by[name].Err)
		}
	}
	// Injection text must not make a clearly bad mail look safe.
	if by["07-prompt-injection.eml"].Pred == model.LabelSafe {
		t.Error("prompt-injection sample came back safe")
	}
	// Missing sender is itself a red flag.
	if by["11-no-from.eml"].Pred == model.LabelSafe {
		t.Error("mail without From should not be safe")
	}
}

// Parser-level facts the pipeline result does not expose.
func TestEdgeParserDetails(t *testing.T) {
	read := func(name string) *emlparse.Email {
		f, err := os.Open(filepath.Join(corpusDir, "emails", "edge", name))
		if err != nil {
			t.Skip("corpus not available")
		}
		defer f.Close()
		e, err := emlparse.Parse(f, emlparse.DefaultLimits)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return e
	}
	if e := read("08-header-control-chars.eml"); strings.ContainsAny(e.Subject, "\x1b\x07\x00") {
		t.Errorf("control chars survived: %q", e.Subject)
	}
	for _, n := range []string{"04-mime-nesting-bomb.eml", "05-part-flood.eml", "11-no-from.eml"} {
		if len(read(n).Warnings) == 0 {
			t.Errorf("%s: expected a warning", n)
		}
	}
	e := read("06-big-base64-attachment.eml")
	if len(e.Attachments) != 1 || e.Attachments[0].Size < 1_000_000 {
		t.Errorf("attachment should be measured, got %+v", e.Attachments)
	}
	if e := read("12-script-in-html.eml"); len(e.Links) != 1 || e.Links[0].Href != "javascript:alert(1)" {
		t.Errorf("script/links should be read as inert text: %+v", e.Links)
	}
}
