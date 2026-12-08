package analysis

import (
	"context"
	"errors"
	"time"

	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/model"
)

// Combined runs the instant heuristics first, then asks the AI under its own
// budget. The AI budget MUST be shorter than the pipeline's per-file deadline:
// that is what turns "AI is slow/down" into a normal heuristic verdict with a
// note, instead of a file-level timeout error.
type Combined struct {
	H        Heuristics
	AI       model.Analyzer // nil => heuristics only
	AIBudget time.Duration
}

const (
	wHeur = 0.4
	wAI   = 0.6
)

func (c Combined) Analyze(ctx context.Context, e *emlparse.Email) (model.Verdict, error) {
	h := Score(e)
	if c.AI == nil {
		return h, nil
	}
	actx, cancel := context.WithTimeout(ctx, c.AIBudget)
	defer cancel()

	ai, err := c.AI.Analyze(actx, e)
	if err != nil {
		h.Source = "heuristics (AI unavailable: " + reasonOf(err) + ")"
		return h, nil
	}
	return merge(h, ai), nil
}

// merge is intentionally simple and explainable:
//   - score is a weighted blend (AI 60%, heuristics 40%);
//   - hard header evidence cannot be fully overruled: if heuristics alone say
//     "phishing", the result is at least "suspicious".
func merge(h, ai model.Verdict) model.Verdict {
	score := wHeur*h.Score + wAI*ai.Score
	label := labelFor(score)
	if h.Label == model.LabelPhishing && label == model.LabelSafe {
		label = model.LabelSuspicious
	}
	reasons := append([]string{}, h.Reasons...)
	for _, r := range ai.Reasons {
		reasons = append(reasons, "AI: "+r)
	}
	return model.Verdict{Label: label, Score: score, Reasons: reasons, Source: "heuristics+ai"}
}

func labelFor(s float64) model.Label {
	switch {
	case s >= 0.6:
		return model.LabelPhishing
	case s >= 0.3:
		return model.LabelSuspicious
	}
	return model.LabelSafe
}

func reasonOf(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrBreakerOpen):
		return "provider marked down"
	case errors.Is(err, ErrBadOutput):
		return "unusable answer"
	}
	return "provider error"
}
