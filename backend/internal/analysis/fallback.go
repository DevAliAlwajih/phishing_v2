package analysis

import (
	"context"
	"errors"
	"fmt"

	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/model"
)

type Provider struct {
	Name     string
	Analyzer model.Analyzer
}

type Fallback struct {
	Providers []Provider
}

func (f Fallback) Analyze(
	ctx context.Context,
	email *emlparse.Email,
) (model.Verdict, error) {

	var failures []error

	for _, provider := range f.Providers {
		if provider.Analyzer == nil {
			continue
		}

		if err := ctx.Err(); err != nil {
			return model.Verdict{}, err
		}

		verdict, err := provider.Analyzer.Analyze(ctx, email)
		if err == nil {
			verdict.Source = "ai:" + provider.Name
			return verdict, nil
		}

		failures = append(
			failures,
			fmt.Errorf("%s: %w", provider.Name, err),
		)
	}

	if len(failures) == 0 {
		return model.Verdict{}, errors.New("no AI providers configured")
	}

	return model.Verdict{}, errors.Join(failures...)
}
