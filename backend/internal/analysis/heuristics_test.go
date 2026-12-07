package analysis

import (
	"strings"
	"testing"

	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/model"
)

func parse(t *testing.T, raw string) *emlparse.Email {
	t.Helper()
	e, err := emlparse.Parse(strings.NewReader(raw), emlparse.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPhishingScoresHigh(t *testing.T) {
	e := parse(t, "From: x@paypa1.example\r\nReply-To: y@evil.example\r\n"+
		"Authentication-Results: m; spf=fail; dkim=fail; dmarc=fail\r\n"+
		"Content-Type: text/html\r\n\r\n<a href=\"http://1.2.3.4/x\">paypal.com</a>")
	if v := Score(e); v.Label != model.LabelPhishing {
		t.Fatalf("%+v", v)
	}
}

func TestLegitScoresSafe(t *testing.T) {
	e := parse(t, "From: news@shop.example\r\nAuthentication-Results: m; spf=pass; dkim=pass; dmarc=pass\r\n"+
		"Content-Type: text/html\r\n\r\n<a href=\"https://shop.example/sale\">shop.example/sale</a>")
	if v := Score(e); v.Label != model.LabelSafe {
		t.Fatalf("%+v", v)
	}
}
