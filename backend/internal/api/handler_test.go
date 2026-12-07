package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"phishing_v2/internal/analysis"
	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/model"
	"phishing_v2/internal/pipeline"
)

func newTestServer(t *testing.T, a model.Analyzer) *httptest.Server {
	p := pipeline.New(pipeline.Config{Workers: 4, FileTimeout: time.Second}, a)
	ts := httptest.NewServer(NewServer(p, emlparse.DefaultLimits, 2).Routes())
	t.Cleanup(ts.Close)
	return ts
}

func upload(t *testing.T, url string, names []string, body string) *http.Response {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, n := range names {
		fw, _ := mw.CreateFormFile("files", n)
		fw.Write([]byte(body))
	}
	mw.Close()
	resp, err := http.Post(url+"/api/batches", mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

const okEml = "From: a@b.example\r\nSubject: hi\r\n\r\nhello"

func TestUploadAndStream(t *testing.T) {
	ts := newTestServer(t, analysis.Heuristics{})
	resp := upload(t, ts.URL, []string{"a.eml", "b.eml", "../../etc/passwd"}, okEml)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var out struct{ EventsURL string }
	json.NewDecoder(resp.Body).Decode(&out)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+out.EventsURL, nil)
	sse, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sse.Body.Close()
	if ct := sse.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type %q", ct)
	}

	results, sawDone := 0, false
	sc := bufio.NewScanner(sse.Body)
	for sc.Scan() {
		line := sc.Text()
		if line == "event: file_result" {
			results++
		}
		if line == "event: batch_done" {
			sawDone = true
			break
		}
		if strings.Contains(line, "passwd") && strings.Contains(line, "/") {
			t.Fatalf("path leaked into stream: %s", line)
		}
	}
	if results != 3 || !sawDone {
		t.Fatalf("results=%d done=%v", results, sawDone)
	}
}

func TestTooManyFiles(t *testing.T) {
	ts := newTestServer(t, analysis.Heuristics{})
	names := make([]string, 21)
	for i := range names {
		names[i] = fmt.Sprintf("f%d.eml", i)
	}
	if resp := upload(t, ts.URL, names, okEml); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("want 400, got %d", resp.StatusCode)
	}
}

func TestReplayWithLastEventID(t *testing.T) {
	ts := newTestServer(t, analysis.Heuristics{})
	resp := upload(t, ts.URL, []string{"a.eml"}, okEml)
	var out struct{ EventsURL string }
	json.NewDecoder(resp.Body).Decode(&out)
	time.Sleep(100 * time.Millisecond) // let it finish first: late subscriber

	req, _ := http.NewRequest("GET", ts.URL+out.EventsURL, nil)
	req.Header.Set("Last-Event-ID", "1") // already saw events 0 and 1
	sse, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sse.Body.Close()
	sc := bufio.NewScanner(sse.Body)
	first := ""
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "id: ") {
			first = sc.Text()
			break
		}
	}
	if first != "id: 2" {
		t.Fatalf("resume should start at id 2, got %q", first)
	}
}

func TestUnknownBatch(t *testing.T) {
	ts := newTestServer(t, analysis.Heuristics{})
	resp, _ := http.Get(ts.URL + "/api/batches/nope/events")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestOversizedUploadRejected(t *testing.T) {
	ts := newTestServer(t, analysis.Heuristics{})
	big := strings.Repeat("A", 45<<20) // > 20 files * 2 MiB budget
	resp := upload(t, ts.URL, []string{"big.eml"}, big)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestRateLimitReturns429(t *testing.T) {
	p := pipeline.New(pipeline.Config{Workers: 2, FileTimeout: time.Second}, analysis.Heuristics{})
	s := NewServer(p, emlparse.DefaultLimits, 10)
	s.Limiter = NewLimiter(1, 2)
	ts := httptest.NewServer(s.Routes())
	defer ts.Close()
	codes := []int{}
	for i := 0; i < 4; i++ {
		codes = append(codes, upload(t, ts.URL, []string{"a.eml"}, okEml).StatusCode)
	}
	if codes[0] != 202 || codes[1] != 202 || codes[2] != 429 {
		t.Fatalf("codes %v", codes)
	}
}
