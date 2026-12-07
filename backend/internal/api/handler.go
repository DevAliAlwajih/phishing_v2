// Package api exposes the HTTP contract documented in README.md.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/model"
	"phishing_v2/internal/pipeline"
)

const (
	MaxFiles     = 20
	batchTimeout = 5 * time.Minute
)

type Server struct {
	Store    *Store
	Pipe     *pipeline.Pipeline
	Limits   emlparse.Limits
	Limiter  *Limiter      // optional per-client rate limit on uploads
	inflight chan struct{} // bounds concurrently running batches
}

func NewServer(p *pipeline.Pipeline, lim emlparse.Limits, maxInflight int) *Server {
	return &Server{Store: NewStore(15 * time.Minute), Pipe: p, Limits: lim, inflight: make(chan struct{}, maxInflight)}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	create := http.HandlerFunc(s.create)
	if s.Limiter != nil {
		mux.HandleFunc("POST /api/batches", s.Limiter.Middleware(create))
	} else {
		mux.HandleFunc("POST /api/batches", create)
	}
	mux.HandleFunc("GET /api/batches/{id}/events", s.stream)
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return secure(mux)
}

// secure adds headers that matter for a JSON/SSE API serving hostile input.
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	// Hard cap on the whole body: N files * per-file limit + multipart overhead.
	total := int64(MaxFiles)*int64(s.Limits.MaxBytes) + 1<<20
	r.Body = http.MaxBytesReader(w, r.Body, total)

	files, err := readFiles(r, s.Limits.MaxBytes)
	if err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			writeErr(w, http.StatusRequestEntityTooLarge, "upload too large")
		default:
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if len(files) == 0 {
		writeErr(w, http.StatusBadRequest, "no files in field \"files\"")
		return
	}

	select {
	case s.inflight <- struct{}{}:
	default:
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusTooManyRequests, "server busy, retry shortly")
		return
	}

	b := newBatch(newID())
	s.Store.Add(b)
	b.Publish(model.Event{Type: "batch_queued", Total: len(files), At: time.Now()})

	go func() { // detached from the request: the POST returns immediately
		defer func() { <-s.inflight }()
		ctx, cancel := context.WithTimeout(context.Background(), batchTimeout)
		defer cancel()
		s.Pipe.Run(ctx, files, b.Publish)
	}()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]any{
		"batchId": b.ID, "total": len(files), "eventsUrl": "/api/batches/" + b.ID + "/events",
	})
}

// readFiles streams the multipart body (no temp files, no ParseMultipartForm).
func readFiles(r *http.Request, perFile int) ([]pipeline.File, error) {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		return nil, errors.New("expected multipart/form-data")
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	var files []pipeline.File
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		if p.FormName() != "files" || p.FileName() == "" {
			p.Close()
			continue
		}
		if len(files) >= MaxFiles {
			return nil, fmt.Errorf("too many files (max %d)", MaxFiles)
		}
		// +1 so the parser can tell "exactly at limit" from "over limit".
		data, err := io.ReadAll(io.LimitReader(p, int64(perFile)+1))
		if err != nil {
			return nil, err
		}
		files = append(files, pipeline.File{Name: safeName(p.FileName()), Data: data})
	}
}

func safeName(n string) string {
	n = filepath.Base(strings.ReplaceAll(n, "\\", "/"))
	n = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, n)
	if len(n) > 100 {
		n = n[:100]
	}
	if n == "" || n == "." {
		n = "unnamed.eml"
	}
	return strings.ToValidUTF8(n, "_")
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	b, ok := s.Store.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown batch")
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	next := 0
	if id, err := strconv.Atoi(r.Header.Get("Last-Event-ID")); err == nil && id >= 0 {
		next = id + 1 // resume after the last event the client saw
	}
	for {
		ev, ok := b.Next(r.Context(), next)
		if !ok {
			return
		}
		data, _ := json.Marshal(ev)
		fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, data)
		fl.Flush()
		next++
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func newID() string {
	var b [12]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
