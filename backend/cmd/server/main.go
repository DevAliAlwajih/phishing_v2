package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"phishing_v2/internal/analysis"
	"phishing_v2/internal/api"
	"phishing_v2/internal/emlparse"
	"phishing_v2/internal/pipeline"
)

func main() {
	addr := env("ADDR", "127.0.0.1:8080") // loopback by default
	pipe := pipeline.New(pipeline.Config{
		Workers:     4,
		FileTimeout: 30 * time.Second,
		Limits:      emlparse.DefaultLimits,
	}, analysis.Heuristics{}) //  swap in heuristics + AI with fault isolation

	srv := &http.Server{
		Addr:              addr,
		Handler:           api.NewServer(pipe, emlparse.DefaultLimits, 4).Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second, // upload phase
		IdleTimeout:       60 * time.Second,
		// No WriteTimeout: SSE responses are long-lived by design.
	}
	log.Printf("listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
