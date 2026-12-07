package api

import (
	"testing"
	"time"
)

func TestLimiterBurstThenRefill(t *testing.T) {
	l := NewLimiter(60, 3) // 1 token/sec, burst 3
	now := time.Now()
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("a", now); !ok {
			t.Fatalf("burst request %d denied", i)
		}
	}
	if ok, wait := l.Allow("a", now); ok || wait <= 0 {
		t.Fatalf("4th should be denied with wait, got ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.Allow("b", now); !ok {
		t.Fatal("other client must have its own bucket")
	}
	if ok, _ := l.Allow("a", now.Add(1100*time.Millisecond)); !ok {
		t.Fatal("token should refill after ~1s")
	}
}

func TestLimiterBoundedMemory(t *testing.T) {
	l := NewLimiter(60, 1)
	l.maxKeys = 100
	now := time.Now()
	for i := 0; i < 1000; i++ {
		l.Allow(string(rune('a'+i%26))+itoa(i), now)
	}
	if len(l.clients) > 100 {
		t.Fatalf("clients map grew to %d", len(l.clients))
	}
}
