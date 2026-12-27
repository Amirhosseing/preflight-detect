package ingest

import (
	"math"
	"sync"
	"time"
)

// rateLimiter is a bounded token bucket applied to ingest endpoints
// (/v1/traces, /v1/logs, /v1/metrics). /healthz is never limited.
//
// The bucket holds at most `limit` tokens and refills `limit` tokens per
// second (one per 1/limit seconds). A request costs one token; when the bucket
// is empty the handler responds 429 with Retry-After set to the number of
// seconds until the next token is available.
type rateLimiter struct {
	limit  float64
	tokens float64
	last   time.Time
	now    func() time.Time
	mu     sync.Mutex
}

func newRateLimiter(limit int, now func() time.Time) *rateLimiter {
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{limit: float64(limit), tokens: float64(limit), last: now(), now: now}
}

// allow consumes one token. When the bucket is empty it returns false and the
// number of seconds to wait before retrying.
func (l *rateLimiter) allow() (bool, float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	elapsed := now.Sub(l.last).Seconds()
	if elapsed > 0 {
		l.tokens = math.Min(l.limit, l.tokens+elapsed*l.limit)
		l.last = now
	}
	if l.tokens >= 1 {
		l.tokens--
		return true, 0
	}
	// Time until one full token is available.
	wait := (1 - l.tokens) / l.limit
	if wait < 0 {
		wait = 0
	}
	return false, wait
}
