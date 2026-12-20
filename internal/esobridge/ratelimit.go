package esobridge

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultRequestsPerMinute = 60
	defaultBurst             = 10
	maxLimiterEntries        = 10000
	limiterIdleEvict         = 15 * time.Minute
)

type callerBucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// CallerRateLimiter enforces bounded per-(callerNS, callerSA) token-bucket rate limits.
type CallerRateLimiter struct {
	limit rate.Limit
	burst int
	now   func() time.Time

	mu      sync.Mutex
	buckets map[string]*callerBucket
}

// NewCallerRateLimiter creates a per-caller rate limiter from requests-per-minute and burst.
func NewCallerRateLimiter(rpm int, burst int, now func() time.Time) *CallerRateLimiter {
	if rpm <= 0 {
		rpm = defaultRequestsPerMinute
	}
	if burst <= 0 {
		burst = min(rpm, defaultBurst)
	}
	if now == nil {
		now = time.Now
	}
	return &CallerRateLimiter{
		limit:   rate.Limit(float64(rpm) / 60.0),
		burst:   burst,
		now:     now,
		buckets: map[string]*callerBucket{},
	}
}

// Allow reports whether caller is permitted to execute a request right now.
func (l *CallerRateLimiter) Allow(caller CallerIdentity) bool {
	return l.AllowKey(caller.Key())
}

// AllowKey reports whether an arbitrary key (e.g. source IP) is permitted right now.
func (l *CallerRateLimiter) AllowKey(key string) bool {
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	bucket := l.getOrCreateLocked(key, now)
	return bucket.limiter.AllowN(now, 1)
}

// HasCapacity reports whether key still has at least one token available without consuming it.
func (l *CallerRateLimiter) HasCapacity(key string) bool {
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	bucket, ok := l.buckets[key]
	if !ok {
		return true
	}
	return bucket.limiter.TokensAt(now) >= 1.0
}

func (l *CallerRateLimiter) getOrCreateLocked(key string, now time.Time) *callerBucket {
	bucket, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxLimiterEntries {
			l.evictIdleLocked(now)
			if len(l.buckets) >= maxLimiterEntries {
				l.buckets = map[string]*callerBucket{}
			}
		}
		bucket = &callerBucket{
			limiter: rate.NewLimiter(l.limit, l.burst),
		}
		l.buckets[key] = bucket
	}
	bucket.lastSeen = now
	return bucket
}

func (l *CallerRateLimiter) evictIdleLocked(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.lastSeen) > limiterIdleEvict {
			delete(l.buckets, k)
		}
	}
}
