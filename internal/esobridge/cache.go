package esobridge

import (
	"sync"
	"time"

	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

const (
	defaultCacheTTL     = 30 * time.Second
	maxCacheEntries     = 4096
)

// CacheKey isolates cached Nexus payloads per (callerNS, callerSA, connectionName, generation).
type CacheKey struct {
	Namespace      string
	ServiceAccount string
	Connection     string
	Generation     int64
}

type cacheEntry struct {
	etag      string
	response  *nexusclient.SyncResponse
	fetchedAt time.Time
}

// CallerCache stores synced Nexus payloads strictly isolated by caller identity and connection.
type CallerCache struct {
	ttl time.Duration
	now func() time.Time

	mu      sync.RWMutex
	entries map[CacheKey]cacheEntry
}

// NewCallerCache constructs a bounded caller-scoped payload cache.
func NewCallerCache(ttl time.Duration, now func() time.Time) *CallerCache {
	if ttl <= 0 {
		ttl = defaultCacheTTL
	}
	if now == nil {
		now = time.Now
	}
	return &CallerCache{
		ttl:     ttl,
		now:     now,
		entries: map[CacheKey]cacheEntry{},
	}
}

// Get returns a fresh cached payload if within TTL, plus any prior ETag for conditional refresh.
func (c *CallerCache) Get(key CacheKey) (*nexusclient.SyncResponse, string, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return nil, "", false
	}
	if c.now().Sub(entry.fetchedAt) < c.ttl {
		return entry.response, entry.etag, true
	}
	return nil, entry.etag, false
}

// Set stores a freshly synced payload for key.
func (c *CallerCache) Set(key CacheKey, etag string, resp *nexusclient.SyncResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxCacheEntries {
		c.evictExpiredLocked()
		if len(c.entries) >= maxCacheEntries {
			// Clear oldest half-approximation by resetting map when full.
			c.entries = map[CacheKey]cacheEntry{}
		}
	}
	c.entries[key] = cacheEntry{
		etag:      etag,
		response:  resp,
		fetchedAt: c.now(),
	}
}

// Touch updates the fetchedAt timestamp after a 304 Not Modified response.
func (c *CallerCache) Touch(key CacheKey, etag string) (*nexusclient.SyncResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || entry.response == nil {
		return nil, false
	}
	if etag != "" {
		entry.etag = etag
	}
	entry.fetchedAt = c.now()
	c.entries[key] = entry
	return entry.response, true
}

func (c *CallerCache) evictExpiredLocked() {
	now := c.now()
	for k, v := range c.entries {
		if now.Sub(v.fetchedAt) >= c.ttl {
			delete(c.entries, k)
		}
	}
}
