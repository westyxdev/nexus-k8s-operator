package nexusclient

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const (
	initialStreamBackoff = 1 * time.Second
	maxStreamBackoff     = 30 * time.Second
	maxSSELineBytes      = 256 * 1024
)

// StreamHandlers receives live SSE events and connection state transitions.
type StreamHandlers struct {
	OnEvent func(StreamEvent)
	OnState func(connected bool)
}

// RunStream maintains a long-lived SSE connection to GET /v1/stream until ctx is cancelled.
// It proactively reconnects before WIF session expiry and uses exponential backoff with jitter on errors.
func (c *Client) RunStream(
	ctx context.Context,
	rawEndpoint string,
	creds CredentialProvider,
	handlers StreamHandlers,
) error {
	endpoint, err := c.validator.Validate(rawEndpoint)
	if err != nil {
		return err
	}

	backoff := initialStreamBackoff
	consecutiveImmediate := 0
	for ctx.Err() == nil {
		reconnectImmediately, hadEvent, err := c.streamOnce(ctx, endpoint, creds, handlers)
		notifyState(handlers.OnState, false)
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if shouldReconnectNow(reconnectImmediately, hadEvent, &consecutiveImmediate, &backoff) {
			continue
		}
		if errors.Is(err, ErrUnauthorized) {
			creds.Invalidate()
		}

		if err := sleepWithContext(ctx, jitteredBackoff(backoff)); err != nil {
			return err
		}
		backoff = min(backoff*2, maxStreamBackoff)
	}
	return ctx.Err()
}

func notifyState(onState func(bool), connected bool) {
	if onState != nil {
		onState(connected)
	}
}

func shouldReconnectNow(immediate, hadEvent bool, consecutiveImmediate *int, backoff *time.Duration) bool {
	if hadEvent {
		*consecutiveImmediate = 0
		*backoff = initialStreamBackoff
	}
	if immediate && *consecutiveImmediate == 0 {
		*consecutiveImmediate++
		*backoff = initialStreamBackoff
		return true
	}
	if !immediate {
		*consecutiveImmediate = 0
	}
	return false
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) streamOnce(
	ctx context.Context,
	endpoint string,
	creds CredentialProvider,
	handlers StreamHandlers,
) (bool, bool, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, endpoint+"/v1/stream", nil)
	if err != nil {
		return false, false, fmt.Errorf("building stream request: %w", err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	if err := creds.ApplyAuth(streamCtx, req); err != nil {
		return false, false, err
	}

	var proactiveRefresh atomic.Bool
	var refreshTimer *time.Timer
	if exp := creds.ExpiresAt(); !exp.IsZero() {
		if refreshIn := proactiveRefreshDelay(time.Now(), exp); refreshIn > 0 {
			refreshTimer = time.AfterFunc(refreshIn, func() {
				proactiveRefresh.Store(true)
				creds.Invalidate()
				cancel()
			})
			defer refreshTimer.Stop()
		}
	}

	resp, err := c.streamClient.Do(req)
	if err != nil {
		if proactiveRefresh.Load() && ctx.Err() == nil {
			return true, false, nil
		}
		return false, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return false, false, ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return false, false, &HTTPStatusError{StatusCode: resp.StatusCode}
	}

	if handlers.OnState != nil {
		handlers.OnState(true)
	}

	var hadEvent bool
	wrappedOnEvent := func(ev StreamEvent) {
		hadEvent = true
		if handlers.OnEvent != nil {
			handlers.OnEvent(ev)
		}
	}

	authExpiring, readErr := readSSEFrames(resp.Body, wrappedOnEvent)
	if authExpiring {
		creds.Invalidate()
		return true, hadEvent, nil
	}
	if proactiveRefresh.Load() && ctx.Err() == nil {
		return true, hadEvent, nil
	}
	return false, hadEvent, readErr
}

func readSSEFrames(r io.Reader, onEvent func(StreamEvent)) (bool, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), maxSSELineBytes)

	var state sseFrameState
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if state.feedLine(line, onEvent) {
			return true, nil
		}
	}

	if err := scanner.Err(); err != nil {
		return false, err
	}
	return false, io.EOF
}

type sseFrameState struct {
	eventType string
	dataLines []string
}

func (s *sseFrameState) feedLine(line string, onEvent func(StreamEvent)) bool {
	if line == "" {
		return s.flush(onEvent)
	}
	if strings.HasPrefix(line, ":") {
		return false
	}
	if val, ok := strings.CutPrefix(line, "event:"); ok {
		s.eventType = strings.TrimSpace(val)
		return false
	}
	if val, ok := strings.CutPrefix(line, "data:"); ok {
		s.dataLines = append(s.dataLines, strings.TrimSpace(val))
	}
	return false
}

func (s *sseFrameState) flush(onEvent func(StreamEvent)) bool {
	if len(s.dataLines) == 0 && s.eventType == "" {
		return false
	}
	ev := parseSSEEvent(s.eventType, strings.Join(s.dataLines, "\n"))
	s.eventType = ""
	s.dataLines = s.dataLines[:0]
	if ev.Type == "auth_expiring" {
		return true
	}
	if onEvent != nil && ev.Type != "" {
		onEvent(ev)
	}
	return false
}

func parseSSEEvent(eventType, data string) StreamEvent {
	var ev StreamEvent
	if data != "" {
		_ = json.Unmarshal([]byte(data), &ev)
	}
	if ev.Type == "" {
		ev.Type = eventType
	}
	return ev
}

func proactiveRefreshDelay(now, exp time.Time) time.Duration {
	remaining := exp.Sub(now)
	if remaining <= 0 {
		return 0
	}
	// Reconnect at 75% of remaining lifetime, or at least 15s before expiry when lifetime permits.
	delay := time.Duration(float64(remaining) * 0.75)
	if remaining > 30*time.Second && remaining-delay < 15*time.Second {
		delay = remaining - 15*time.Second
	}
	if delay < 100*time.Millisecond {
		delay = 100 * time.Millisecond
	}
	return delay
}

func jitteredBackoff(base time.Duration) time.Duration {
	half := int64(base / 2)
	if half <= 0 {
		return base
	}
	n, err := rand.Int(rand.Reader, big.NewInt(half+1))
	if err != nil {
		return base
	}
	return base/2 + time.Duration(n.Int64())
}
