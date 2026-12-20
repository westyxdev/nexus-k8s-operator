package controller

import (
	"context"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

type streamEntry struct {
	signature string
	cancel    context.CancelFunc
	connected bool
}

// StreamManager owns background SSE watchers for NexusSecret resources and triggers reconciles on events.
type StreamManager struct {
	nexusClient *nexusclient.Client
	events      chan event.GenericEvent

	mu      sync.Mutex
	rootCtx context.Context
	streams map[types.NamespacedName]*streamEntry
}

// NewStreamManager constructs a StreamManager bound to a root lifecycle context.
func NewStreamManager(rootCtx context.Context, client *nexusclient.Client) *StreamManager {
	return &StreamManager{
		nexusClient: client,
		events:      make(chan event.GenericEvent, 256),
		rootCtx:     rootCtx,
		streams:     map[types.NamespacedName]*streamEntry{},
	}
}

// Events returns the controller-runtime GenericEvent channel triggered by incoming SSE frames.
func (m *StreamManager) Events() <-chan event.GenericEvent {
	return m.events
}

// Ensure starts or restarts the SSE stream for key when signature changes.
func (m *StreamManager) Ensure(
	key types.NamespacedName,
	signature string,
	endpoint string,
	creds nexusclient.CredentialProvider,
) {
	m.mu.Lock()
	if existing, ok := m.streams[key]; ok {
		if existing.signature == signature {
			m.mu.Unlock()
			return
		}
		existing.cancel()
		delete(m.streams, key)
	}

	streamCtx, cancel := context.WithCancel(m.rootCtx)
	entry := &streamEntry{
		signature: signature,
		cancel:    cancel,
	}
	m.streams[key] = entry
	m.mu.Unlock()

	go func() {
		_ = m.nexusClient.RunStream(streamCtx, endpoint, creds, nexusclient.StreamHandlers{
			OnEvent: func(_ nexusclient.StreamEvent) {
				m.enqueue(key)
			},
			OnState: func(connected bool) {
				m.setConnected(key, entry, connected)
			},
		})
	}()
}

// Stop cancels and removes the SSE watcher for key.
func (m *StreamManager) Stop(key types.NamespacedName) {
	m.mu.Lock()
	if existing, ok := m.streams[key]; ok {
		existing.cancel()
		delete(m.streams, key)
	}
	m.mu.Unlock()
	streamConnected.WithLabelValues(key.Namespace, key.Name).Set(0)
}

// IsConnected reports whether the SSE stream for key is currently connected.
func (m *StreamManager) IsConnected(key types.NamespacedName) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry, ok := m.streams[key]; ok {
		return entry.connected
	}
	return false
}

// StopAll cancels every active SSE watcher.
func (m *StreamManager) StopAll() {
	m.mu.Lock()
	for k, entry := range m.streams {
		entry.cancel()
		delete(m.streams, k)
	}
	m.mu.Unlock()
}

func (m *StreamManager) setConnected(key types.NamespacedName, entry *streamEntry, connected bool) {
	m.mu.Lock()
	if current, ok := m.streams[key]; ok && current == entry {
		current.connected = connected
	}
	m.mu.Unlock()

	val := 0.0
	if connected {
		val = 1.0
	}
	streamConnected.WithLabelValues(key.Namespace, key.Name).Set(val)
}

func (m *StreamManager) enqueue(key types.NamespacedName) {
	obj := &v1alpha1.NexusSecret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: key.Namespace,
			Name:      key.Name,
		},
	}
	select {
	case m.events <- event.GenericEvent{Object: obj}:
	default:
		// Channel saturated; periodic refreshInterval poll guarantees convergence.
	}
}
