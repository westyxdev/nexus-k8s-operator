package nexusclient

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

var (
	// ErrEndpointNotAllowed indicates the target endpoint host is not permitted by --allowed-endpoint-hosts.
	ErrEndpointNotAllowed = errors.New("nexus endpoint host is not allowed")
	// ErrInvalidAPIKey indicates an API key does not have the required wxs_ prefix.
	ErrInvalidAPIKey = errors.New("nexus API key must start with wxs_")
	// ErrUnauthorized indicates Nexus rejected credentials with HTTP 401.
	ErrUnauthorized = errors.New("nexus authentication unauthorized")
)

// HTTPStatusError represents a non-success HTTP response from Nexus without leaking body contents.
type HTTPStatusError struct {
	StatusCode int
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("nexus upstream returned HTTP %d", e.StatusCode)
}

// SyncSecretMetadata holds optional metadata for file-type secrets.
type SyncSecretMetadata struct {
	Filename string `json:"filename,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

// SyncSecretEntry represents a single secret entry in GET /v1/sync.
type SyncSecretEntry struct {
	Value    string              `json:"value"`
	Version  int                 `json:"version"`
	Type     string              `json:"type"`
	Source   string              `json:"source"`
	Metadata *SyncSecretMetadata `json:"metadata,omitempty"`
}

// SyncConfigEntry represents a single typed config entry in GET /v1/sync.
type SyncConfigEntry struct {
	Value  json.RawMessage `json:"value"`
	Source string          `json:"source"`
}

// SyncResponse is the payload returned by GET /v1/sync.
type SyncResponse struct {
	SyncedAt    string                     `json:"synced_at"`
	KeyType     string                     `json:"key_type"`
	ServiceKind string                     `json:"service_kind"`
	Configs     map[string]SyncConfigEntry `json:"configs,omitempty"`
	Secrets     map[string]SyncSecretEntry `json:"secrets,omitempty"`
}

// SyncResult wraps the outcome of a Sync call, including 304 Not Modified.
type SyncResult struct {
	NotModified bool
	ETag        string
	Response    *SyncResponse
}

// StreamEvent represents an invalidation frame received from GET /v1/stream.
type StreamEvent struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	ServiceID   string `json:"service_id"`
	ResourceKey string `json:"resource_key"`
	Timestamp   string `json:"timestamp"`
}

// DecodeSecretValue converts a Nexus secret entry into raw bytes for Kubernetes Secret.Data.
func DecodeSecretValue(entry SyncSecretEntry, decodeBase64Files bool) ([]byte, error) {
	isBase64File := decodeBase64Files &&
		entry.Type == "file" &&
		entry.Metadata != nil &&
		entry.Metadata.Encoding == "base64"
	if !isBase64File {
		return []byte(entry.Value), nil
	}

	decoded, err := base64.StdEncoding.DecodeString(entry.Value)
	if err != nil {
		return nil, fmt.Errorf("decoding base64 file secret: %w", err)
	}
	return decoded, nil
}

// FormatConfigValue formats a typed JSON config value into a lossless ConfigMap string.
func FormatConfigValue(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}

	if trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return "", fmt.Errorf("unquoting string config value: %w", err)
		}
		return str, nil
	}

	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmed); err != nil {
		return "", fmt.Errorf("compacting JSON config value: %w", err)
	}
	return compact.String(), nil
}
