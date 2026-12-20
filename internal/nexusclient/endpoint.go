package nexusclient

import (
	"fmt"
	"net/url"
	"strings"
)

// EndpointValidator validates Nexus endpoints against an explicit host allowlist.
type EndpointValidator struct {
	allowedPatterns []string
	allowInsecure   bool
}

// NewEndpointValidator creates a validator from host patterns (e.g. "*.westyx.dev").
func NewEndpointValidator(patterns []string) *EndpointValidator {
	cleaned := make([]string, 0, len(patterns))
	for _, p := range patterns {
		trimmed := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(p, ".")))
		if trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return &EndpointValidator{allowedPatterns: cleaned}
}

// NewTestEndpointValidator creates a validator permitting HTTP loopback for unit/integration tests.
func NewTestEndpointValidator(patterns []string) *EndpointValidator {
	v := NewEndpointValidator(patterns)
	v.allowInsecure = true
	return v
}

// Validate checks scheme, absence of userinfo/query/fragment, and host allowlist match.
// Returns the normalized base URL without trailing slash.
func (v *EndpointValidator) Validate(rawEndpoint string) (string, error) {
	trimmed := strings.TrimSpace(rawEndpoint)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty endpoint", ErrEndpointNotAllowed)
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid URL", ErrEndpointNotAllowed)
	}

	schemeOK := u.Scheme == "https" || (v.allowInsecure && u.Scheme == "http")
	if !schemeOK {
		return "", fmt.Errorf("%w: endpoint must use https", ErrEndpointNotAllowed)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: endpoint must not contain userinfo, query, or fragment", ErrEndpointNotAllowed)
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", fmt.Errorf("%w: missing host", ErrEndpointNotAllowed)
	}

	if !v.hostAllowed(host) {
		return "", fmt.Errorf("%w: host %q does not match allowed endpoint hosts", ErrEndpointNotAllowed, host)
	}

	return strings.TrimRight(u.String(), "/"), nil
}

func (v *EndpointValidator) hostAllowed(host string) bool {
	for _, pattern := range v.allowedPatterns {
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // ".westyx.dev"
			if len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
				return true
			}
			continue
		}
		if host == pattern {
			return true
		}
	}
	return false
}
