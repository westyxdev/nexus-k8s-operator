package esobridge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
)

// DefaultBridgeAudience is the dedicated TokenReview audience required for ESO bridge callers.
const (
	DefaultBridgeAudience = "nexus-eso-bridge"
	bearerPrefix          = "Bearer "
)

var (
	// ErrUnauthenticated indicates missing, invalid, wrong-audience, or non-ServiceAccount bearer token.
	ErrUnauthenticated = errors.New("unauthenticated")
)

// CallerIdentity identifies a Kubernetes ServiceAccount authenticated via TokenReview.
type CallerIdentity struct {
	Namespace      string
	ServiceAccount string
}

// Key returns a canonical string key for per-caller scoping.
func (c CallerIdentity) Key() string {
	return c.Namespace + "/" + c.ServiceAccount
}

// TokenReviewer validates a bearer token against a required audience set.
type TokenReviewer interface {
	Review(ctx context.Context, token string, audiences []string) (*CallerIdentity, error)
}

// KubeTokenReviewer calls Kubernetes authentication.k8s.io/v1 TokenReview.
type KubeTokenReviewer struct {
	Clientset kubernetes.Interface
}

// Review authenticates the bearer token strictly for the required audiences and parses the SA subject.
func (k *KubeTokenReviewer) Review(
	ctx context.Context,
	token string,
	audiences []string,
) (*CallerIdentity, error) {
	req := &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     token,
			Audiences: audiences,
		},
	}
	resp, err := k.Clientset.AuthenticationV1().TokenReviews().Create(ctx, req, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("creating TokenReview: %w", err)
	}
	if !resp.Status.Authenticated {
		return nil, ErrUnauthenticated
	}
	if !audienceMatched(resp.Status.Audiences, audiences) {
		return nil, ErrUnauthenticated
	}
	return ParseServiceAccountUsername(resp.Status.User.Username)
}

func audienceMatched(returned, required []string) bool {
	for _, reqAud := range required {
		if slices.Contains(returned, reqAud) {
			return true
		}
	}
	return false
}

// ParseServiceAccountUsername parses "system:serviceaccount:<namespace>:<name>" strictly.
func ParseServiceAccountUsername(username string) (*CallerIdentity, error) {
	parts := strings.Split(username, ":")
	if len(parts) != 4 || parts[0] != "system" || parts[1] != "serviceaccount" {
		return nil, ErrUnauthenticated
	}
	ns := strings.TrimSpace(parts[2])
	sa := strings.TrimSpace(parts[3])
	if ns == "" || sa == "" {
		return nil, ErrUnauthenticated
	}
	return &CallerIdentity{
		Namespace:      ns,
		ServiceAccount: sa,
	}, nil
}

// ExtractBearerToken extracts a non-empty bearer token from the Authorization header.
func ExtractBearerToken(r *http.Request) (string, bool) {
	authz := r.Header.Get("Authorization")
	if len(authz) <= len(bearerPrefix) {
		return "", false
	}
	if !strings.EqualFold(authz[:len(bearerPrefix)], bearerPrefix) {
		return "", false
	}
	token := strings.TrimSpace(authz[len(bearerPrefix):])
	if token == "" {
		return "", false
	}
	return token, true
}

// IsCallerAuthorized checks fail-closed same-namespace caller allowlist on NexusConnection.
func IsCallerAuthorized(conn *v1alpha1.NexusConnection, caller CallerIdentity) bool {
	if conn == nil || conn.Namespace != caller.Namespace {
		return false
	}
	if conn.Spec.ESOBridge == nil || len(conn.Spec.ESOBridge.AllowedCallers) == 0 {
		return false
	}
	for _, allowed := range conn.Spec.ESOBridge.AllowedCallers {
		if allowed.ServiceAccountName == caller.ServiceAccount {
			return true
		}
	}
	return false
}

// IsKeyAllowed checks whether key is permitted by NexusConnection.spec.esoBridge.allowedKeys.
// An empty allowedKeys list permits all keys in the service.
func IsKeyAllowed(conn *v1alpha1.NexusConnection, key string) bool {
	if conn == nil || conn.Spec.ESOBridge == nil || len(conn.Spec.ESOBridge.AllowedKeys) == 0 {
		return true
	}
	return slices.Contains(conn.Spec.ESOBridge.AllowedKeys, key)
}
