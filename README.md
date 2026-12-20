# Westyx Nexus Kubernetes Operator

First-party Kubernetes Operator and optional External Secrets Operator (ESO) v1 WIF Bridge for [Westyx Nexus](https://westyx.dev).

## Features

- **Declarative GitOps sync (`nexus.westyx.dev/v1alpha1`):** Reconciles `NexusConnection` and `NexusSecret` CRDs into native Kubernetes `Secret` (including `type=file` base64 decoding) and `ConfigMap` objects.
- **Keyless Kubernetes WIF:** Mints short-lived ServiceAccount JWTs via the Kubernetes `TokenRequest` API with an operator-pinned audience (`--wif-audience`, default `westyx-nexus`) and exchanges them at `POST /v1/auth/token-exchange`.
- **Opt-in API Key Fallback:** Supports same-namespace `wxs_` API key Secrets labeled `nexus.westyx.dev/type: api-key`.
- **Live SSE + ETag Polling:** Subscribes to `GET /v1/stream` with proactive WIF token refresh and automatic fallback to `GET /v1/sync` (`ETag` / `304 Not Modified`).
- **Defense-in-Depth Security:**
  - Strictly same-namespace references (no `namespace` fields in CRD schemas).
  - Explicit `--allowed-endpoint-hosts` allowlist (default `*.westyx.dev`).
  - HTTP redirects disabled (`http.ErrUseLastResponse`) so credentials never leak across redirects.
  - Target ownership protection refuses to overwrite unmanaged or foreign Secrets/ConfigMaps (`TargetOwnershipConflict`).
  - Fail-safe reconciliation preserves existing Secrets and ConfigMaps during upstream outages.
- **Optional ESO v1 WIF Bridge (`--mode=eso-bridge` or `--mode=all`):** Mandatory TLS 1.2+, dedicated `TokenReview` audience (`nexus-eso-bridge`), operator-minted/rotated `external-secrets.io/type: webhook` caller Secrets, fail-closed same-namespace CRD authorization, uniform `404` responses, `allowedKeys` filtering, caller-scoped cache, and per-caller rate limiting.

## Quick Start (Helm)

```bash
helm install nexus-operator oci://ghcr.io/westyxdev/charts/nexus-k8s-operator \
  --namespace nexus-system \
  --create-namespace
```

To allow self-hosted Nexus domains (for example `*.nexus.example.com`), pass `allowedEndpointHosts` explicitly:

```bash
helm upgrade --install nexus-operator oci://ghcr.io/westyxdev/charts/nexus-k8s-operator \
  --namespace nexus-system \
  --set 'allowedEndpointHosts={*.westyx.dev,*.nexus.example.com}'
```

## Example `NexusConnection` and `NexusSecret`

```yaml
apiVersion: nexus.westyx.dev/v1alpha1
kind: NexusConnection
metadata:
  name: payments-prod
  namespace: payments
spec:
  endpoint: https://payments-prod.westyx.dev
  auth:
    wif:
      serviceAccountRef:
        name: payments-api
---
apiVersion: nexus.westyx.dev/v1alpha1
kind: NexusSecret
metadata:
  name: payments-runtime
  namespace: payments
spec:
  connectionRef:
    name: payments-prod
  refreshInterval: 5m
  sseEnabled: true
  targetSecret:
    name: payments-secrets
    decodeBase64Files: true
  targetConfigMap:
    name: payments-config
  rollout:
    enabled: true
    workloads:
      - kind: Deployment
        name: payments-api
```

## License

Apache License 2.0 - see [LICENSE](LICENSE).
