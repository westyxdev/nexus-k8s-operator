# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-20

### Added
- `nexus.westyx.dev/v1alpha1` CRDs: `NexusConnection` and `NexusSecret` with strict same-namespace isolation (no `namespace` fields on credential, connection, or workload references).
- Keyless Kubernetes Workload Identity Federation (WIF) via `TokenRequest` with operator-pinned `--wif-audience` (default `westyx-nexus`) and opt-in `nexus.westyx.dev/type: api-key` `wxs_` Secret fallback.
- Endpoint allowlist (`--allowed-endpoint-hosts`, default `*.westyx.dev`) and redirect-disabled HTTP client.
- Single-call `GET /v1/sync` with `ETag` (`304 Not Modified`), `type=file` base64 decoding, lossless typed ConfigMap serialization, and live `/v1/stream` SSE with proactive WIF session refresh and polling fallback.
- Target ownership protection (`TargetOwnershipConflict` without overwriting foreign Secrets/ConfigMaps), fail-safe preservation on upstream 5xx errors, optional Deployment/StatefulSet `nexus.westyx.dev/sync-hash` rollout trigger, and Prometheus metrics.
- Optional `--mode=eso-bridge` / `--mode=all` ESO v1 WIF Bridge with mandatory TLS 1.2+, dedicated `TokenReview` audience (`nexus-eso-bridge`), operator-minted/rotated caller token Secrets (`15m` TTL rotated at 50%), fail-closed same-namespace CRD authorization, uniform `404` responses, `allowedKeys` filtering, caller-scoped caching, and per-caller rate limiting.
- Multi-arch Distroless container image (`linux/amd64`, `linux/arm64`) and Helm v3 chart (`charts/nexus-k8s-operator/`) with least-privilege RBAC, hardened `securityContext`, and default-deny `NetworkPolicy`.
