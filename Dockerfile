# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26.11 AS builder

ARG TARGETOS=linux
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/manager ./cmd/manager

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /
COPY --from=builder /out/manager /manager

USER 65532:65532

ENTRYPOINT ["/manager"]
