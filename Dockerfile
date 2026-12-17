# syntax=docker/dockerfile:1

FROM golang:1.27.5-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=0.1.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags "-s -w -X github.com/Amirhosseing/preflight-detect/internal/version.Version=${VERSION} -X github.com/Amirhosseing/preflight-detect/internal/version.Commit=${COMMIT} -X github.com/Amirhosseing/preflight-detect/internal/version.Date=${BUILD_DATE}" \
      -o /out/preflight-detect ./cmd/preflight-detect

FROM alpine:latest
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 detect

COPY --from=build /out/preflight-detect /usr/local/bin/preflight-detect
COPY --from=build /src/rules /opt/preflight-detect/rules
COPY --from=build /src/fixtures /opt/preflight-detect/fixtures
COPY --from=build /src/scripts/action-entrypoint.sh /usr/local/bin/action-entrypoint.sh
RUN chmod +x /usr/local/bin/action-entrypoint.sh

ENV PREFLIGHT_DETECT_RULES=/opt/preflight-detect/rules \
    PREFLIGHT_DETECT_FIXTURES=/opt/preflight-detect/fixtures

# The GitHub Actions Docker runner mounts the repository at /github/workspace.
WORKDIR /github/workspace

ENTRYPOINT ["/usr/local/bin/action-entrypoint.sh"]
