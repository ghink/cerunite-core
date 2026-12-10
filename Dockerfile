FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
WORKDIR /source
COPY go.mod go.sum ./
# cspell:ignore GOPROXY
ARG GOPROXY
RUN go mod download
COPY ./ ./
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -tags no_otel -ldflags="-s -w -X main.buildVersion=$VERSION" -o /out/cerunite .

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS runtime
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 cerunite \
    && adduser -D -H -u 10001 -G cerunite cerunite \
    && mkdir -p /app/secrets /app/media /app/installation \
    && chown -R cerunite:cerunite /app
WORKDIR /app
COPY ./LICENSE /usr/share/cerunite/LICENSE
USER 10001:10001
ENV CERUNITE_SERVER_ADDRESS=0.0.0.0:8080 CERUNITE_SETUP_DIR=/app/installation
EXPOSE 8080
ENTRYPOINT ["/app/cerunite"]
CMD ["serve"]

FROM runtime AS release
ARG TARGETPLATFORM
COPY --chmod=0755 bin/${TARGETPLATFORM}/cerunite /app/cerunite

FROM runtime AS production
COPY --from=build /out/cerunite /app/cerunite
