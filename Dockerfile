# syntax=docker/dockerfile:1
# mcpgate image: the gateway plus the echo demo backend and its config,
# so `docker run --rm -p 8080:8080 ghcr.io/sunwen1983/mcpgate:main`
# serves a working gateway with no config file of your own.
# For your own backends, mount a config: -v $PWD/config.yaml:/app/config.yaml
# (and point it at your backends instead of the demo echo backend).
# The demo config uses the demo API key "test-only-demo-key" — rotate it for real use.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY examples/ ./examples/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mcpgate ./cmd/mcpgate \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/echo-backend ./examples/echo-backend

FROM alpine:3.25
RUN apk add --no-cache ca-certificates
WORKDIR /app
LABEL io.modelcontextprotocol.server.name="io.github.sunwen1983/mcpgate"
COPY --from=build /out/mcpgate /out/echo-backend /app/
COPY examples/config.yaml /app/config.yaml
EXPOSE 8080
ENTRYPOINT ["/app/mcpgate"]
CMD ["-config", "/app/config.yaml"]
