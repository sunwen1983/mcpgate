package gateway

// Test hooks. This file is compiled only under `go test`.

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/config"
)

// testHelper is the subset of *testing.T and *testing.B used by the
// test-server constructors, so benchmarks can reuse the same setup
// instead of building a second harness.
type testHelper interface {
	Helper()
	Fatalf(format string, args ...any)
	Cleanup(func())
}

// NewTestServer builds a Gateway whose backend factory always returns fake,
// and serves it on an httptest server.
func NewTestServer(t testHelper, cfg *config.Config, fake backend.Backend) *httptest.Server {
	t.Helper()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	g, err := newWithBackendFactory(cfg, logger, "", func(c config.Backend) (backend.Backend, error) {
		return fake, nil
	})
	if err != nil {
		t.Fatalf("newWithBackendFactory: %v", err)
	}
	t.Cleanup(g.Close)
	return httptest.NewServer(g)
}

// NewTestServerWithConfigPath is NewTestServer for a gateway that reloads
// its config from configPath: POST /admin/reload re-reads that file.
func NewTestServerWithConfigPath(t *testing.T, cfg *config.Config, fake backend.Backend, configPath string) *httptest.Server {
	t.Helper()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	g, err := newWithBackendFactory(cfg, logger, configPath, func(c config.Backend) (backend.Backend, error) {
		return fake, nil
	})
	if err != nil {
		t.Fatalf("newWithBackendFactory: %v", err)
	}
	t.Cleanup(g.Close)
	return httptest.NewServer(g)
}

// NewTestGateway builds a Gateway with a caller-supplied backend factory,
// for tests that drive the Gateway directly (e.g. the stdio transport).
func NewTestGateway(t *testing.T, cfg *config.Config, factory func(config.Backend) (backend.Backend, error)) *Gateway {
	t.Helper()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	g, err := newWithBackendFactory(cfg, logger, "", factory)
	if err != nil {
		t.Fatalf("newWithBackendFactory: %v", err)
	}
	t.Cleanup(g.Close)
	return g
}

// NewTestCloudGateway builds a cloud-mode Gateway with a
// caller-supplied backend factory, for tests that drive the Gateway
// directly (e.g. the tenant registry tests). The caller owns the
// store and closes it; the gateway never closes it.
func NewTestCloudGateway(t *testing.T, cfg *config.Config, store cloud.Store, opts CloudOptions, factory func(config.Backend) (backend.Backend, error)) *Gateway {
	t.Helper()
	return NewTestCloudGatewayWithLogger(t, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)), store, opts, factory)
}

// NewTestCloudGatewayWithLogger is NewTestCloudGateway with a caller-supplied
// logger so tests can assert on structured log output (e.g. zero secret leaks).
func NewTestCloudGatewayWithLogger(t *testing.T, cfg *config.Config, logger *slog.Logger, store cloud.Store, opts CloudOptions, factory func(config.Backend) (backend.Backend, error)) *Gateway {
	t.Helper()
	g, err := newCloudWithBackendFactory(cfg, logger, "", store, opts, factory)
	if err != nil {
		t.Fatalf("newCloudWithBackendFactory: %v", err)
	}
	t.Cleanup(g.Close)
	return g
}

// NewTestGatewayWithConfigPath is NewTestGateway for a gateway that
// reloads its config from configPath (e.g. ReloadFromFile tests).
func NewTestGatewayWithConfigPath(t *testing.T, cfg *config.Config, factory func(config.Backend) (backend.Backend, error), configPath string) *Gateway {
	t.Helper()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	g, err := newWithBackendFactory(cfg, logger, configPath, factory)
	if err != nil {
		t.Fatalf("newWithBackendFactory: %v", err)
	}
	t.Cleanup(g.Close)
	return g
}

// FlushUsageForTest drains the gateway's usage buffer into the store,
// so tests can assert on persisted rows without waiting for the
// flush interval. It is a no-op in OSS mode (no recorder).
func (g *Gateway) FlushUsageForTest(ctx context.Context) error {
	if g.usageRecorder == nil {
		return nil
	}
	return g.usageRecorder.flush(ctx)
}
