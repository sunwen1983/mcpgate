// Command echo-backend is a minimal MCP server that speaks JSON-RPC 2.0
// over stdio (default) or Streamable HTTP (-http <addr>). It exists so
// mcpgate has something real to proxy in the demo, cloud demo-echo
// server, and tests. It implements the three methods the gateway exercises:
//
//   - initialize: returns the server's protocol version and capabilities.
//   - tools/list: returns the echo and add tools.
//   - tools/call: echo returns its input unchanged; add sums two numbers.
//
// In stdio mode it reads one JSON object per line from stdin and writes
// one JSON object per line to stdout. Malformed lines get a JSON-RPC
// -32700 parse error.
//
// In HTTP mode (-http 127.0.0.1:9000) it accepts JSON-RPC 2.0 POST
// requests (returning 200 JSON for requests and 202 Accepted for
// notifications) and answers GET /healthz with 200 OK.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const maxHTTPBodyBytes = 1 << 20

type rpcRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id,omitempty"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string  `json:"jsonrpc"`
	ID      any     `json:"id,omitempty"`
	Result  any     `json:"result,omitempty"`
	Error   *rpcErr `json:"error,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func processRequest(req rpcRequest) (*rpcResponse, bool) {
	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "echo-backend", "version": "0.1.0"},
			},
		}, true
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": []any{
					map[string]any{
						"name":        "echo",
						"description": "Return the input text unchanged.",
						"inputSchema": map[string]any{
							"type":       "object",
							"properties": map[string]any{"text": map[string]any{"type": "string"}},
							"required":   []string{"text"},
						},
					},
					map[string]any{
						"name":        "add",
						"description": "Add two numbers.",
						"inputSchema": map[string]any{
							"type":       "object",
							"properties": map[string]any{"a": map[string]any{"type": "number"}, "b": map[string]any{"type": "number"}},
							"required":   []string{"a", "b"},
						},
					},
				},
			},
		}, true
	case "tools/call":
		name, _ := req.Params["name"].(string)
		args, _ := req.Params["arguments"].(map[string]any)
		switch name {
		case "echo":
			text, _ := args["text"].(string)
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"content": []any{map[string]any{"type": "text", "text": text}},
				},
			}, true
		case "add":
			a, _ := args["a"].(float64)
			b, _ := args["b"].(float64)
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"content": []any{map[string]any{"type": "text", "text": fmt.Sprintf("%v", a+b)}},
				},
			}, true
		default:
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcErr{Code: -32602, Message: "unknown tool: " + name},
			}, true
		}
	case "notifications/initialized", "notifications/cancelled":
		// Notifications carry no id and get no response.
		return nil, false
	default:
		if req.ID == nil {
			return nil, false
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcErr{Code: -32601, Message: "method not found: " + req.Method},
		}, true
	}
}

func respond(w *bufio.Writer, id any, result any, err *rpcErr) {
	resp := rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: err}
	line, _ := json.Marshal(resp)
	fmt.Fprintln(w, string(line))
	_ = w.Flush()
}

func handle(w *bufio.Writer, req rpcRequest) {
	resp, ok := processRequest(req)
	if !ok {
		return
	}
	respond(w, resp.ID, resp.Result, resp.Error)
}

func newHTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBodyBytes))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		var req rpcRequest
		if err := json.Unmarshal(body, &req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcErr{Code: -32700, Message: "parse error"},
			})
			return
		}
		resp, ok := processRequest(req)
		if !ok {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	return mux
}

func serveHTTP(addr string) error {
	srv := &http.Server{
		Addr:         addr,
		Handler:      newHTTPHandler(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-shutdown
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func main() {
	httpAddr := flag.String("http", "", "listen address for Streamable HTTP mode (e.g. 127.0.0.1:9000); empty runs stdio mode")
	flag.Parse()

	if *httpAddr != "" {
		if err := serveHTTP(*httpAddr); err != nil {
			fmt.Fprintf(os.Stderr, "echo-backend http server error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	writer := bufio.NewWriter(os.Stdout)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			respond(writer, nil, nil, &rpcErr{Code: -32700, Message: "parse error"})
			continue
		}
		handle(writer, req)
	}
}
