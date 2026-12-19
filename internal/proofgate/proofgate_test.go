package proofgate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestVerify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"status": "verified", "receipt": "abc"})
	}))
	defer srv.Close()
	os.Setenv("PROOFGATE_URL", srv.URL)
	defer os.Unsetenv("PROOFGATE_URL")
	v, err := Verify(json.RawMessage(`{}`))
	if err != nil || v.Status != "verified" {
		t.Fatalf("got %v %v", v, err)
	}
}
