// Package proofgate integrates ProofGate contract verification into mcpgate.
// When PROOFGATE_URL is set, tool calls require a verified contract receipt.
package proofgate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"
)

type Verdict struct {
	Status         string            `json:"status"`
	Counterexample map[string]string `json:"counterexample"`
	Receipt        string            `json:"receipt"`
}

func Enabled() bool { return os.Getenv("PROOFGATE_URL") != "" }

func Verify(contract json.RawMessage) (*Verdict, error) {
	url := os.Getenv("PROOFGATE_URL") + "/verify"
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(contract))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var v Verdict
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return nil, err
	}
	if v.Status != "verified" {
		return &v, fmt.Errorf("contract not verified: %s counterexample=%v", v.Status, v.Counterexample)
	}
	return &v, nil
}
