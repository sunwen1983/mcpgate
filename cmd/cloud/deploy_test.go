package main

import (
	"os"
	"runtime"
	"testing"
)

// deploy/entrypoint.sh is the Fly Machine ENTRYPOINT and is also run
// directly from a checkout, so it must keep its executable bit in git.
// An API-based push once flattened it from 100755 to 100644 (the
// Dockerfile.cloud chmod masked it in the image); this guard turns CI
// red if that happens again.
func TestDeployEntrypointIsExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not meaningful on Windows checkouts")
	}
	info, err := os.Stat("../../deploy/entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0o111 == 0 {
		t.Errorf("deploy/entrypoint.sh mode = %v, want an executable bit set (git mode 100755)", info.Mode())
	}
}
