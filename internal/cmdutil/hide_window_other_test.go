//go:build !windows

package cmdutil

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestHideWindowKillsProcessGroupOnTimeoutAndLeavesPlainCommandSafe(t *testing.T) {
	// Plain exec.Command (without context) must not fail to start when HideWindow is called.
	plain := exec.Command("true")
	HideWindow(plain)
	if plain.Cancel != nil {
		t.Fatalf("expected Cancel to remain nil for plain exec.Command")
	}
	if err := plain.Run(); err != nil {
		t.Fatalf("plain command failed after HideWindow: %v", err)
	}

	// CommandContext spawning a child holding stdout open must terminate promptly on timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 30 & wait")
	HideWindow(cmd)
	start := time.Now()
	_ = cmd.Run()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected process group killed promptly on timeout, took %v", elapsed)
	}
}
