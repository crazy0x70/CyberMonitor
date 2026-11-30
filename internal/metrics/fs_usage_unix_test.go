//go:build !windows

package metrics

import "testing"

func TestComputeFilesystemUsageBlockSizeAndUnderflow(t *testing.T) {
	if _, err := computeFilesystemUsage(100, 50, 0); err == nil {
		t.Fatalf("expected error for zero block size")
	}
	if _, err := computeFilesystemUsage(100, 50, -4096); err == nil {
		t.Fatalf("expected error for negative block size")
	}

	// bfree > blocks must not underflow uint64.
	usage, err := computeFilesystemUsage(100, 120, 4096)
	if err != nil {
		t.Fatalf("computeFilesystemUsage failed: %v", err)
	}
	if usage.Used != 0 || usage.Total != 100*4096 || usage.Free != 120*4096 {
		t.Fatalf("unexpected usage on bfree > blocks: %+v", usage)
	}

	normal, err := computeFilesystemUsage(1000, 250, 4096)
	if err != nil {
		t.Fatalf("computeFilesystemUsage failed: %v", err)
	}
	if normal.Total != 1000*4096 || normal.Used != 750*4096 || normal.Free != 250*4096 {
		t.Fatalf("unexpected normal usage: %+v", normal)
	}
}
