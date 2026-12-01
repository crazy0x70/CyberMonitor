//go:build windows

package metrics

import (
	"context"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsNativeStructLayoutsAndSafeProbes(t *testing.T) {
	if got := unsafe.Sizeof(windowsDiskPerformance{}); got != 88 {
		t.Fatalf("unexpected DISK_PERFORMANCE size: got %d, want 88", got)
	}
	wantDirInfoSize := 2 * unsafe.Sizeof(windows.NTUnicodeString{})
	if got := unsafe.Sizeof(ntObjectDirectoryInformation{}); got != wantDirInfoSize {
		t.Fatalf("unexpected OBJECT_DIRECTORY_INFORMATION size: got %d, want %d", got, wantDirInfoSize)
	}

	// Ensure safe helpers compile and execute without panicking on Windows.
	if _, err := listLocalPartitions(nil); err != nil {
		t.Fatalf("listLocalPartitions failed: %v", err)
	}
	if _, err := readLocalDiskIOCounters(nil); err != nil {
		t.Fatalf("readLocalDiskIOCounters failed: %v", err)
	}
	_ = discoverWindowsUserSessionDriveTargets(context.Background(), map[string]struct{}{}, map[string]struct{}{})
}

func TestSafeNTUnicodeStringInBufferBoundsAndMaximumLength(t *testing.T) {
	buf := make([]byte, 32)
	// Write UTF-16LE "Z:" at offset 3 (intentionally unaligned offset to verify byte-safe decode)
	buf[3] = 'Z'
	buf[4] = 0
	buf[5] = ':'
	buf[6] = 0

	bufStart := uintptr(unsafe.Pointer(&buf[0]))
	ptrAt3 := (*uint16)(unsafe.Pointer(&buf[3]))

	// MaximumLength == 0 (smaller than Length) must NOT panic and must decode strictly by Length.
	uZeroMax := windows.NTUnicodeString{Length: 4, MaximumLength: 0, Buffer: ptrAt3}
	if got := safeNTUnicodeStringInBuffer(buf, bufStart, uZeroMax); got != "Z:" {
		t.Fatalf("MaximumLength=0 decoded %q, want Z:", got)
	}

	// MaximumLength extending far past bufEnd must NOT read out of bounds.
	uHugeMax := windows.NTUnicodeString{Length: 4, MaximumLength: 4096, Buffer: ptrAt3}
	if got := safeNTUnicodeStringInBuffer(buf, bufStart, uHugeMax); got != "Z:" {
		t.Fatalf("MaximumLength=4096 decoded %q, want Z:", got)
	}

	// Length exceeding remaining buffer must return empty string safely.
	uTooLong := windows.NTUnicodeString{Length: 64, MaximumLength: 64, Buffer: ptrAt3}
	if got := safeNTUnicodeStringInBuffer(buf, bufStart, uTooLong); got != "" {
		t.Fatalf("overlong Length decoded %q, want empty", got)
	}

	// Odd Length or nil Buffer or out-of-buffer pointer must return empty string safely.
	if got := safeNTUnicodeStringInBuffer(buf, bufStart, windows.NTUnicodeString{Length: 3, MaximumLength: 4, Buffer: ptrAt3}); got != "" {
		t.Fatalf("odd Length decoded %q, want empty", got)
	}
	if got := safeNTUnicodeStringInBuffer(buf, bufStart, windows.NTUnicodeString{Length: 4, MaximumLength: 4, Buffer: nil}); got != "" {
		t.Fatalf("nil Buffer decoded %q, want empty", got)
	}
	var outside uint16 = 'X'
	if got := safeNTUnicodeStringInBuffer(buf, bufStart, windows.NTUnicodeString{Length: 2, MaximumLength: 2, Buffer: &outside}); got != "" {
		t.Fatalf("outside Buffer decoded %q, want empty", got)
	}
}
