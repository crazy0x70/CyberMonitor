package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"strings"
	"testing"
)

func FuzzLookupChecksum(f *testing.F) {
	sumA := strings.Repeat("a", 64)
	sumB := strings.Repeat("B", 64)
	f.Add(sumA+"  cyber-monitor-agent-linux-amd64\n", "cyber-monitor-agent-linux-amd64")
	f.Add(sumB+" *./cyber-monitor-server-linux-arm64\n", "cyber-monitor-server-linux-arm64")
	f.Add(sumA+"  asset\n"+sumB+"  asset\n", "asset")
	f.Add("not-hex  asset\n", "asset")
	f.Add(sumA+"  ../asset\n", "asset")
	f.Add(sumA+"  dir/asset\n", "asset")
	f.Add("", "asset")
	f.Add(sumA+"  asset extra\n", "asset")

	f.Fuzz(func(t *testing.T, contents, filename string) {
		got, err := lookupChecksum(contents, filename)
		if err != nil {
			if got != "" {
				t.Fatalf("non-empty digest %q returned alongside error %v", got, err)
			}
			return
		}
		// Any accepted checksum MUST be exact lowercase 64-char hex SHA-256.
		if len(got) != 64 || got != strings.ToLower(got) {
			t.Fatalf("returned digest not lowercase 64-char hex: %q", got)
		}
		if _, decErr := hex.DecodeString(got); decErr != nil {
			t.Fatalf("returned digest not valid hex: %q (%v)", got, decErr)
		}
		// Must correspond to an exact matching two-field line (with optional '*' or './' prefix only).
		matched := false
		for line := range strings.SplitSeq(contents, "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			normName := strings.TrimPrefix(strings.TrimPrefix(fields[1], "*"), "./")
			if normName != filename {
				continue
			}
			matched = true
			if strings.ToLower(strings.TrimSpace(fields[0])) != got {
				t.Fatalf("conflicting digest %q vs returned %q for %q", fields[0], got, filename)
			}
		}
		if !matched {
			t.Fatalf("lookupChecksum returned %q without a matching line for %q", got, filename)
		}
	})
}

func TestPropLookupChecksumInvariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x09da7e20, 0x20261210))
	names := []string{
		"cyber-monitor-agent-linux-amd64",
		"cyber-monitor-agent-windows-amd64.exe",
		"cyber-monitor-server-darwin-arm64",
		"cyber-monitor-server-freebsd-amd64",
	}
	for iter := range 200 {
		target := names[rng.IntN(len(names))]
		h1 := sha256.Sum256([]byte{byte(iter), byte(iter >> 8), 1})
		h2 := sha256.Sum256([]byte{byte(iter), byte(iter >> 8), 2})
		d1 := hex.EncodeToString(h1[:])
		d2 := hex.EncodeToString(h2[:])
		if rng.IntN(2) == 0 {
			d1 = strings.ToUpper(d1)
		}

		// Valid forms (plain, '*', './', '*./') must resolve to exact lowercase digest.
		prefix := []string{"", "*", "./", "*./"}[rng.IntN(4)]
		manifest := d2 + "  other-asset\n" + d1 + "  " + prefix + target + "\n"
		got, err := lookupChecksum(manifest, target)
		if err != nil || got != strings.ToLower(d1) {
			t.Fatalf("iter %d: valid manifest lookup failed: got=%q err=%v want=%q", iter, got, err, strings.ToLower(d1))
		}

		// Duplicate identical digest must succeed; conflicting digest must fail.
		dupSame := manifest + strings.ToLower(d1) + " *" + target + "\n"
		if got2, err := lookupChecksum(dupSame, target); err != nil || got2 != strings.ToLower(d1) {
			t.Fatalf("iter %d: identical duplicate failed: got=%q err=%v", iter, got2, err)
		}
		conflict := manifest + d2 + "  " + target + "\n"
		if _, err := lookupChecksum(conflict, target); err == nil {
			t.Fatalf("iter %d: conflicting digests unexpectedly accepted", iter)
		}

		// Traversal / subdirectory prefix must NEVER match basename target.
		for _, badName := range []string{"../" + target, "sub/" + target, "/" + target, target + ".bak", ".." + target} {
			badManifest := d1 + "  " + badName + "\n"
			if _, err := lookupChecksum(badManifest, target); err == nil {
				t.Fatalf("iter %d: traversal/mismatch entry %q unexpectedly matched %q", iter, badName, target)
			}
		}

		// Malformed digest lengths/chars must always fail.
		for _, badDigest := range []string{d1[:63], d1 + "0", strings.Repeat("g", 64), "deadbeef"} {
			if _, err := lookupChecksum(badDigest+"  "+target+"\n", target); err == nil {
				t.Fatalf("iter %d: invalid digest %q unexpectedly accepted", iter, badDigest)
			}
		}
	}
}
