package fim

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFIMBaselineScanDiffAndExclusionsReadOnly(t *testing.T) {
	dir := t.TempDir()
	critFile := filepath.Join(dir, "sshd_config")
	tmpFile := filepath.Join(dir, "ignored.tmp")
	if err := os.WriteFile(critFile, []byte("PermitRootLogin no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpFile, []byte("scratch"), 0o600); err != nil {
		t.Fatal(err)
	}

	exclusions := []string{"*.tmp", "*.log"}
	base := ScanPaths([]string{dir}, exclusions, 100, 1024*1024)
	if len(base) != 1 {
		t.Fatalf("expected 1 non-excluded file in baseline, got %d", len(base))
	}
	origHash := base[filepath.Clean(critFile)].SHA256

	// Modify watched file and create a new file
	if err := os.WriteFile(critFile, []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newScript := filepath.Join(dir, "drop.ps1")
	if err := os.WriteFile(newScript, []byte("Write-Output 'test'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cur := ScanPaths([]string{dir}, exclusions, 100, 1024*1024)
	changes := DiffAgainstBaseline(base, cur)
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes (MODIFIED + CREATED), got %d: %+v", len(changes), changes)
	}
	foundCritMod := false
	for _, ch := range changes {
		if ch.ChangeType == "MODIFIED" && ch.FilePath == filepath.Clean(critFile) {
			foundCritMod = true
			if ch.Severity != "CRITICAL" || ch.PrevSHA256 != origHash || ch.NewSHA256 == origHash {
				t.Fatalf("unexpected critical modify classification: %+v", ch)
			}
		}
	}
	if !foundCritMod {
		t.Fatal("missing CRITICAL MODIFIED event for sshd_config")
	}
}
