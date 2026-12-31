package fim

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileSnapshot captures read-only integrity state without ever modifying monitored files.
type FileSnapshot struct {
	Path    string `json:"file_path"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size_bytes"`
	Mode    string `json:"file_mode"`
	ModTime int64  `json:"mtime_epoch"`
}

// ChangeEvent represents a debounced filesystem state transition relative to an approved baseline.
type ChangeEvent struct {
	FilePath   string `json:"file_path"`
	ChangeType string `json:"change_type"` // CREATED | MODIFIED | DELETED | PERMISSION_CHANGE
	PrevSHA256 string `json:"prev_sha256,omitempty"`
	NewSHA256  string `json:"new_sha256,omitempty"`
	PrevMode   string `json:"prev_mode,omitempty"`
	NewMode    string `json:"new_mode,omitempty"`
	Severity   string `json:"severity"`
	ObservedAt string `json:"observed_at"`
}

// ShouldExclude checks basename and path suffixes against simple glob exclusion rules.
func ShouldExclude(path string, exclusions []string) bool {
	base := filepath.Base(path)
	clean := filepath.ToSlash(path)
	for _, pat := range exclusions {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if matched, err := filepath.Match(pat, base); err == nil && matched {
			return true
		}
		if matched, err := filepath.Match(pat, clean); err == nil && matched {
			return true
		}
	}
	return false
}

// HashFileReadOnly computes SHA-256 over a regular file (skipping symlinks & files > maxBytes).
func HashFileReadOnly(path string, maxBytes int64) (FileSnapshot, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return FileSnapshot{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return FileSnapshot{}, os.ErrInvalid
	}
	if info.IsDir() || info.Size() > maxBytes {
		return FileSnapshot{}, os.ErrInvalid
	}
	f, err := os.Open(path) // #nosec G304 -- validated regular file inside configured FIM watch path
	if err != nil {
		return FileSnapshot{}, err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.CopyBuffer(h, io.LimitReader(f, maxBytes), make([]byte, 64*1024)); err != nil {
		return FileSnapshot{}, err
	}
	return FileSnapshot{
		Path:    filepath.Clean(path),
		SHA256:  hex.EncodeToString(h.Sum(nil)),
		Size:    info.Size(),
		Mode:    info.Mode().String(),
		ModTime: info.ModTime().UTC().Unix(),
	}, nil
}

// ScanPaths walks watchPaths safely in read-only mode up to maxFiles, honoring exclusions.
func ScanPaths(watchPaths, exclusions []string, maxFiles int, maxFileBytes int64) map[string]FileSnapshot {
	if maxFiles <= 0 {
		maxFiles = 2000
	}
	if maxFileBytes <= 0 {
		maxFileBytes = 32 * 1024 * 1024
	}
	out := make(map[string]FileSnapshot)
	for _, root := range watchPaths {
		root = filepath.Clean(strings.TrimSpace(root))
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || len(out) >= maxFiles {
				return nil
			}
			if ShouldExclude(p, exclusions) {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d != nil && (d.IsDir() || d.Type()&os.ModeSymlink != 0) {
				return nil
			}
			if snap, hErr := HashFileReadOnly(p, maxFileBytes); hErr == nil {
				out[snap.Path] = snap
			}
			return nil
		})
	}
	return out
}

// DiffAgainstBaseline classifies creations, modifications, deletions, and permission changes cleanly.
func DiffAgainstBaseline(baseline, current map[string]FileSnapshot) []ChangeEvent {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	var changes []ChangeEvent

	for p, base := range baseline {
		cur, ok := current[p]
		if !ok {
			changes = append(changes, ChangeEvent{
				FilePath:   p,
				ChangeType: "DELETED",
				PrevSHA256: base.SHA256,
				PrevMode:   base.Mode,
				Severity:   classifySeverity(p, "DELETED"),
				ObservedAt: nowStr,
			})
			continue
		}
		if cur.SHA256 != base.SHA256 {
			changes = append(changes, ChangeEvent{
				FilePath:   p,
				ChangeType: "MODIFIED",
				PrevSHA256: base.SHA256,
				NewSHA256:  cur.SHA256,
				PrevMode:   base.Mode,
				NewMode:    cur.Mode,
				Severity:   classifySeverity(p, "MODIFIED"),
				ObservedAt: nowStr,
			})
		} else if cur.Mode != base.Mode {
			changes = append(changes, ChangeEvent{
				FilePath:   p,
				ChangeType: "PERMISSION_CHANGE",
				PrevSHA256: base.SHA256,
				NewSHA256:  cur.SHA256,
				PrevMode:   base.Mode,
				NewMode:    cur.Mode,
				Severity:   classifySeverity(p, "PERMISSION_CHANGE"),
				ObservedAt: nowStr,
			})
		}
	}
	for p, cur := range current {
		if _, ok := baseline[p]; !ok {
			changes = append(changes, ChangeEvent{
				FilePath:   p,
				ChangeType: "CREATED",
				NewSHA256:  cur.SHA256,
				NewMode:    cur.Mode,
				Severity:   classifySeverity(p, "CREATED"),
				ObservedAt: nowStr,
			})
		}
	}
	return changes
}

func classifySeverity(path, changeType string) string {
	low := strings.ToLower(path)
	sensitiveExt := strings.HasSuffix(low, ".exe") ||
		strings.HasSuffix(low, ".dll") ||
		strings.HasSuffix(low, ".ps1") ||
		strings.HasSuffix(low, ".sh") ||
		strings.HasSuffix(low, ".conf") ||
		strings.HasSuffix(low, ".key") ||
		strings.HasSuffix(low, ".pem") ||
		strings.Contains(low, "sshd_config") ||
		strings.Contains(low, "sudoers")
	if sensitiveExt && (changeType == "MODIFIED" || changeType == "DELETED") {
		return "CRITICAL"
	}
	if changeType == "DELETED" || changeType == "PERMISSION_CHANGE" {
		return "HIGH"
	}
	if changeType == "MODIFIED" {
		return "HIGH"
	}
	return "MEDIUM"
}
