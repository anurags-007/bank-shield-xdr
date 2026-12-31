package spool

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// DurableSpool provides crash-safe local JSONL buffering and DLQ persistence.
type DurableSpool struct {
	mu      sync.Mutex
	dir     string
	walPath string
	dlqPath string
	chkPath string
}

// NewDurableSpool initializes the spool directory with restrictive permissions.
func NewDurableSpool(dir string) (*DurableSpool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &DurableSpool{
		dir:     dir,
		walPath: filepath.Join(dir, "events.wal.jsonl"),
		dlqPath: filepath.Join(dir, "events.dlq.jsonl"),
		chkPath: filepath.Join(dir, "checkpoint.json"),
	}, nil
}

// AppendWAL writes an event to the durable WAL file and syncs it to disk.
func (s *DurableSpool) AppendWAL(ev telemetry.Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// AppendDLQ records a permanently failed event with its failure reason.
func (s *DurableSpool) AppendDLQ(ev telemetry.Event, reason string) error {
	entry := map[string]any{
		"event":  ev,
		"reason": telemetry.SanitizeText(reason, 255),
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.dlqPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// ReplayWAL reads pending WAL events from disk for crash recovery.
func (s *DurableSpool) ReplayWAL() ([]telemetry.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(s.walPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var events []telemetry.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev telemetry.Event
		if err := json.Unmarshal(line, &ev); err == nil {
			events = append(events, ev)
		}
	}
	return events, sc.Err()
}

// SaveCheckpoint atomically persists the last processed event ID.
func (s *DurableSpool) SaveCheckpoint(lastEventID string, count uint64) error {
	payload, err := json.Marshal(map[string]any{
		"last_event_id": lastEventID,
		"processed":     count,
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tmp, err := os.CreateTemp(s.dir, "chk-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, 0o600)
	return os.Rename(tmpName, s.chkPath)
}
