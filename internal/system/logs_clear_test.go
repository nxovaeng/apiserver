package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 清理测试注入候选表与 journal 函数，不碰真实 /var/log、不跑 journalctl。
func withClearStubs(t *testing.T, candidates map[string][]string, journalErr error) *bool {
	t.Helper()
	oldCandidates := logFileCandidates
	oldJournal := journalClearFn
	called := false
	logFileCandidates = candidates
	journalClearFn = func() error {
		called = true
		return journalErr
	}
	t.Cleanup(func() {
		logFileCandidates = oldCandidates
		journalClearFn = oldJournal
	})
	return &called
}

func TestClearServiceLogsTruncates(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "access.log")
	f2 := filepath.Join(dir, "error.log")
	missing := filepath.Join(dir, "missing.log")
	if err := os.WriteFile(f1, []byte("line1\nline2\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("err\n"), 0644); err != nil {
		t.Fatal(err)
	}
	called := withClearStubs(t, map[string][]string{
		LogSourceXray: {f1, missing, f2},
	}, nil)

	res, err := ClearServiceLogs(LogSourceXray)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.TruncatedFiles) != 2 {
		t.Errorf("truncated = %v, want 2 files (missing skipped)", res.TruncatedFiles)
	}
	for _, f := range []string{f1, f2} {
		info, err := os.Stat(f)
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		if info.Size() != 0 {
			t.Errorf("%s size = %d, want 0 after truncate", f, info.Size())
		}
	}
	if info, _ := os.Stat(f1); info.Mode().Perm() != 0640 {
		t.Errorf("perm changed: %o, want 0640 preserved", info.Mode().Perm())
	}
	if !*called || !res.JournalCleared {
		t.Errorf("journal clear not run/reported: called=%v cleared=%v", *called, res.JournalCleared)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %v, want none", res.Warnings)
	}
}

func TestJournalVacuumKeepsSevenDays(t *testing.T) {
	if journalVacuumTime != "7d" {
		t.Errorf("journalVacuumTime = %q, want 7d (only clear older than 7 days)", journalVacuumTime)
	}
}

func TestClearServiceLogsInvalidService(t *testing.T) {
	withClearStubs(t, map[string][]string{}, nil)
	if _, err := ClearServiceLogs("bogus"); err == nil {
		t.Fatal("expected error for invalid service")
	}
}

func TestClearServiceLogsNoFilesNoError(t *testing.T) {
	withClearStubs(t, map[string][]string{
		LogSourceNginx: {filepath.Join(t.TempDir(), "nope.log")},
	}, errors.New("journalctl missing"))
	res, err := ClearServiceLogs(LogSourceNginx)
	if err != nil {
		t.Fatalf("missing files/journal failure must not error overall: %v", err)
	}
	if len(res.TruncatedFiles) != 0 {
		t.Errorf("truncated = %v, want empty", res.TruncatedFiles)
	}
	if res.JournalCleared {
		t.Error("journal_cleared true despite journal failure")
	}
	joined := strings.Join(res.Warnings, " ")
	if !strings.Contains(joined, "journal") {
		t.Errorf("warnings should report journal failure, got %v", res.Warnings)
	}
}

func TestClearServiceLogsWireguardDmesgNote(t *testing.T) {
	withClearStubs(t, map[string][]string{}, nil)
	res, err := ClearServiceLogs(LogSourceWireguard)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(strings.Join(res.Warnings, " "), "dmesg") {
		t.Errorf("warnings should note dmesg not cleared, got %v", res.Warnings)
	}
}
