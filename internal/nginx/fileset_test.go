package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileSetSnapshotRestore(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.conf")
	created := filepath.Join(dir, "created.conf")
	if err := os.WriteFile(existing, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	snap, err := SnapshotFiles(existing, created)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existing, []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(created, []byte("made"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := snap.Restore(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(existing)
	if err != nil || string(raw) != "old" {
		t.Fatalf("existing restored = %q err=%v", raw, err)
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("created file must be removed on restore, stat err=%v", err)
	}
}

// ValidateFileSet must stage the candidate file set and point the
// candidate main config's conf.d/stream.d includes at the staging
// copy, without touching live files.
func TestValidateFileSetStagesCandidate(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	streamDir := filepath.Join(dir, "stream.d")
	for _, d := range []string{confDir, streamDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	mainPath := filepath.Join(dir, "nginx.conf")
	mainConf := "events {}\nhttp {\n    include " + filepath.Join(confDir, "*.conf") + ";\n}\n" +
		"stream {\n    include " + filepath.Join(streamDir, "*.conf") + ";\n}\n"
	if err := os.WriteFile(mainPath, []byte(mainConf), 0644); err != nil {
		t.Fatal(err)
	}
	liveAgg := filepath.Join(confDir, "node.example.com.conf")
	manual := filepath.Join(confDir, "manual.conf")
	if err := os.WriteFile(manual, []byte("# manual site\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Fake nginx -t: dump the candidate config and staged conf.d
	// listing so the test can verify the staging shape.
	dumpPath := filepath.Join(dir, "candidate-dump.txt")
	scriptPath := filepath.Join(dir, "fake-nginx.sh")
	script := "#!/bin/sh\n" +
		"while [ $# -gt 0 ]; do if [ \"$1\" = -c ]; then shift; cat \"$1\" > " + dumpPath + "; fi; shift; done\n" +
		"grep -o 'include \"[^\"]*conf.d[^\"]*\"' " + dumpPath + " | head -1 | sed 's/include \"//;s/\"//' | xargs -I{} sh -c 'ls $(dirname {})' >> " + dumpPath + "\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	gen := NewGenerator(confDir, streamDir, mainPath)
	gen.SetReloadCmd("true")
	gen.SetTestCmd(scriptPath + " -t")
	files := map[string]string{
		liveAgg: "# xray-panel http front mode\nserver { listen 443 ssl; }\n",
		filepath.Join(streamDir, StreamConfigFileName): "# manual only\n",
	}
	if err := gen.ValidateFileSet(files, nil); err != nil {
		t.Fatal(err)
	}
	dump, err := os.ReadFile(dumpPath)
	if err != nil {
		t.Fatal(err)
	}
	dumpStr := string(dump)
	if strings.Contains(dumpStr, "include "+filepath.Join(confDir, "*.conf")) ||
		strings.Contains(dumpStr, "include \""+filepath.Join(confDir, "*.conf")+"\"") {
		t.Fatalf("candidate must not include live conf.d:\n%s", dumpStr)
	}
	if !strings.Contains(dumpStr, "xray-panel-nginx-stage-") {
		t.Fatalf("candidate includes must point at staging:\n%s", dumpStr)
	}
	// Staged conf.d contains the candidate aggregated file plus the
	// mirrored manual file.
	if !strings.Contains(dumpStr, "node.example.com.conf") || !strings.Contains(dumpStr, "manual.conf") {
		t.Fatalf("staged conf.d listing incomplete:\n%s", dumpStr)
	}
	// Live files untouched.
	if _, err := os.Stat(liveAgg); !os.IsNotExist(err) {
		t.Fatalf("live aggregated file must not be created by validation, stat err=%v", err)
	}
}

func TestValidateFileSetFailureAndSkip(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	streamDir := filepath.Join(dir, "stream.d")
	gen := NewGenerator(confDir, streamDir, filepath.Join(dir, "nginx.conf"))
	gen.SetReloadCmd("true")
	gen.SetTestCmd("true")
	if skipped, _ := gen.FileSetValidationSkipped(); !skipped {
		t.Fatal("test_cmd=true must report validation skipped")
	}
	if err := gen.ValidateFileSet(map[string]string{}, nil); err != nil {
		t.Fatal(err)
	}

	scriptPath := filepath.Join(dir, "fail.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho emerg >&2\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	gen.SetTestCmd(scriptPath + " -t")
	if skipped, _ := gen.FileSetValidationSkipped(); skipped {
		t.Fatal("custom test cmd must not be skipped")
	}
	if err := gen.ValidateFileSet(map[string]string{}, nil); err == nil ||
		!strings.Contains(err.Error(), "emerg") {
		t.Fatalf("staged failure must surface nginx output, got: %v", err)
	}
}

func TestRestartDerivesFromReloadCmd(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	scriptPath := filepath.Join(dir, "ctl.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho \"$@\" >> "+logPath+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	gen := NewGenerator(filepath.Join(dir, "conf.d"), filepath.Join(dir, "stream.d"), filepath.Join(dir, "nginx.conf"))
	gen.SetReloadCmd(scriptPath + " reload nginx")
	if err := gen.Restart(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil || strings.TrimSpace(string(raw)) != "restart nginx" {
		t.Fatalf("restart derivation = %q err=%v", raw, err)
	}
	gen.SetReloadCmd("true")
	if err := gen.Restart(); err != nil {
		t.Fatal(err)
	}
}
