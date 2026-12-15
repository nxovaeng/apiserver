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

// Regression (2026-12-15, user box): Ubuntu's stock nginx.conf ships
// top-level `pid /run/nginx.pid;` (line 4) and error_log. The staged
// candidate copies that file, so injecting pid/error_log again via
// -g made nginx -t fail with `"pid" directive is duplicate` and the
// front-mode switch rolled back. The staged copy must carry exactly
// one top-level pid/error_log, rewritten into the staging dir.
func TestStagedMainConfigUbuntuDefault(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	streamDir := filepath.Join(dir, "stream.d")
	staging := filepath.Join(dir, "stage")
	for _, d := range []string{confDir, streamDir, staging} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	mainPath := filepath.Join(dir, "nginx.conf")
	// Stock Ubuntu shape, plus traps: pid in a comment, error_log
	// inside http, quoted pid path.
	mainConf := "user www-data;\n" +
		"worker_processes auto;\n" +
		"# pid /run/comment.pid; must survive untouched\n" +
		"pid /run/nginx.pid;\n" +
		"error_log /var/log/nginx/error.log;\n" +
		"include /etc/nginx/modules-enabled/*.conf;\n" +
		"\n" +
		"events {\n\tworker_connections 768;\n}\n" +
		"\n" +
		"http {\n" +
		"\terror_log /var/log/nginx/http-error.log;\n" +
		"\tinclude /etc/nginx/mime.types;\n" +
		"\tinclude " + filepath.Join(confDir, "*.conf") + ";\n" +
		"}\n" +
		"stream {\n\tinclude " + filepath.Join(streamDir, "*.conf") + ";\n}\n"
	if err := os.WriteFile(mainPath, []byte(mainConf), 0644); err != nil {
		t.Fatal(err)
	}
	gen := NewGenerator(confDir, streamDir, mainPath)
	candidate, err := gen.stagedMainConfig(
		filepath.Join(staging, "conf.d"), filepath.Join(staging, "stream.d"), staging)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := parseNginxConfig(candidate)
	if err != nil {
		t.Fatalf("candidate must parse: %v\n%s", err, candidate)
	}
	var pids, errorLogs []string
	for _, top := range nodes {
		if top.block {
			continue
		}
		switch top.name {
		case "pid":
			pids = append(pids, top.args...)
		case "error_log":
			errorLogs = append(errorLogs, top.args...)
		}
	}
	if len(pids) != 1 || pids[0] != filepath.Join(staging, "nginx.pid") {
		t.Fatalf("top-level pid = %v, want exactly [%s]\n%s", pids, filepath.Join(staging, "nginx.pid"), candidate)
	}
	if len(errorLogs) != 1 || errorLogs[0] != filepath.Join(staging, "error.log") {
		t.Fatalf("top-level error_log = %v, want exactly [%s]\n%s", errorLogs, filepath.Join(staging, "error.log"), candidate)
	}
	if !strings.Contains(candidate, "# pid /run/comment.pid; must survive untouched") {
		t.Fatalf("comment mentioning pid must be preserved:\n%s", candidate)
	}
	if !strings.Contains(candidate, "error_log /var/log/nginx/http-error.log;") {
		t.Fatalf("http-level error_log must be preserved:\n%s", candidate)
	}
	if strings.Contains(candidate, "/run/nginx.pid") && !strings.Contains(candidate, "# pid /run/comment.pid") {
		t.Fatalf("live pid path must not remain:\n%s", candidate)
	}
	if strings.Contains(candidate, "error_log /var/log/nginx/error.log;") {
		t.Fatalf("live top-level error_log must be rewritten:\n%s", candidate)
	}
}

// Absent pid/error_log are prepended into the staging dir, duplicate
// top-level occurrences collapse to one, and a quoted path rewrites.
func TestStagedMainConfigPidErrorLogVariants(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	streamDir := filepath.Join(dir, "stream.d")
	staging := filepath.Join(dir, "stage")
	gen := NewGenerator(confDir, streamDir, filepath.Join(dir, "nginx.conf"))

	write := func(content string) string {
		if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		candidate, err := gen.stagedMainConfig(
			filepath.Join(staging, "conf.d"), filepath.Join(staging, "stream.d"), staging)
		if err != nil {
			t.Fatal(err)
		}
		return candidate
	}
	countTop := func(candidate, name string) []string {
		nodes, err := parseNginxConfig(candidate)
		if err != nil {
			t.Fatalf("candidate must parse: %v\n%s", err, candidate)
		}
		var got []string
		for _, top := range nodes {
			if !top.block && top.name == name {
				got = append(got, top.args...)
			}
		}
		return got
	}

	absent := write("events {}\nhttp {}\n")
	if got := countTop(absent, "pid"); len(got) != 1 || got[0] != filepath.Join(staging, "nginx.pid") {
		t.Fatalf("absent pid = %v\n%s", got, absent)
	}
	if got := countTop(absent, "error_log"); len(got) != 1 || got[0] != filepath.Join(staging, "error.log") {
		t.Fatalf("absent error_log = %v\n%s", got, absent)
	}

	dup := write("pid /run/a.pid;\npid \"/run/b.pid\";\nerror_log /var/log/a.log warn;\nerror_log /var/log/b.log;\nevents {}\nhttp {}\n")
	if got := countTop(dup, "pid"); len(got) != 1 || got[0] != filepath.Join(staging, "nginx.pid") {
		t.Fatalf("duplicate pid = %v\n%s", got, dup)
	}
	if got := countTop(dup, "error_log"); len(got) != 2 || got[0] != filepath.Join(staging, "error.log") || got[1] != "warn" {
		t.Fatalf("duplicate error_log = %v (level arg must survive)\n%s", got, dup)
	}
}

// stagedTestArgs points -c at the candidate and strips pid/error_log
// from a user-supplied -g so it cannot duplicate the candidate's own
// top-level directives; other -g directives pass through.
func TestStagedTestArgsStripsGlobalPidErrorLog(t *testing.T) {
	args := stagedTestArgs(
		[]string{"nginx", "-t", "-g", "pid /run/nginx.pid; error_log /var/log/nginx/error.log; daemon off;"},
		"/tmp/stage/nginx.conf")
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "pid") || strings.Contains(joined, "error_log") {
		t.Fatalf("-g pid/error_log must be stripped: %v", args)
	}
	if !strings.Contains(joined, "daemon off;") || !strings.Contains(joined, "-c /tmp/stage/nginx.conf") {
		t.Fatalf("other -g directives and -c must survive: %v", args)
	}

	args = stagedTestArgs([]string{"nginx", "-t", "-c", "/etc/nginx/nginx.conf", "-g", "pid /run/nginx.pid;"}, "/tmp/stage/nginx.conf")
	joined = strings.Join(args, " ")
	if strings.Contains(joined, "-g") || strings.Contains(joined, "/etc/nginx/nginx.conf") ||
		!strings.Contains(joined, "-c /tmp/stage/nginx.conf") {
		t.Fatalf("emptied -g dropped and -c replaced: %v", args)
	}
}
