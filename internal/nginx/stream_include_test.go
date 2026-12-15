package nginx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setupStreamIncludeGen builds a generator against a temp main config
// with mocked reload (true) and mocked nginx -t (pass, recording the
// candidate path/content).
func setupStreamIncludeGen(t *testing.T, mainContent string) (*ConfigGenerator, string, string, *[]string) {
	t.Helper()
	tmpDir := t.TempDir()
	confDir := filepath.Join(tmpDir, "conf.d")
	streamDir := filepath.Join(tmpDir, "stream.d")
	mainConfig := filepath.Join(tmpDir, "nginx.conf")
	if mainContent != "" {
		if err := os.WriteFile(mainConfig, []byte(mainContent), 0640); err != nil {
			t.Fatal(err)
		}
	}
	gen := NewGenerator(confDir, streamDir, mainConfig)
	gen.SetReloadCmd("true")
	gen.SetTestCmd("true")
	tested := &[]string{}
	gen.SetStreamIncludeTestFunc(func(path string) error {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		*tested = append(*tested, path+"\x00"+string(raw))
		return nil
	})
	return gen, mainConfig, streamDir, tested
}

func readMain(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func backupCount(t *testing.T, mainConfig string) int {
	t.Helper()
	matches, err := filepath.Glob(mainConfig + ".bak.*")
	if err != nil {
		t.Fatal(err)
	}
	return len(matches)
}

const mainWithoutStream = `user www-data;
worker_processes auto;
events { worker_connections 768; }
http {
    include /etc/nginx/mime.types;
    server {
        listen 80;
        server_name example.com;
    }
}
`

func TestStreamIncludeNoStreamBlockApplyIdempotent(t *testing.T) {
	gen, mainConfig, streamDir, tested := setupStreamIncludeGen(t, mainWithoutStream)

	st := gen.StreamIncludeStatus()
	if st.Status != StreamIncludeMissing || st.Managed || st.MainConfig != mainConfig || st.StreamDir != streamDir {
		t.Fatalf("status = %+v, want missing/unmanaged", st)
	}
	if st.Conflicts == nil || st.Warnings == nil {
		t.Fatalf("conflicts/warnings must be non-nil slices: %+v", st)
	}

	preview := gen.PreviewStreamInclude()
	if preview.Status != StreamIncludeMissing || !strings.Contains(preview.InsertPosition, "文件末尾追加") {
		t.Fatalf("preview = %+v", preview)
	}
	wantSnippet := ManagedStreamBeginMarker + "\nstream {\n    include " + streamDir + "/*.conf;\n}\n" + ManagedStreamEndMarker
	if preview.Snippet != wantSnippet {
		t.Fatalf("snippet = %q, want %q", preview.Snippet, wantSnippet)
	}
	if !strings.Contains(preview.Diff, "+"+ManagedStreamBeginMarker) || !strings.Contains(preview.Diff, "+++ ") {
		t.Fatalf("diff missing inserted lines:\n%s", preview.Diff)
	}
	// Preview writes nothing.
	if got := readMain(t, mainConfig); got != mainWithoutStream {
		t.Fatalf("preview modified main config:\n%s", got)
	}
	if backupCount(t, mainConfig) != 0 {
		t.Fatalf("preview created a backup")
	}

	res := gen.ApplyStreamInclude()
	if !res.Applied || !res.Reloaded || res.Status != StreamIncludeReady || res.BackupPath == "" {
		t.Fatalf("apply = %+v", res)
	}
	if got := readMain(t, res.BackupPath); got != mainWithoutStream {
		t.Fatalf("backup content = %q, want original", got)
	}
	after := readMain(t, mainConfig)
	if !strings.HasPrefix(after, mainWithoutStream) || !strings.Contains(after, wantSnippet) {
		t.Fatalf("applied content:\n%s", after)
	}
	if info, err := os.Stat(mainConfig); err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("perm after apply = %v, %v; want 0640 preserved", info.Mode().Perm(), err)
	}
	// nginx -t candidate was a same-directory temp file with the snippet.
	if len(*tested) != 1 {
		t.Fatalf("nginx -t mock calls = %d, want 1", len(*tested))
	}
	parts := strings.SplitN((*tested)[0], "\x00", 2)
	if filepath.Dir(parts[0]) != filepath.Dir(mainConfig) || !strings.Contains(parts[1], wantSnippet) {
		t.Fatalf("candidate path/content wrong: %q", parts[0])
	}

	st = gen.StreamIncludeStatus()
	if st.Status != StreamIncludeReady || !st.Managed {
		t.Fatalf("status after apply = %+v, want ready/managed", st)
	}
	if warn := gen.StreamIncludeWarning(); warn != "" {
		t.Fatalf("warning after apply = %q, want empty", warn)
	}

	// Idempotent: second apply writes nothing and takes no new backup.
	res = gen.ApplyStreamInclude()
	if res.Applied || res.Reloaded || res.BackupPath != "" || res.Status != StreamIncludeReady {
		t.Fatalf("second apply = %+v, want no-op ready", res)
	}
	if got := readMain(t, mainConfig); got != after {
		t.Fatalf("second apply modified main config")
	}
	if backupCount(t, mainConfig) != 1 {
		t.Fatalf("backups = %d, want exactly 1", backupCount(t, mainConfig))
	}
	if strings.Count(after, ManagedStreamBeginMarker) != 1 {
		t.Fatalf("managed block duplicated:\n%s", after)
	}
}

func TestStreamIncludeExistingStreamBlockInsertLine(t *testing.T) {
	content := "events {}\nhttp { server { listen 80; } }\nstream {\n    # existing stream settings\n    proxy_timeout 1h;\n}\n"
	gen, mainConfig, streamDir, _ := setupStreamIncludeGen(t, content)

	preview := gen.PreviewStreamInclude()
	if preview.Status != StreamIncludeMissing || !strings.Contains(preview.InsertPosition, "现有 stream 块") {
		t.Fatalf("preview = %+v", preview)
	}
	wantLine := "    include " + streamDir + "/*.conf; # " + managedStreamLineMarker
	if preview.Snippet != wantLine {
		t.Fatalf("snippet = %q, want %q", preview.Snippet, wantLine)
	}
	res := gen.ApplyStreamInclude()
	if !res.Applied || !res.Reloaded {
		t.Fatalf("apply = %+v", res)
	}
	after := readMain(t, mainConfig)
	if strings.Count(after, "stream {") != 1 || !strings.Contains(after, wantLine) || !strings.Contains(after, "proxy_timeout 1h;") {
		t.Fatalf("applied content:\n%s", after)
	}
	if strings.Index(after, wantLine) > strings.Index(after, "proxy_timeout") {
		t.Fatalf("include line should be inserted at stream block head:\n%s", after)
	}
	st := gen.StreamIncludeStatus()
	if st.Status != StreamIncludeReady || !st.Managed {
		t.Fatalf("status = %+v, want ready/managed", st)
	}
	if res := gen.ApplyStreamInclude(); res.Applied {
		t.Fatalf("second apply not idempotent: %+v", res)
	}
}

func TestStreamIncludeOneLineStreamBlock(t *testing.T) {
	gen, mainConfig, _, _ := setupStreamIncludeGen(t, "events {}\nstream {}\nhttp {}\n")
	if res := gen.ApplyStreamInclude(); !res.Applied {
		t.Fatalf("apply = %+v", res)
	}
	after := readMain(t, mainConfig)
	if st := gen.StreamIncludeStatus(); st.Status != StreamIncludeReady {
		t.Fatalf("status = %+v after one-liner insert:\n%s", st, after)
	}
	if _, err := parseNginxConfig(after); err != nil {
		t.Fatalf("result does not parse: %v\n%s", err, after)
	}
}

func TestStreamIncludeManualEquivalentReady(t *testing.T) {
	tmpDir := t.TempDir()
	streamDir := filepath.Join(tmpDir, "stream.d")
	cases := map[string]string{
		"absolute glob":    "stream {\n    include " + streamDir + "/*.conf;\n}\n",
		"absolute file":    "stream { include " + filepath.Join(streamDir, StreamConfigFileName) + "; }\n",
		"relative glob":    "stream {\n    include stream.d/*.conf;\n}\n",
		"relative file":    "stream {\n    include ./stream.d/" + StreamConfigFileName + ";\n}\n",
		"relative dotdot":  "stream {\n    include sub/../stream.d/*.conf;\n}\n",
		"quoted absolute":  "stream {\n    include \"" + streamDir + "/*.conf\";\n}\n",
		"glob in dir part": "stream {\n    include " + tmpDir + "/*/" + StreamConfigFileName + ";\n}\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			mainConfig := filepath.Join(tmpDir, "nginx.conf")
			if err := os.WriteFile(mainConfig, []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
			gen := NewGenerator(filepath.Join(tmpDir, "conf.d"), streamDir, mainConfig)
			gen.SetReloadCmd("true")
			st := gen.StreamIncludeStatus()
			if st.Status != StreamIncludeReady || st.Managed {
				t.Fatalf("status = %+v, want ready/manual", st)
			}
			if res := gen.ApplyStreamInclude(); res.Applied || res.BackupPath != "" {
				t.Fatalf("apply on manual include must be no-op: %+v", res)
			}
			if got := readMain(t, mainConfig); got != content {
				t.Fatalf("manual config modified")
			}
			if warn := gen.StreamIncludeWarning(); warn != "" {
				t.Fatalf("warning = %q, want empty", warn)
			}
		})
	}
}

func TestStreamIncludeHTTP443ConflictRefused(t *testing.T) {
	content := "http {\n    server {\n        listen 443 ssl;\n        server_name example.com;\n    }\n}\n"
	gen, mainConfig, _, _ := setupStreamIncludeGen(t, content)

	st := gen.StreamIncludeStatus()
	if st.Status != StreamIncludeConflict || len(st.Conflicts) != 1 || !strings.Contains(st.Conflicts[0], "http server") || !strings.Contains(st.Conflicts[0], "nginx.conf:3") {
		t.Fatalf("status = %+v, want http 443 conflict at line 3", st)
	}
	preview := gen.PreviewStreamInclude()
	if preview.Snippet != "" || preview.Diff != "" || !strings.Contains(preview.InsertPosition, "冲突拒绝") {
		t.Fatalf("preview = %+v, want conflict refusal", preview)
	}
	res := gen.ApplyStreamInclude()
	if res.Applied || res.BackupPath != "" || res.Status != StreamIncludeConflict {
		t.Fatalf("apply = %+v, want refused", res)
	}
	if got := readMain(t, mainConfig); got != content {
		t.Fatalf("conflicted config modified")
	}
	if backupCount(t, mainConfig) != 0 {
		t.Fatalf("conflict apply created a backup")
	}
}

func TestStreamIncludeNonManagedStream443Conflict(t *testing.T) {
	content := "stream {\n    server {\n        listen 443;\n        proxy_pass 127.0.0.1:8443;\n    }\n}\nhttp {}\n"
	gen, mainConfig, _, _ := setupStreamIncludeGen(t, content)

	st := gen.StreamIncludeStatus()
	if st.Status != StreamIncludeConflict || len(st.Conflicts) != 1 || !strings.Contains(st.Conflicts[0], "nginx.conf:3 stream server") {
		t.Fatalf("status = %+v, want non-managed stream 443 conflict", st)
	}
	if res := gen.ApplyStreamInclude(); res.Applied {
		t.Fatalf("apply must refuse: %+v", res)
	}
	if got := readMain(t, mainConfig); got != content {
		t.Fatalf("conflicted config modified")
	}
}

func TestStreamIncludeUDPListenersNotConflict(t *testing.T) {
	content := "http { server { listen 443 quic reuseport; } }\nstream { server { listen 443 udp; } }\n"
	gen, _, _, _ := setupStreamIncludeGen(t, content)
	st := gen.StreamIncludeStatus()
	if st.Status != StreamIncludeMissing || len(st.Conflicts) != 0 {
		t.Fatalf("status = %+v, want missing without conflicts (UDP 443 coexists)", st)
	}
}

func TestStreamIncludeNginxTestFailureRollsBack(t *testing.T) {
	gen, mainConfig, _, _ := setupStreamIncludeGen(t, mainWithoutStream)
	gen.SetStreamIncludeTestFunc(func(path string) error {
		return fmt.Errorf("nginx: [emerg] unknown directive \"stream\" in %s:1", path)
	})
	res := gen.ApplyStreamInclude()
	if res.Applied || res.Reloaded || res.Status != StreamIncludeMissing {
		t.Fatalf("apply = %+v, want rolled back missing", res)
	}
	if !strings.Contains(res.Message, "回滚") || res.BackupPath == "" {
		t.Fatalf("message/backup = %+v", res)
	}
	if got := readMain(t, mainConfig); got != mainWithoutStream {
		t.Fatalf("main config changed despite nginx -t failure:\n%s", got)
	}
	if got := readMain(t, res.BackupPath); got != mainWithoutStream {
		t.Fatalf("backup = %q", got)
	}
	// No candidate temp files left behind.
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(mainConfig), ".nginx.conf.xray-panel-*"))
	if len(leftovers) != 0 {
		t.Fatalf("temp candidates left behind: %v", leftovers)
	}
}

func TestStreamIncludeReloadFailureKeepsAppliedFile(t *testing.T) {
	gen, mainConfig, _, _ := setupStreamIncludeGen(t, mainWithoutStream)
	gen.SetReloadCmd("false")
	res := gen.ApplyStreamInclude()
	if !res.Applied || res.Reloaded || res.Status != StreamIncludeReady {
		t.Fatalf("apply = %+v, want applied but not reloaded", res)
	}
	if !strings.Contains(res.Message, "reload 失败") || len(res.Warnings) == 0 {
		t.Fatalf("reload failure not surfaced: %+v", res)
	}
	if st := gen.StreamIncludeStatus(); st.Status != StreamIncludeReady {
		t.Fatalf("status = %+v", st)
	}
	_ = mainConfig
}

func TestStreamIncludeCommentsAndQuotesNotMisjudged(t *testing.T) {
	content := `# stream { include /etc/nginx/stream.d/*.conf; }
# listen 443 ssl;
events {}
http {
    log_format main 'listen 443 stream { include x; } $remote_addr ${request_uri}';
    # server { listen 443 ssl; }
    server {
        listen 80; # listen 443 ssl;
        location / { return 200 "stream { listen 443; }"; }
    }
}
`
	gen, _, _, _ := setupStreamIncludeGen(t, content)
	st := gen.StreamIncludeStatus()
	if st.Status != StreamIncludeMissing || len(st.Conflicts) != 0 || st.Managed {
		t.Fatalf("status = %+v, want missing, no conflicts, unmanaged (comments/quotes ignored)", st)
	}
	warn := gen.StreamIncludeWarning()
	if !strings.Contains(warn, "预览并修复 nginx.conf") || !strings.Contains(warn, "stream { include") {
		t.Fatalf("warning = %q, want desktop fix hint", warn)
	}
}

func TestStreamIncludeUnknownStates(t *testing.T) {
	// Missing main config.
	gen, _, _, _ := setupStreamIncludeGen(t, "")
	st := gen.StreamIncludeStatus()
	if st.Status != StreamIncludeUnknown || !strings.Contains(st.Message, "不存在或不可读") {
		t.Fatalf("status = %+v, want unknown missing file", st)
	}
	if res := gen.ApplyStreamInclude(); res.Applied || res.Status != StreamIncludeUnknown {
		t.Fatalf("apply = %+v, want refused unknown", res)
	}
	preview := gen.PreviewStreamInclude()
	if preview.Snippet != "" || !strings.Contains(preview.InsertPosition, "无法确定") {
		t.Fatalf("preview = %+v", preview)
	}

	// Unbalanced braces: parse failure is unknown, never a guess.
	gen2, _, _, _ := setupStreamIncludeGen(t, "http {\n    server { listen 80; }\n")
	st = gen2.StreamIncludeStatus()
	if st.Status != StreamIncludeUnknown || !strings.Contains(st.Message, "解析失败") {
		t.Fatalf("status = %+v, want unknown parse failure", st)
	}
}

func TestStreamIncludeWarningParseBeatsDump(t *testing.T) {
	// Main config missing the include: warning even if a stale
	// nginx -T dump claims the stream file is loaded.
	gen, _, _, _ := setupStreamIncludeGen(t, mainWithoutStream)
	gen.SetStreamIncludeDumpFunc(func() ([]byte, error) {
		return []byte("# configuration file /etc/nginx/stream.d/" + StreamConfigFileName + ":\nmap $ssl_preread_server_name $x {}"), nil
	})
	if warn := gen.StreamIncludeWarning(); !strings.Contains(warn, "预览并修复 nginx.conf") {
		t.Fatalf("warning = %q, want parse-based warning", warn)
	}

	// Main config ready: no warning even if the dump shows nothing.
	tmpDir := t.TempDir()
	streamDir := filepath.Join(tmpDir, "stream.d")
	mainConfig := filepath.Join(tmpDir, "nginx.conf")
	if err := os.WriteFile(mainConfig, []byte("stream { include "+streamDir+"/*.conf; }\n"), 0644); err != nil {
		t.Fatal(err)
	}
	gen2 := NewGenerator(filepath.Join(tmpDir, "conf.d"), streamDir, mainConfig)
	gen2.SetStreamIncludeDumpFunc(func() ([]byte, error) { return []byte("http {}"), nil })
	if warn := gen2.StreamIncludeWarning(); warn != "" {
		t.Fatalf("warning = %q, want empty for ready main config", warn)
	}
}

func TestStreamIncludeSymlinkRefused(t *testing.T) {
	tmpDir := t.TempDir()
	real := filepath.Join(tmpDir, "real-nginx.conf")
	if err := os.WriteFile(real, []byte(mainWithoutStream), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmpDir, "nginx.conf")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	gen := NewGenerator(filepath.Join(tmpDir, "conf.d"), filepath.Join(tmpDir, "stream.d"), link)
	gen.SetReloadCmd("true")
	st := gen.StreamIncludeStatus()
	if st.Status != StreamIncludeUnknown || !strings.Contains(st.Message, "符号链接") {
		t.Fatalf("status = %+v, want unknown symlink refusal", st)
	}
	if res := gen.ApplyStreamInclude(); res.Applied {
		t.Fatalf("apply must refuse symlink: %+v", res)
	}
	if got := readMain(t, real); got != mainWithoutStream {
		t.Fatalf("symlink target modified")
	}
}
