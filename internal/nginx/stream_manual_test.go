package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/models"
)

func streamTestGen(t *testing.T) (*ConfigGenerator, string) {
	t.Helper()
	tmpDir := t.TempDir()
	gen := NewGenerator(filepath.Join(tmpDir, "conf.d"), filepath.Join(tmpDir, "stream.d"), filepath.Join(tmpDir, "nginx.conf"))
	return gen, filepath.Join(tmpDir, "stream.d", StreamConfigFileName)
}

func nodeInbound(domain string, port int) models.Inbound {
	return models.Inbound{ID: "in-" + domain, Tag: domain, Enabled: true, Port: port, ActualDomain: domain, Domain: &models.Domain{Domain: domain}}
}

func writeStreamFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readStreamFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStreamManualEntriesPreserved(t *testing.T) {
	gen, path := streamTestGen(t)
	inbounds := []models.Inbound{nodeInbound("node.example.com", 18443)}
	if err := gen.GenerateStreamConfig(inbounds, []string{"panel.example.com"}); err != nil {
		t.Fatal(err)
	}
	// Hand-add a manual entry + comment outside the markers.
	out := readStreamFile(t, path)
	out = strings.Replace(out, "    # BEGIN xray-panel managed routes",
		"    # my own route, keep it\n    manual.example.com 127.0.0.1:9999;\n    # BEGIN xray-panel managed routes", 1)
	writeStreamFile(t, path, out)

	// Regenerate with a changed auto route: manual survives, auto updates.
	inbounds[0].Port = 18444
	if err := gen.GenerateStreamConfig(inbounds, []string{"panel.example.com"}); err != nil {
		t.Fatal(err)
	}
	out = readStreamFile(t, path)
	for _, want := range []string{"# my own route, keep it", "manual.example.com 127.0.0.1:9999;", "node.example.com 127.0.0.1:18444;", managedRoutesBegin, managedRoutesEnd} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "node.example.com 127.0.0.1:18443;") {
		t.Errorf("stale auto route survived:\n%s", out)
	}
	// Manual entry sits outside (before) the managed block.
	if strings.Index(out, "manual.example.com") > strings.Index(out, managedRoutesBegin) {
		t.Errorf("manual entry inside managed block:\n%s", out)
	}

	// Idempotent: another sync is byte-identical.
	if err := gen.GenerateStreamConfig(inbounds, []string{"panel.example.com"}); err != nil {
		t.Fatal(err)
	}
	if again := readStreamFile(t, path); again != out {
		t.Errorf("not idempotent:\nfirst:\n%s\nsecond:\n%s", out, again)
	}
}

func TestStreamLegacyUnmarkedMigration(t *testing.T) {
	gen, path := streamTestGen(t)
	writeStreamFile(t, path, `# Managed by Xray Panel: L4 SNI passthrough (stream mode).
map $ssl_preread_server_name $stream_upstream {
    hostnames;
    node.example.com 127.0.0.1:18443;
    panel.example.com 127.0.0.1:8443;
    # hand added long ago
    legacy.example.com 127.0.0.1:7777;
    stale.example.com 127.0.0.1:6666;
}

server {
    listen 443;
    ssl_preread on;
    proxy_pass $stream_upstream;
}
`)
	inbounds := []models.Inbound{nodeInbound("node.example.com", 18443)}
	if err := gen.GenerateStreamConfig(inbounds, []string{"panel.example.com"}); err != nil {
		t.Fatal(err)
	}
	out := readStreamFile(t, path)
	// Identical entries move into the managed block exactly once;
	// differing entries stay manual, comment included.
	if n := strings.Count(out, "node.example.com 127.0.0.1:18443;"); n != 1 {
		t.Errorf("node route count = %d, want 1:\n%s", n, out)
	}
	for _, want := range []string{"# hand added long ago", "legacy.example.com 127.0.0.1:7777;", "stale.example.com 127.0.0.1:6666;"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "legacy.example.com") > strings.Index(out, managedRoutesBegin) {
		t.Errorf("legacy entry should be outside managed block:\n%s", out)
	}
}

func TestStreamManualConflictWins(t *testing.T) {
	gen, path := streamTestGen(t)
	writeStreamFile(t, path, `# Managed by Xray Panel
map $ssl_preread_server_name $stream_upstream {
    hostnames;
    node.example.com 127.0.0.1:1111;
    # BEGIN xray-panel managed routes
    node.example.com 127.0.0.1:18443;
    # END xray-panel managed routes
}
`)
	inbounds := []models.Inbound{nodeInbound("node.example.com", 18443)}
	if err := gen.GenerateStreamConfig(inbounds, nil); err != nil {
		t.Fatal(err)
	}
	out := readStreamFile(t, path)
	if !strings.Contains(out, "node.example.com 127.0.0.1:1111;") {
		t.Errorf("manual entry lost:\n%s", out)
	}
	if strings.Contains(out, "node.example.com 127.0.0.1:18443;") {
		t.Errorf("conflicting auto route not dropped (duplicate map key):\n%s", out)
	}
	warnings := gen.LastStreamWarnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "冲突") {
		t.Errorf("expected one conflict warning, got %v", warnings)
	}
}

func TestStreamUnparseableManualLineKept(t *testing.T) {
	gen, path := streamTestGen(t)
	writeStreamFile(t, path, `# Managed by Xray Panel
map $ssl_preread_server_name $stream_upstream {
    hostnames;
    ~^(?<sub>.+)\.wild\.example\.com$ 127.0.0.1:5555;
    this is not a valid entry
    # BEGIN xray-panel managed routes
    # END xray-panel managed routes
}
`)
	if err := gen.GenerateStreamConfig(nil, []string{"panel.example.com"}); err != nil {
		t.Fatal(err)
	}
	out := readStreamFile(t, path)
	for _, want := range []string{`~^(?<sub>.+)\.wild\.example\.com$ 127.0.0.1:5555;`, "this is not a valid entry", "panel.example.com 127.0.0.1:8443;"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in:\n%s", want, out)
		}
	}
	if len(gen.LastStreamWarnings()) == 0 {
		t.Error("expected warning for unparseable line")
	}
}
