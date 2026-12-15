package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/models"
)

func writeScanFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

// The user's case: http { include sites-enabled/*; } with a manual
// 443 site inside must be a definite file:line conflict in stream
// mode, fine in http mode, and never an "未扫描" warning.
func TestIncludeScanSitesEnabled443(t *testing.T) {
	tmp := t.TempDir()
	sites := filepath.Join(tmp, "sites-enabled")
	writeScanFile(t, filepath.Join(sites, "site.conf"),
		"server {\n    listen 443 ssl;\n    server_name manual.example.com;\n}\nserver {\n    listen 80;\n    server_name plain.example.com;\n}\n")
	main := filepath.Join(tmp, "nginx.conf")
	writeScanFile(t, main, "events {}\nhttp {\n    include "+sites+"/*;\n}\nstream {\n    include "+filepath.Join(tmp, "stream.d")+"/*.conf;\n}\n")
	gen := NewGenerator(filepath.Join(tmp, "conf.d"), filepath.Join(tmp, "stream.d"), main)

	conflicts, warnings := gen.Listen443Scan(models.FrontModeStream)
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "site.conf:2") || !strings.Contains(conflicts[0], "listen 443 ssl") {
		t.Fatalf("stream conflicts = %v, want site.conf:2 definite conflict", conflicts)
	}
	for _, w := range warnings {
		if strings.Contains(w, "未扫描") {
			t.Fatalf("scanned include must not warn 未扫描: %v", warnings)
		}
	}
	if conflicts, _ := gen.Listen443Scan(models.FrontModeHTTP); len(conflicts) != 0 {
		t.Fatalf("http mode must accept manual http 443 site: %v", conflicts)
	}
	// Stream include status surfaces the same definite conflict.
	if st := gen.StreamIncludeStatus(); st.Status != StreamIncludeConflict ||
		!strings.Contains(strings.Join(st.Conflicts, ";"), "site.conf:2") {
		t.Fatalf("stream include status = %+v", st)
	}
	// Same-domain manual takeover check sees sites-enabled too.
	if got := gen.ManualSameDomain443Conflicts([]string{"manual.example.com"}); len(got) != 1 {
		t.Fatalf("manual same-domain via sites-enabled = %v", got)
	}
}

// Relative includes, nested includes and include cycles: expanded
// once, no hang, no duplicate conflicts.
func TestIncludeScanRelativeNestedCycle(t *testing.T) {
	tmp := t.TempDir()
	writeScanFile(t, filepath.Join(tmp, "a.conf"), "include b.conf;\n")
	writeScanFile(t, filepath.Join(tmp, "b.conf"),
		"include a.conf;\nserver {\n    listen 443 ssl;\n    server_name cyc.example.com;\n}\n")
	main := filepath.Join(tmp, "nginx.conf")
	writeScanFile(t, main, "events {}\nhttp {\n    include a.conf;\n    include a.conf;\n}\n")
	gen := NewGenerator(filepath.Join(tmp, "conf.d"), filepath.Join(tmp, "stream.d"), main)
	conflicts, _ := gen.Listen443Scan(models.FrontModeStream)
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "b.conf:3") {
		t.Fatalf("cycle conflicts = %v, want exactly one b.conf:3", conflicts)
	}
}

// Managed files are excluded; a manual stream.d neighbour of the
// managed stream file still conflicts in both modes.
func TestIncludeScanManagedExcluded(t *testing.T) {
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf.d")
	streamDir := filepath.Join(tmp, "stream.d")
	writeScanFile(t, filepath.Join(confDir, "node.example.com.conf"),
		ManagedHeader+"\nserver {\n    listen 443 ssl;\n    server_name node.example.com;\n}\n")
	writeScanFile(t, filepath.Join(streamDir, StreamConfigFileName),
		ManagedHeader+"\nserver {\n    listen 443;\n    ssl_preread on;\n}\n")
	main := filepath.Join(tmp, "nginx.conf")
	writeScanFile(t, main, "events {}\nhttp {\n    include "+confDir+"/*.conf;\n}\nstream {\n    include "+streamDir+"/*.conf;\n}\n")
	gen := NewGenerator(confDir, streamDir, main)
	for _, mode := range []models.FrontMode{models.FrontModeStream, models.FrontModeHTTP} {
		if conflicts, warnings := gen.Listen443Scan(mode); len(conflicts) != 0 || len(warnings) != 0 {
			t.Fatalf("managed-only %s: conflicts=%v warnings=%v", mode, conflicts, warnings)
		}
	}
	if st := gen.StreamIncludeStatus(); st.Status != StreamIncludeReady {
		t.Fatalf("managed stream include must be ready: %+v", st)
	}
	// Manual stream neighbour: definite conflict in both modes.
	writeScanFile(t, filepath.Join(streamDir, "manual.conf"),
		"server {\n    listen 443;\n}\n")
	for _, mode := range []models.FrontMode{models.FrontModeStream, models.FrontModeHTTP} {
		conflicts, _ := gen.Listen443Scan(mode)
		if len(conflicts) != 1 || !strings.Contains(conflicts[0], "manual.conf:2") {
			t.Fatalf("manual stream %s conflicts = %v", mode, conflicts)
		}
	}
}

// Undecidable forms degrade to warnings: variable include, missing
// plain include, unparseable included file. Empty glob is fine.
func TestIncludeScanUndecidableWarnings(t *testing.T) {
	tmp := t.TempDir()
	writeScanFile(t, filepath.Join(tmp, "broken.conf"), "server {\n    listen 443 ssl;\n")
	main := filepath.Join(tmp, "nginx.conf")
	writeScanFile(t, main, "events {}\nhttp {\n"+
		"    include "+filepath.Join(tmp, "empty.d")+"/*.conf;\n"+
		"    include $site_include;\n"+
		"    include "+filepath.Join(tmp, "nope.conf")+";\n"+
		"    include broken.conf;\n"+
		"}\n")
	gen := NewGenerator(filepath.Join(tmp, "conf.d"), filepath.Join(tmp, "stream.d"), main)
	conflicts, warnings := gen.Listen443Scan(models.FrontModeStream)
	if len(conflicts) != 0 {
		t.Fatalf("undecidable must not invent conflicts: %v", conflicts)
	}
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{"含变量", "不存在或不可读", "解析失败", "nginx -t"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warnings missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "empty.d") {
		t.Fatalf("empty glob must not warn:\n%s", joined)
	}
}

func TestParseSS443(t *testing.T) {
	out := "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=1234,fd=6),(\"nginx\",pid=1235,fd=6))\n" +
		"LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=1234,fd=7))\n" +
		"LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=1234,fd=8))\n" +
		"LISTEN 0 4096 127.0.0.1:8443 0.0.0.0:* users:((\"xray\",pid=99,fd=3))\n" +
		"LISTEN 0 511 *:443 *:* \n"
	got := parseSS443(out)
	if len(got) != 3 {
		t.Fatalf("listeners = %+v, want 3", got)
	}
	if got[0].Process != "nginx" || got[0].PID != 1234 || got[0].Family != "ipv4" {
		t.Fatalf("v4 listener = %+v", got[0])
	}
	if got[1].Family != "ipv6" || got[2].Process != "" {
		t.Fatalf("v6/unknown listeners = %+v", got[1:])
	}
	if ip := decodeProcIP("0100007F", "ipv4"); ip != "127.0.0.1" {
		t.Fatalf("proc ipv4 decode = %s", ip)
	}
	if ip := decodeProcIP("00000000000000000000000000000000", "ipv6"); ip != "::" {
		t.Fatalf("proc ipv6 decode = %s", ip)
	}
}

func TestAssess443Listeners(t *testing.T) {
	nginx443 := Listen443Probe{Source: "ss", Listeners: []Port443Listener{
		{Address: "0.0.0.0:443", Family: "ipv4", Process: "nginx", PID: 1234},
		{Address: "[::]:443", Family: "ipv6", Process: "nginx", PID: 1234},
	}}
	// Current mode's own nginx occupancy is expected, never a conflict.
	if status, msg, _ := Assess443Listeners(nginx443, models.FrontModeStream, models.FrontModeHTTP, true, nil, nil); status != "ok" || !strings.Contains(msg, "预期占用") {
		t.Fatalf("current-mode occupancy: %s %s", status, msg)
	}
	if status, _, _ := Assess443Listeners(nginx443, models.FrontModeHTTP, models.FrontModeHTTP, false, nil, nil); status != "ok" {
		t.Fatalf("same-mode occupancy must be ok: %s", status)
	}
	// Scan-confirmed conflict + nginx holding = definite error.
	if status, _, _ := Assess443Listeners(nginx443, models.FrontModeStream, models.FrontModeHTTP, true,
		[]string{"site.conf:2 http server listen 443 ssl 占用 443"}, nil); status != "error" {
		t.Fatalf("confirmed conflict must error: %s", status)
	}
	// Undecidable scan + nginx holding = warning.
	if status, _, _ := Assess443Listeners(nginx443, models.FrontModeStream, models.FrontModeHTTP, true,
		nil, []string{"include 含变量"}); status != "warning" {
		t.Fatalf("undecidable scan must warn: %s", status)
	}
	foreign := Listen443Probe{Source: "ss", Listeners: []Port443Listener{
		{Address: "0.0.0.0:443", Family: "ipv4", Process: "caddy", PID: 77},
	}}
	if status, msg, _ := Assess443Listeners(foreign, models.FrontModeStream, models.FrontModeHTTP, true, nil, nil); status != "error" || !strings.Contains(msg, "caddy") {
		t.Fatalf("foreign occupant switching: %s %s", status, msg)
	}
	if status, _, _ := Assess443Listeners(foreign, models.FrontModeStream, models.FrontModeStream, false, nil, nil); status != "warning" {
		t.Fatalf("foreign occupant not switching must warn: %s", status)
	}
	unknown := Listen443Probe{Source: "/proc/net/tcp", Listeners: []Port443Listener{
		{Address: "0.0.0.0:443", Family: "ipv4"},
	}}
	if status, _, _ := Assess443Listeners(unknown, models.FrontModeStream, models.FrontModeHTTP, true, nil, nil); status != "warning" {
		t.Fatalf("unknown process must warn: %s", status)
	}
	if status, _, _ := Assess443Listeners(Listen443Probe{Err: "ss 不可用"}, models.FrontModeStream, models.FrontModeHTTP, true, nil, nil); status != "warning" {
		t.Fatalf("probe failure must degrade to warning: %s", status)
	}
	if status, _, _ := Assess443Listeners(Listen443Probe{Skipped: true}, models.FrontModeStream, models.FrontModeHTTP, true, nil, nil); status != "ok" {
		t.Fatalf("skipped probe must be ok: %s", status)
	}
	if status, _, _ := Assess443Listeners(Listen443Probe{Source: "ss"}, models.FrontModeStream, models.FrontModeHTTP, true, nil, nil); status != "ok" {
		t.Fatalf("free 443 must be ok: %s", status)
	}
}
