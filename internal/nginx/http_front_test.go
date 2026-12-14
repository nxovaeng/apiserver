package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/models"
)

func httpFrontSpec() HTTPFrontSpec {
	return HTTPFrontSpec{
		Domain:   "node.example.com",
		CertPath: "/etc/ssl/node.crt",
		KeyPath:  "/etc/ssl/node.key",
		Inbounds: []models.Inbound{
			{ID: "1", Tag: "xhttp-in", Transport: models.TransportXHTTP, Path: "/x/abc123", Port: 18443, Enabled: true},
			{ID: "2", Tag: "grpc-in", Transport: models.TransportGRPC, ServiceName: "mysvc", Port: 18444, Enabled: true},
			{ID: "3", Tag: "ws-in", Transport: models.TransportWS, Path: "/ws-path", Port: 18445, Enabled: true},
		},
		SubPath:           "/d",
		ExposeAPI:         true,
		Panel:             true,
		SpeedtestSubPath:  "/speedtest",
		SpeedtestFilePath: "/var/www/speedtest/50mb.bin",
	}
}

// Snapshot: one aggregated 443 server carries node locations
// (grpc_pass for xhttp/grpc with 2h timeouts, proxy_pass Upgrade for
// ws) plus subscription/API/panel/speedtest locations on the same
// domain.
func TestRenderHTTPFrontConfigSnapshot(t *testing.T) {
	tmpDir := t.TempDir()
	gen := NewGenerator(filepath.Join(tmpDir, "conf.d"), filepath.Join(tmpDir, "stream.d"), filepath.Join(tmpDir, "nginx.conf"))
	body, warnings, err := gen.RenderHTTPFrontConfig(httpFrontSpec())
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	for _, want := range []string{
		HTTPFrontMarker,
		"listen 443 ssl;",
		"listen [::]:443 ssl;",
		"http2 on;",
		"server_name node.example.com;",
		"ssl_certificate /etc/ssl/node.crt;",
		"ssl_certificate_key /etc/ssl/node.key;",
		"client_max_body_size 0;",
		ManagedLocationsBegin,
		ManagedLocationsEnd,
		// xhttp via grpc_pass h2c, path prefix with trailing slash.
		"location ^~ /x/abc123/ {",
		"grpc_pass grpc://127.0.0.1:18443;",
		// grpc via grpc_pass on /<serviceName>/.
		"location ^~ /mysvc/ {",
		"grpc_pass grpc://127.0.0.1:18444;",
		"grpc_read_timeout 2h;",
		"grpc_send_timeout 2h;",
		"grpc_connect_timeout 5s;",
		"grpc_buffer_size 64k;",
		"grpc_socket_keepalive on;",
		"grpc_set_header Host $host;",
		"grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
		"grpc_set_header CF-Connecting-IP $http_cf_connecting_ip;",
		// ws via proxy_pass + Upgrade, long timeouts, buffering off.
		"location ^~ /ws-path {",
		"proxy_pass http://127.0.0.1:18445;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_read_timeout 2h;",
		"proxy_buffering off;",
		// Same-domain subscription/API/panel/speedtest coexistence.
		"location ^~ /api/v1/ {",
		"location ^~ /d/ {",
		"location = /speedtest/50mb.bin {",
		"location / {",
		"proxy_pass http://127.0.0.1:8082;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("http front config missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "127.0.0.1:8443") {
		t.Errorf("http front config must not reference internal 8443:\n%s", body)
	}
	// Byte-stable across renders.
	body2, _, err := gen.RenderHTTPFrontConfig(httpFrontSpec())
	if err != nil || body != body2 {
		t.Errorf("render not byte-stable")
	}
}

// Manual locations outside the markers survive regeneration; a
// manual location colliding with a managed prefix is rejected.
func TestRenderHTTPFrontConfigManualLocations(t *testing.T) {
	tmpDir := t.TempDir()
	confDir := filepath.Join(tmpDir, "conf.d")
	gen := NewGenerator(confDir, filepath.Join(tmpDir, "stream.d"), filepath.Join(tmpDir, "nginx.conf"))
	spec := httpFrontSpec()
	spec.Panel = false
	body, _, err := gen.RenderHTTPFrontConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "return 404;") {
		t.Fatalf("expected default 404 fallback without panel:\n%s", body)
	}
	// Operator adds a manual fallback site outside the markers.
	manual := strings.Replace(body, "    location / {\n        return 404;\n    }",
		"    location / {\n        root /var/www/site;\n    }\n\n    location /blog/ {\n        proxy_pass http://127.0.0.1:9000;\n    }", 1)
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gen.DomainConfigPath(spec.Domain), []byte(ManagedHeader+"\n"+manual), 0644); err != nil {
		t.Fatal(err)
	}
	body2, _, err := gen.RenderHTTPFrontConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"root /var/www/site;", "location /blog/ {", "proxy_pass http://127.0.0.1:9000;"} {
		if !strings.Contains(body2, want) {
			t.Errorf("manual location %q lost on regeneration:\n%s", want, body2)
		}
	}
	if strings.Contains(body2, "return 404;") {
		t.Errorf("default 404 must yield to manual root location:\n%s", body2)
	}
	if !HasManualLocations(ManagedHeader + "\n" + body2) {
		t.Errorf("HasManualLocations must detect the manual segment")
	}
	// Regenerating the regenerated file is byte-stable.
	if err := os.WriteFile(gen.DomainConfigPath(spec.Domain), []byte(ManagedHeader+"\n"+body2), 0644); err != nil {
		t.Fatal(err)
	}
	body3, _, err := gen.RenderHTTPFrontConfig(spec)
	if err != nil || body3 != body2 {
		t.Errorf("manual preservation not byte-stable:\n---\n%s\n---\n%s", body2, body3)
	}

	// Manual location under a managed prefix: rejected.
	conflicting := strings.Replace(body2, "location /blog/ {", "location /x/abc123/extra/ {", 1)
	if err := os.WriteFile(gen.DomainConfigPath(spec.Domain), []byte(ManagedHeader+"\n"+conflicting), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gen.RenderHTTPFrontConfig(spec); err == nil || !strings.Contains(err.Error(), "前缀冲突") {
		t.Fatalf("manual/managed prefix conflict must be rejected, got: %v", err)
	}
}

// Prefix conflicts among managed locations and manual same-domain
// 443 servers are refused at generation time.
func TestHTTPFrontConflicts(t *testing.T) {
	tmpDir := t.TempDir()
	confDir := filepath.Join(tmpDir, "conf.d")
	gen := NewGenerator(confDir, filepath.Join(tmpDir, "stream.d"), filepath.Join(tmpDir, "nginx.conf"))

	spec := httpFrontSpec()
	spec.Inbounds[1].ServiceName = "x" // /x/ contains /x/abc123/
	if _, _, err := gen.RenderHTTPFrontConfig(spec); err == nil || !strings.Contains(err.Error(), "前缀冲突") {
		t.Fatalf("serviceName/path prefix conflict must be rejected, got: %v", err)
	}
	spec = httpFrontSpec()
	spec.SubPath = "/x" // /x/ contains node path
	if _, _, err := gen.RenderHTTPFrontConfig(spec); err == nil {
		t.Fatalf("subscription path prefix conflict must be rejected")
	}
	spec = httpFrontSpec()
	spec.CertPath = ""
	if _, _, err := gen.RenderHTTPFrontConfig(spec); err == nil || !strings.Contains(err.Error(), "nginx") {
		t.Fatalf("missing cert must error naming nginx side, got: %v", err)
	}

	// Manual same-domain 443 server in another file.
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatal(err)
	}
	manual := "server {\n    listen 443 ssl;\n    server_name node.example.com;\n    ssl_certificate /etc/ssl/manual.crt;\n    ssl_certificate_key /etc/ssl/manual.key;\n    location / { root /var/www; }\n}\n"
	if err := os.WriteFile(filepath.Join(confDir, "manual.conf"), []byte(manual), 0644); err != nil {
		t.Fatal(err)
	}
	conflicts := gen.ManualSameDomain443Conflicts([]string{"node.example.com"})
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "manual.conf") {
		t.Fatalf("manual same-domain conflict not detected: %v", conflicts)
	}
	if got := gen.ManualSameDomain443Conflicts([]string{"other.example.com"}); len(got) != 0 {
		t.Fatalf("unrelated domain must not conflict: %v", got)
	}
	// 443 conflict口径 inverts by mode: manual http 443 collides in
	// stream mode, is expected in http mode.
	if got := gen.Listen443Conflicts(models.FrontModeStream); len(got) == 0 {
		t.Errorf("stream mode must flag manual http 443")
	}
	if got := gen.Listen443Conflicts(models.FrontModeHTTP); len(got) != 0 {
		t.Errorf("http mode must accept manual http 443 on other domains, got: %v", got)
	}

	// Unmanaged file at the target path: refuse takeover.
	if err := os.WriteFile(gen.DomainConfigPath("node.example.com"), []byte(manual), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gen.RenderHTTPFrontConfig(httpFrontSpec()); err == nil || !strings.Contains(err.Error(), "拒绝接管") {
		t.Fatalf("manual target file must be refused, got: %v", err)
	}
}

// Http mode stream file: managed routes and the 443 server removed,
// manual map entries preserved with a warning.
func TestRenderStreamManualOnlyConfig(t *testing.T) {
	tmpDir := t.TempDir()
	streamDir := filepath.Join(tmpDir, "stream.d")
	gen := NewGenerator(filepath.Join(tmpDir, "conf.d"), streamDir, filepath.Join(tmpDir, "nginx.conf"))
	inbounds := []models.Inbound{
		{ID: "1", Tag: "xhttp-in", Enabled: true, Port: 18443, ActualDomain: "node.example.com", Domain: &models.Domain{Domain: "node.example.com"}},
	}
	if err := gen.GenerateStreamConfig(inbounds, []string{"panel.example.com"}); err != nil {
		t.Fatal(err)
	}
	// Operator adds a manual map entry outside the markers.
	path := gen.StreamConfigPath()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	withManual := strings.Replace(string(data), "    # BEGIN xray-panel managed routes",
		"    manual.example.com 127.0.0.1:9999;\n    # BEGIN xray-panel managed routes", 1)
	if err := os.WriteFile(path, []byte(withManual), 0644); err != nil {
		t.Fatal(err)
	}

	body, warnings, err := gen.RenderStreamManualOnlyConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "manual.example.com 127.0.0.1:9999;") {
		t.Errorf("manual map entry lost:\n%s", body)
	}
	for _, banned := range []string{"listen 443", "ssl_preread on", "node.example.com 127.0.0.1:18443", "panel.example.com"} {
		if strings.Contains(body, banned) {
			t.Errorf("http-mode stream file must not contain %q:\n%s", banned, body)
		}
	}
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "手动条目已保留") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected manual-entry-retained warning, got: %v", warnings)
	}
}
