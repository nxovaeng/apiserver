package nginx

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/models"
)

func TestPanelConfigTmpl(t *testing.T) {
	data := panelTmplData{
		Domain:   "panel.example.com",
		CertPath: "/etc/ssl/panel.crt",
		KeyPath:  "/etc/ssl/panel.key",
		Port:     "8082",
	}

	var buf bytes.Buffer
	if err := panelConfigTmpl.Execute(&buf, data); err != nil {
		t.Fatalf("failed to execute panelConfigTmpl: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "ssl http2") {
		t.Errorf("expected no deprecated 'ssl http2' in output")
	}
	// Stream mode: the panel http server is internal only; public 443 is
	// owned by the stream server.
	if strings.Contains(output, "listen 443 ssl;") {
		t.Errorf("expected no public 443 listener in panel config in stream mode")
	}
	if !strings.Contains(output, "listen 127.0.0.1:8443 ssl;") || !strings.Contains(output, "http2 on;") {
		t.Errorf("expected internal 8443 ssl + http2 directives")
	}
	if !strings.Contains(output, "proxy_pass http://127.0.0.1:8082;") {
		t.Errorf("expected proxy_pass in output")
	}
}

func TestStreamConfigTmpl(t *testing.T) {
	data := streamTmplData{
		Routes: []streamRouteData{
			{Domain: "node-direct.example.com", Upstream: "127.0.0.1:18443"},
			{Domain: "node-cdn.example.com", Upstream: "127.0.0.1:18443"},
			{Domain: "*.node.example.com", Upstream: "127.0.0.1:18443"},
			{Domain: "panel.example.com", Upstream: "127.0.0.1:8443"},
		},
	}

	var buf bytes.Buffer
	if err := streamConfigTmpl.Execute(&buf, data); err != nil {
		t.Fatalf("failed to execute streamConfigTmpl: %v", err)
	}

	output := buf.String()
	for _, expected := range []string{
		"map $ssl_preread_server_name $stream_upstream {",
		"hostnames;",
		"node-direct.example.com 127.0.0.1:18443;",
		"*.node.example.com 127.0.0.1:18443;",
		"panel.example.com 127.0.0.1:8443;",
		"listen 443;",
		"ssl_preread on;",
		"proxy_pass $stream_upstream;",
		"proxy_timeout 2h;",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("expected stream config to contain %q, got:\n%s", expected, output)
		}
	}
	// Fail-closed: no default route to an xray inbound.
	if strings.Contains(output, "default ") {
		t.Errorf("expected no default entry in stream map, got:\n%s", output)
	}
}

func TestGenerateStreamConfig(t *testing.T) {
	tmpDir := t.TempDir()
	confDir := tmpDir + "/conf.d"
	streamDir := tmpDir + "/stream.d"
	gen := NewGenerator(confDir, streamDir, filepath.Join(tmpDir, "nginx.conf"))

	inbounds := []models.Inbound{
		{ID: "in-1", Tag: "vless-xhttp", Enabled: true, Port: 18443, ActualDomain: "node-direct.example.com", Domain: &models.Domain{Domain: "node-direct.example.com"}},
		{ID: "in-2", Tag: "vless-xhttp-cdn", Enabled: true, Port: 18444, ActualDomain: "node-cdn.example.com", Domain: &models.Domain{Domain: "node-cdn.example.com"}},
		// Wildcard domain: the generated random subdomain is the SNI.
		{ID: "in-3", Tag: "vless-wild", Enabled: true, Port: 18445, ActualDomain: "abc123.example.com", Domain: &models.Domain{Domain: "*.example.com", IsWildcard: true}},
		// No usable TCP port: skipped, not an error.
		{ID: "in-4", Tag: "vless-noport", Enabled: true, Port: 0, ActualDomain: "noport.example.com", Domain: &models.Domain{Domain: "noport.example.com"}},
		// No domain at all: skipped.
		{ID: "in-5", Tag: "wg-relay", Enabled: true, Port: 51820},
		// Disabled: skipped.
		{ID: "in-6", Tag: "off", Enabled: false, Port: 18446, ActualDomain: "off.example.com", Domain: &models.Domain{Domain: "off.example.com"}},
	}

	if err := gen.GenerateStreamConfig(inbounds, []string{"panel.example.com"}); err != nil {
		t.Fatalf("GenerateStreamConfig: %v", err)
	}

	confBytes, err := os.ReadFile(filepath.Join(streamDir, StreamConfigFileName))
	if err != nil {
		t.Fatal(err)
	}
	out := string(confBytes)
	for _, expected := range []string{
		"node-direct.example.com 127.0.0.1:18443;",
		"node-cdn.example.com 127.0.0.1:18444;",
		"abc123.example.com 127.0.0.1:18445;",
		"panel.example.com 127.0.0.1:8443;",
	} {
		if !strings.Contains(out, expected) {
			t.Errorf("expected stream config to contain %q, got:\n%s", expected, out)
		}
	}
	for _, unexpected := range []string{"noport.example.com", "off.example.com", "51820"} {
		if strings.Contains(out, unexpected) {
			t.Errorf("did not expect stream config to contain %q, got:\n%s", unexpected, out)
		}
	}

	// One SNI, two upstreams: hard error, not a silent pick.
	if err := gen.GenerateStreamConfig(inbounds, []string{"node-direct.example.com"}); err == nil {
		t.Errorf("expected SNI conflict error when an HTTP domain shares a node domain")
	}
	// Invalid domain: hard error.
	if err := gen.GenerateStreamConfig(inbounds, []string{"bad domain; rm -rf /"}); err == nil {
		t.Errorf("expected invalid domain error")
	}
	// No stream dir configured: hard error.
	badGen := NewGenerator(confDir, "", filepath.Join(tmpDir, "nginx.conf"))
	if err := badGen.GenerateStreamConfig(inbounds, nil); err == nil {
		t.Errorf("expected error when stream_dir is empty")
	}
}

func TestSubConfigTmplExposesOnlySubPath(t *testing.T) {
	data := subTmplData{
		Domain:      "sub.example.com",
		CertPath:    "/etc/ssl/sub.crt",
		KeyPath:     "/etc/ssl/sub.key",
		SubPath:     "/d",
		PanelTarget: "127.0.0.1:8082",
	}

	var buf bytes.Buffer
	if err := subConfigTmpl.Execute(&buf, data); err != nil {
		t.Fatalf("failed to execute subConfigTmpl: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "location ^~ /d/") {
		t.Errorf("expected subscription prefix location in output: %s", out)
	}
	if !strings.Contains(out, "proxy_pass http://127.0.0.1:8082;") {
		t.Errorf("expected loopback proxy_pass in output: %s", out)
	}
	if !strings.Contains(out, "return 404;") {
		t.Errorf("expected default location / to return 404 so /api is never exposed")
	}
}

func TestAPIConfigTmplExposesAPIWithSSEAndBlocksRoot(t *testing.T) {
	data := subTmplData{
		Domain:      "api.example.com",
		CertPath:    "/etc/ssl/api.crt",
		KeyPath:     "/etc/ssl/api.key",
		ExposeAPI:   true,
		PanelTarget: "127.0.0.1:8082",
	}

	var buf bytes.Buffer
	if err := subConfigTmpl.Execute(&buf, data); err != nil {
		t.Fatalf("failed to execute subConfigTmpl for API: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "location ^~ /api/v1/") {
		t.Errorf("expected /api/v1/ location in output: %s", out)
	}
	if !strings.Contains(out, "proxy_buffering off;") || !strings.Contains(out, "proxy_read_timeout 1h;") {
		t.Errorf("expected SSE proxy directives in API Nginx config: %s", out)
	}
	if strings.Contains(out, "location ^~ /d/") {
		t.Errorf("did not expect subscription location when SubPath is empty: %s", out)
	}
	if !strings.Contains(out, "return 404;") {
		t.Errorf("expected default root to return 404")
	}
}

func TestConfigGeneratorTestConfigBehavior(t *testing.T) {
	tmpDir := t.TempDir()
	gen := NewGenerator(tmpDir, tmpDir, filepath.Join(tmpDir, "nginx.conf"))

	// Temp dir with default "nginx -t" must skip host /etc/nginx/nginx.conf check
	if err := gen.TestConfig(); err != nil {
		t.Fatalf("expected temp dir TestConfig to skip host nginx -t safely, got: %v", err)
	}

	// Explicit failing command must return error
	gen.SetTestCmd("false")
	if err := gen.TestConfig(); err == nil {
		t.Fatalf("expected failing explicit testCmd to return error")
	}

	// Explicit "true" passes
	gen.SetTestCmd("true")
	if err := gen.TestConfig(); err != nil {
		t.Fatalf("expected 'true' testCmd to succeed, got: %v", err)
	}
}

func TestValidateStreamDirAndIncludeWarning(t *testing.T) {
	tmpDir := t.TempDir()

	if err := NewGenerator(tmpDir, "", filepath.Join(tmpDir, "nginx.conf")).ValidateStreamDir(); err == nil || !strings.Contains(err.Error(), "stream_dir 未配置") {
		t.Fatalf("empty stream_dir: err=%v", err)
	}
	fileAsDir := filepath.Join(tmpDir, "not-a-dir")
	if err := os.WriteFile(fileAsDir, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := NewGenerator(tmpDir, fileAsDir, filepath.Join(tmpDir, "nginx.conf")).ValidateStreamDir(); err == nil {
		t.Fatalf("file as stream_dir: expected error")
	}
	gen := NewGenerator(filepath.Join(tmpDir, "conf.d"), filepath.Join(tmpDir, "stream.d"), filepath.Join(tmpDir, "nginx.conf"))
	if err := gen.ValidateStreamDir(); err != nil {
		t.Fatalf("creatable stream_dir: %v", err)
	}

	// Include not detected in nginx -T dump: warning with the exact fix.
	gen.SetStreamIncludeDumpFunc(func() ([]byte, error) {
		return []byte("http { server { listen 80; } }"), nil
	})
	warn := gen.StreamIncludeWarning()
	if !strings.Contains(warn, "未检测到") || !strings.Contains(warn, "stream { include") {
		t.Fatalf("missing include warning: %q", warn)
	}
	// Included stream file visible in dump: no warning.
	gen.SetStreamIncludeDumpFunc(func() ([]byte, error) {
		return []byte("# configuration file /etc/nginx/stream.d/" + StreamConfigFileName + ":\nmap $ssl_preread_server_name $x {}"), nil
	})
	if warn := gen.StreamIncludeWarning(); warn != "" {
		t.Fatalf("included stream file still warned: %q", warn)
	}
	// Detection failure: warning, not silence.
	gen.SetStreamIncludeDumpFunc(func() ([]byte, error) {
		return nil, fmt.Errorf("boom")
	})
	if warn := gen.StreamIncludeWarning(); !strings.Contains(warn, "无法检测") {
		t.Fatalf("dump failure warning: %q", warn)
	}
}
