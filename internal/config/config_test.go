package config

import (
	"os"
	"path/filepath"
	"testing"

	"xray-panel-server/internal/proton"
)

func writeTestConfig(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadPVPNCheckURLs(t *testing.T) {
	dir := t.TempDir()
	base := "server:\n  listen: \"127.0.0.1:8082\"\ndatabase:\n  path: \"/tmp/x.db\"\n"

	custom := writeTestConfig(t, dir, "custom.yaml", base+
		"pvpn:\n  ip_check_url: \"https://example.com/ip\"\n  health_check_url: \"https://example.com/health\"\n")
	cfg, err := Load(custom)
	if err != nil {
		t.Fatalf("Load custom pvpn URLs failed: %v", err)
	}
	if cfg.PVPN.IPCheckURL != "https://example.com/ip" {
		t.Errorf("IPCheckURL = %q, want custom URL", cfg.PVPN.IPCheckURL)
	}
	if cfg.PVPN.HealthCheckURL != "https://example.com/health" {
		t.Errorf("HealthCheckURL = %q, want custom URL", cfg.PVPN.HealthCheckURL)
	}

	def := writeTestConfig(t, dir, "default.yaml", base)
	cfg, err = Load(def)
	if err != nil {
		t.Fatalf("Load without pvpn section failed: %v", err)
	}
	if cfg.PVPN.IPCheckURL != proton.DefaultIPCheckURL {
		t.Errorf("IPCheckURL = %q, want default %q", cfg.PVPN.IPCheckURL, proton.DefaultIPCheckURL)
	}
	if cfg.PVPN.HealthCheckURL != proton.DefaultHealthCheckURL {
		t.Errorf("HealthCheckURL = %q, want default %q", cfg.PVPN.HealthCheckURL, proton.DefaultHealthCheckURL)
	}

	invalid := writeTestConfig(t, dir, "invalid.yaml", base+
		"pvpn:\n  ip_check_url: \"ftp://example.com/ip\"\n")
	if _, err := Load(invalid); err == nil {
		t.Errorf("Load with a non-http(s) ip_check_url succeeded, want a validation error")
	}
}

func TestLoadNginxMainConfig(t *testing.T) {
	dir := t.TempDir()
	base := "server:\n  listen: \"127.0.0.1:8082\"\ndatabase:\n  path: \"/tmp/x.db\"\n"

	def := writeTestConfig(t, dir, "default.yaml", base)
	cfg, err := Load(def)
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.Nginx.MainConfig != DefaultNginxMainConfig || DefaultNginxMainConfig != "/etc/nginx/nginx.conf" {
		t.Errorf("MainConfig = %q, want /etc/nginx/nginx.conf", cfg.Nginx.MainConfig)
	}
	if got := Default().Nginx.MainConfig; got != "/etc/nginx/nginx.conf" {
		t.Errorf("Default().Nginx.MainConfig = %q", got)
	}

	custom := writeTestConfig(t, dir, "custom.yaml", base+"nginx:\n  main_config: \"/usr/local/nginx/conf/nginx.conf\"\n")
	cfg, err = Load(custom)
	if err != nil {
		t.Fatalf("Load custom: %v", err)
	}
	if cfg.Nginx.MainConfig != "/usr/local/nginx/conf/nginx.conf" {
		t.Errorf("MainConfig = %q, want custom path", cfg.Nginx.MainConfig)
	}
}
