package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"xray-panel-server/internal/proton"
)

// DefaultAPIPort is the loopback port of the xray stats/API inbound.
// It is the single source for the default; inbound ports must never
// collide with the configured api_port (see service validation).
const DefaultAPIPort = 61085

// DefaultNginxMainConfig is the main nginx.conf checked for the stream
// include when nginx.main_config is not set.
const DefaultNginxMainConfig = "/etc/nginx/nginx.conf"

// Config holds all configuration for xray-panel-server.
type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Auth      AuthConfig      `yaml:"auth"`
	Log       LogConfig       `yaml:"log"`
	Database  DatabaseConfig  `yaml:"database"`
	Xray      XrayConfig      `yaml:"xray"`
	Nginx     NginxConfig     `yaml:"nginx"`
	Acme      AcmeConfig      `yaml:"acme"`
	Speedtest SpeedtestConfig `yaml:"speedtest"`
	PVPN      PVPNConfig      `yaml:"pvpn"`
}

// PVPNConfig holds Proton VPN wireproxy daemon integration settings.
type PVPNConfig struct {
	Enabled     bool   `yaml:"enabled"`
	BinaryPath  string `yaml:"binary_path"`
	DataDir     string `yaml:"data_dir"`
	InstallDir  string `yaml:"install_dir"`
	APIURL      string `yaml:"api_url"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
	SocksHost   string `yaml:"socks_host"`
	SocksPort   int    `yaml:"socks_port"`
	ServiceName string `yaml:"service_name"`
	RepoURL     string `yaml:"repo_url"`
	// IPCheckURL is the endpoint queried through the SOCKS proxy to
	// learn the exit IP. HealthCheckURL is the endpoint the watchdog
	// probes through the proxy. Both default to the Proton/Google
	// endpoints; override them when the defaults are blocked or
	// rate-limited from the exit, otherwise the status page misreports.
	IPCheckURL     string `yaml:"ip_check_url"`
	HealthCheckURL string `yaml:"health_check_url"`
}

// SpeedtestConfig holds the speedtest origin (test file) location. The file
// itself is fixed at 50 MiB (50mb.bin) to match the cfst strategy
// (FILE_SIZE_MB=50); only its directory is configurable.
type SpeedtestConfig struct {
	FileDir string `yaml:"file_dir"`
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Listen string `yaml:"listen"`
	Debug  bool   `yaml:"debug"`
}

// AuthConfig holds static Bearer API token authentication settings.
type AuthConfig struct {
	BootstrapTokens   []string `yaml:"bootstrap_tokens"`
	FailLimit         int      `yaml:"fail_limit"`
	FailWindowMinutes int      `yaml:"fail_window_minutes"`
}

// LogConfig holds logging settings.
type LogConfig struct {
	Level      string `yaml:"level"`
	File       string `yaml:"file"`
	MaxSize    int    `yaml:"max_size"`
	MaxBackups int    `yaml:"max_backups"`
	MaxAge     int    `yaml:"max_age"`
	Compress   bool   `yaml:"compress"`
}

// DatabaseConfig holds SQLite database settings.
type DatabaseConfig struct {
	Path string `yaml:"path"`
}

// XrayConfig holds Xray core settings.
type XrayConfig struct {
	BinaryPath    string `yaml:"binary_path"`
	ConfigPath    string `yaml:"config_path"`
	TestConfigDir string `yaml:"test_config_dir"`
	AssetsPath    string `yaml:"assets_path"`
	APIPort       int    `yaml:"api_port"`
}

// NginxConfig holds Nginx settings.
type NginxConfig struct {
	ConfigDir string `yaml:"config_dir"`
	StreamDir string `yaml:"stream_dir"`
	// MainConfig is the main nginx.conf whose top level must carry
	// `stream { include <stream_dir>/*.conf; }` for the managed stream
	// file to load. The panel can preview/apply that include as a
	// managed marker block (see internal/nginx stream include).
	MainConfig string `yaml:"main_config"`
	ReloadCmd  string `yaml:"reload_cmd"`
	TestCmd    string `yaml:"test_cmd"`
	CertDir    string `yaml:"cert_dir"`
}

// AcmeConfig holds acme.sh auto-install settings. ArchiveURL/ArchiveSHA256
// are empty by default, which means "use the pinned release baked into the
// binary" (see internal/service defaultAcmeArchiveURL). A custom URL must
// always come with its SHA-256, otherwise the download is refused.
type AcmeConfig struct {
	AutoInstall   *bool  `yaml:"auto_install"`
	ArchiveURL    string `yaml:"archive_url"`
	ArchiveSHA256 string `yaml:"archive_sha256"`
}

// Load reads configuration from a YAML file and applies safe defaults.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	cfg := Default()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}

	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Auth.FailLimit <= 0 {
		c.Auth.FailLimit = 15
	}
	if c.Auth.FailWindowMinutes <= 0 {
		c.Auth.FailWindowMinutes = 5
	}
	if c.Xray.BinaryPath == "" {
		c.Xray.BinaryPath = "/usr/local/bin/xray"
	}
	if c.Xray.ConfigPath == "" {
		c.Xray.ConfigPath = "/usr/local/etc/xray/config.json"
	}
	if c.Xray.TestConfigDir == "" {
		c.Xray.TestConfigDir = "/opt/xray-panel/xray-test"
	}
	if c.Xray.AssetsPath == "" {
		c.Xray.AssetsPath = "/usr/local/share/xray"
	}
	if c.Xray.APIPort <= 0 {
		c.Xray.APIPort = DefaultAPIPort
	}
	if strings.TrimSpace(c.Nginx.MainConfig) == "" {
		c.Nginx.MainConfig = DefaultNginxMainConfig
	}
	if c.Nginx.ReloadCmd == "" {
		c.Nginx.ReloadCmd = "systemctl reload nginx"
	}
	if c.Nginx.TestCmd == "" {
		c.Nginx.TestCmd = "nginx -t"
	}
	if c.Nginx.CertDir == "" {
		c.Nginx.CertDir = "/root/.acme.sh"
	}
	if c.Speedtest.FileDir == "" {
		c.Speedtest.FileDir = "/var/www/speedtest"
	}
	if c.Acme.AutoInstall == nil {
		v := true
		c.Acme.AutoInstall = &v
	}
	if c.PVPN.DataDir == "" {
		if c.PVPN.InstallDir != "" {
			c.PVPN.DataDir = c.PVPN.InstallDir
		} else {
			c.PVPN.DataDir = "/opt/xray-panel/proton"
		}
	}
	if c.PVPN.BinaryPath == "" {
		c.PVPN.BinaryPath = "/usr/local/bin/wireproxy"
	}
	if c.PVPN.InstallDir == "" {
		c.PVPN.InstallDir = "/opt/pvpn-wireproxy"
	}
	if c.PVPN.APIURL == "" {
		c.PVPN.APIURL = "http://127.0.0.1:8085"
	}
	if c.PVPN.Username == "" {
		c.PVPN.Username = "admin"
	}
	if c.PVPN.Password == "" {
		c.PVPN.Password = "admin"
	}
	if c.PVPN.SocksHost == "" {
		c.PVPN.SocksHost = "127.0.0.1"
	}
	if c.PVPN.SocksPort <= 0 {
		c.PVPN.SocksPort = 1080
	}
	if c.PVPN.ServiceName == "" {
		c.PVPN.ServiceName = "pvpn-wireproxyd"
	}
	if c.PVPN.RepoURL == "" {
		c.PVPN.RepoURL = "https://github.com/nxovaeng/pvpn-wireproxy.git"
	}
	if strings.TrimSpace(c.PVPN.IPCheckURL) == "" {
		c.PVPN.IPCheckURL = proton.DefaultIPCheckURL
	}
	if strings.TrimSpace(c.PVPN.HealthCheckURL) == "" {
		c.PVPN.HealthCheckURL = proton.DefaultHealthCheckURL
	}
}

// Validate checks configuration values for obvious problems.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Server.Listen) == "" {
		return fmt.Errorf("server.listen 不能为空")
	}
	if strings.TrimSpace(c.Database.Path) == "" {
		return fmt.Errorf("database.path 不能为空")
	}
	for i, tok := range c.Auth.BootstrapTokens {
		if strings.TrimSpace(tok) == "" {
			return fmt.Errorf("auth.bootstrap_tokens[%d] 不能为空", i)
		}
	}
	if strings.TrimSpace(c.Acme.ArchiveURL) != "" && !strings.HasPrefix(c.Acme.ArchiveURL, "https://") {
		return fmt.Errorf("acme.archive_url 必须为 https 地址")
	}
	for _, field := range []struct {
		name string
		url  string
	}{
		{"pvpn.ip_check_url", c.PVPN.IPCheckURL},
		{"pvpn.health_check_url", c.PVPN.HealthCheckURL},
	} {
		if u := strings.TrimSpace(field.url); u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return fmt.Errorf("%s 必须为 http(s) 地址", field.name)
		}
	}
	if strings.TrimSpace(c.Acme.ArchiveSHA256) != "" {
		h := strings.ToLower(strings.TrimSpace(c.Acme.ArchiveSHA256))
		if len(h) != 64 {
			return fmt.Errorf("acme.archive_sha256 必须为 64 位十六进制 SHA-256")
		}
		for _, ch := range h {
			if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
				return fmt.Errorf("acme.archive_sha256 必须为 64 位十六进制 SHA-256")
			}
		}
	}
	return nil
}

// Default returns default server configuration.
func Default() *Config {
	autoInstall := true
	return &Config{
		Acme: AcmeConfig{
			AutoInstall: &autoInstall,
		},
		Server: ServerConfig{
			Listen: "127.0.0.1:8082",
			Debug:  false,
		},
		Auth: AuthConfig{
			BootstrapTokens:   []string{},
			FailLimit:         15,
			FailWindowMinutes: 5,
		},
		Log: LogConfig{
			Level:      "info",
			File:       "/opt/xray-panel/logs/panel.log",
			MaxSize:    100,
			MaxBackups: 7,
			MaxAge:     30,
			Compress:   true,
		},
		Database: DatabaseConfig{
			Path: "/opt/xray-panel/data/panel.db",
		},
		Xray: XrayConfig{
			BinaryPath:    "/usr/local/bin/xray",
			ConfigPath:    "/usr/local/etc/xray/config.json",
			TestConfigDir: "/opt/xray-panel/xray-test",
			AssetsPath:    "/usr/local/share/xray",
			APIPort:       DefaultAPIPort,
		},
		Nginx: NginxConfig{
			ConfigDir:  "/etc/nginx/conf.d",
			StreamDir:  "/etc/nginx/stream.d",
			MainConfig: DefaultNginxMainConfig,
			ReloadCmd:  "systemctl reload nginx",
			TestCmd:    "nginx -t",
			CertDir:    "/root/.acme.sh",
		},
		Speedtest: SpeedtestConfig{
			FileDir: "/var/www/speedtest",
		},
	}
}
