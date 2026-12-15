package nginx

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"gorm.io/gorm"

	applogger "xray-panel-server/internal/logger"
	"xray-panel-server/internal/models"
)

// StreamConfigFileName is the single managed stream file in stream_dir.
// One file for all SNI routes: adding an inbound in the panel regenerates
// this file on Apply, so nobody hand-edits nginx.conf per inbound.
const StreamConfigFileName = "xray-panel-stream.conf"

const ManagedHeader = "# Managed by Xray Panel"

// ConfigGenerator handles generating Nginx configurations.
type ConfigGenerator struct {
	configDir        string
	streamDir        string
	mainConfig       string
	reloadCmd        string
	testCmd          string
	db               *gorm.DB
	panelListen      string
	speedtestFileDir string
	// nginxDump overrides `nginx -T` output for stream include detection
	// in tests. Nil means run the real command, but only against the
	// system config dir (temp-dir tests must not inspect host nginx).
	nginxDump func() ([]byte, error)
	// streamIncludeTestFunc overrides `nginx -t -c <tempfile>`
	// validation for the managed stream include apply (tests).
	streamIncludeTestFunc func(path string) error
	// nginxVersion overrides `nginx -V` output for module detection
	// in tests. Nil means run the real command.
	nginxVersion func() ([]byte, error)
	// lastStreamWarnings holds manual/auto route merge warnings from
	// the most recent GenerateStreamConfig (see stream_manual.go).
	lastStreamWarnings []string
	// listen443Probe overrides the live 443 socket query (tests).
	listen443Probe func() Listen443Probe
}

// NewGenerator creates a new Nginx config generator. mainConfig is
// the main nginx.conf checked (and, on explicit apply, patched with a
// managed marker block) for the stream include; empty means
// DefaultMainConfig.
func NewGenerator(configDir, streamDir, mainConfig string) *ConfigGenerator {
	return &ConfigGenerator{
		configDir:        configDir,
		streamDir:        streamDir,
		mainConfig:       mainConfig,
		reloadCmd:        "systemctl reload nginx",
		testCmd:          "nginx -t",
		panelListen:      "127.0.0.1:8082",
		speedtestFileDir: "/var/www/speedtest",
	}
}

func (g *ConfigGenerator) ConfigDir() string {
	return g.configDir
}

func (g *ConfigGenerator) SetDB(db *gorm.DB) {
	g.db = db
}

// frontMode is the configured global front mode (stream when no DB is
// attached, e.g. pure generator tests).
func (g *ConfigGenerator) frontMode() models.FrontMode {
	if g.db == nil {
		return models.FrontModeStream
	}
	return models.GetFrontMode(g.db)
}

func (g *ConfigGenerator) SetSpeedtestFileDir(dir string) {
	if dir != "" {
		g.speedtestFileDir = dir
	}
}

func (g *ConfigGenerator) SpeedtestFileDir() string {
	if g.speedtestFileDir != "" {
		return g.speedtestFileDir
	}
	return "/var/www/speedtest"
}

func (g *ConfigGenerator) SetReloadCmd(cmd string) {
	if cmd != "" {
		g.reloadCmd = cmd
	}
}

// SetStreamIncludeDumpFunc overrides the `nginx -T` dump used for stream
// include detection (tests / non-standard nginx installs).
func (g *ConfigGenerator) SetStreamIncludeDumpFunc(fn func() ([]byte, error)) {
	g.nginxDump = fn
}

// SetTestCmd overrides the Nginx config syntax verification command (default "nginx -t").
func (g *ConfigGenerator) SetTestCmd(cmd string) {
	g.testCmd = strings.TrimSpace(cmd)
}

func (g *ConfigGenerator) SetPanelListen(addr string) {
	if addr != "" {
		g.panelListen = addr
	}
}

func (g *ConfigGenerator) panelTarget() string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(g.panelListen))
	if err != nil || port == "" {
		return "127.0.0.1:8082"
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// Reload reloads Nginx configuration.
func (g *ConfigGenerator) Reload() error {
	parts := strings.Fields(g.reloadCmd)
	if len(parts) == 0 {
		return fmt.Errorf("empty reload command")
	}
	out, err := exec.Command(parts[0], parts[1:]...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%s: %w", msg, err)
		}
		return err
	}
	return nil
}

func (g *ConfigGenerator) recordConfig(inboundID, domain, configPath, configType string) error {
	if g.db == nil {
		return nil
	}

	var existing models.NginxConfig
	result := g.db.Where("inbound_id = ? AND config_path = ?", inboundID, configPath).First(&existing)
	if result.Error == nil {
		existing.Domain = domain
		existing.ConfigType = configType
		return g.db.Save(&existing).Error
	}

	cfg := &models.NginxConfig{
		InboundID:  inboundID,
		Domain:     domain,
		ConfigPath: configPath,
		ConfigType: configType,
		IsManaged:  true,
	}
	return g.db.Create(cfg).Error
}

// CleanupInboundConfigs removes managed Nginx configs for a specific inbound.
func (g *ConfigGenerator) CleanupInboundConfigs(inboundID string) error {
	if g.db == nil {
		return nil
	}

	var configs []models.NginxConfig
	if err := g.db.Where("inbound_id = ?", inboundID).Find(&configs).Error; err != nil {
		return err
	}

	for _, cfg := range configs {
		if cfg.IsManaged && g.isManagedFile(cfg.ConfigPath) {
			_ = os.Remove(cfg.ConfigPath)
		}
	}

	return g.db.Where("inbound_id = ?", inboundID).Delete(&models.NginxConfig{}).Error
}

func (g *ConfigGenerator) isManagedFile(filename string) bool {
	file, err := os.Open(filename)
	if err != nil {
		return false
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	if scanner.Scan() {
		return strings.Contains(scanner.Text(), ManagedHeader)
	}
	return false
}

func (g *ConfigGenerator) writeConfig(filename string, content string) error {
	if dir := filepath.Dir(filename); dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}

	if _, err := os.Stat(filename); err == nil {
		if !g.isManagedFile(filename) {
			return fmt.Errorf("file %s exists and is not managed by Xray Panel", filename)
		}
	}

	fullContent := fmt.Sprintf("%s\n%s", ManagedHeader, content)
	return os.WriteFile(filename, []byte(fullContent), 0644)
}

// GeneratePanelConfig generates Nginx reverse proxy config for the panel API itself.
// The http server listens on the internal 127.0.0.1:8443; public 443 is owned
// by the stream server, which forwards the panel SNI to 8443 (see
// SyncStreamConfig). The panel domain is passed as an extra HTTP domain so
// its stream route survives even though it has no DB row.
func (g *ConfigGenerator) GeneratePanelConfig(domain, certPath, keyPath, listenAddr string) error {
	if g.frontMode() == models.FrontModeHTTP {
		return g.generatePanelConfigHTTP(domain, certPath, keyPath, listenAddr)
	}
	g.SetPanelListen(listenAddr)
	body, err := g.RenderPanelConfig(domain, certPath, keyPath)
	if err != nil {
		return err
	}
	filename := filepath.Join(g.configDir, fmt.Sprintf("%s.conf", domain))
	if err := g.writeConfig(filename, body); err != nil {
		return err
	}
	return g.SyncStreamConfig(domain)
}

// RenderPanelConfig renders the stream-mode standalone panel server
// body (internal 8443) without the managed header.
func (g *ConfigGenerator) RenderPanelConfig(domain, certPath, keyPath string) (string, error) {
	_, port, err := net.SplitHostPort(g.panelTarget())
	if err != nil || port == "" {
		port = "8082"
	}
	data := panelTmplData{
		Domain:   domain,
		CertPath: certPath,
		KeyPath:  keyPath,
		Port:     port,
	}
	var buf bytes.Buffer
	if err := panelConfigTmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("failed to execute panel template: %w", err)
	}
	return buf.String(), nil
}

// generatePanelConfigHTTP folds the panel location into the domain's
// aggregated http 443 server, preserving existing managed locations
// (node/sub/API) and manual locations. The next regular sync
// regenerates the managed block from the DB and rediscovers the panel
// domain from this file.
func (g *ConfigGenerator) generatePanelConfigHTTP(domain, certPath, keyPath, listenAddr string) error {
	g.SetPanelListen(listenAddr)
	spec := HTTPFrontSpec{Domain: domain, CertPath: certPath, KeyPath: keyPath, Panel: true}
	path := g.DomainConfigPath(domain)
	if existing, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(existing)) != "" {
		if !g.isManagedFile(path) {
			return fmt.Errorf("file %s exists and is not managed by Xray Panel", path)
		}
		content := string(existing)
		if inner := ExtractManagedLocations(content); inner != "" {
			preserved := strings.TrimRight(inner, "\n")
			if _, isPanel := g.DiscoverPanelDomains()[strings.ToLower(domain)]; !isPanel {
				preserved += "\n" + strings.TrimRight(renderPanelLocation(g.panelTarget()), "\n")
			}
			spec.PreservedManagedLocations = preserved
		} else if unknown := extractUnknownLocationBlocks(content, map[string]bool{"/": true}); unknown != "" {
			// Stream-mode endpoint file: carry its sub/API/speedtest
			// locations into the managed block until the next sync
			// regenerates them from the DB.
			spec.PreservedManagedLocations = unknown + "\n" + strings.TrimRight(renderPanelLocation(g.panelTarget()), "\n")
		}
	}
	body, warnings, err := g.RenderHTTPFrontConfig(spec)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		applogger.Warn("%s", w)
	}
	return g.writeConfig(path, body)
}

// SpeedtestConfigPath is the managed nginx config file for the speedtest
// origin (one file per VPS, not recorded in the NginxConfig table: the
// speedtest settings row is the source of truth).
func (g *ConfigGenerator) SpeedtestConfigPath() string {
	return filepath.Join(g.configDir, "speedtest.conf")
}

// RenderSpeedtestConfig renders the standalone speedtest origin
// server block body (without the managed header). Stream mode: the
// https server listens on the internal 127.0.0.1:8443 behind the
// stream SNI route. Http mode: it listens on public 443 directly
// (only used when the speedtest domain is not folded into an
// aggregated spec). Without a certificate it serves plain http 80
// only. Panel folds the panel fallback location in instead of 404.
func (g *ConfigGenerator) RenderSpeedtestConfig(domain, subpath, filePath, certPath, keyPath string, panel, httpFront bool) string {
	root := "    location / {\n        return 404;\n    }\n"
	if panel {
		root = renderPanelLocation(g.panelTarget())
	}
	if certPath != "" && keyPath != "" {
		listen := "    listen 127.0.0.1:8443 ssl;\n"
		if httpFront {
			listen = "    listen 443 ssl;\n    listen [::]:443 ssl;\n"
		}
		return fmt.Sprintf(`server {
    listen 80;
    listen [::]:80;
    server_name %s;
    return 301 https://$host$request_uri;
}

server {
%s    http2 on;
    server_name %s;

    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    gzip off;

    access_log /var/log/nginx/speedtest.access.log;
    error_log /var/log/nginx/speedtest.error.log;

    location = %s/50mb.bin {
        alias %s;
        gzip off;
        add_header Cache-Control "no-store";
        add_header Access-Control-Allow-Origin "*";
    }

%s}
`, domain, listen, domain, certPath, keyPath, subpath, filePath, root)
	}
	return fmt.Sprintf(`server {
    listen 80;
    listen [::]:80;
    server_name %s;

    gzip off;

    access_log /var/log/nginx/speedtest.access.log;
    error_log /var/log/nginx/speedtest.error.log;

    location = %s/50mb.bin {
        alias %s;
        gzip off;
        add_header Cache-Control "no-store";
        add_header Access-Control-Allow-Origin "*";
    }

%s}
`, domain, subpath, filePath, root)
}

// WriteSpeedtestConfig writes the standalone speedtest config as a
// managed file and validates the nginx config. In stream mode it also
// adds the domain's stream route to 8443; in http mode there is no
// stream server, so nothing else is synced. The service layer
// normally goes through the unified managed-nginx sync instead, which
// folds the speedtest location into the aggregated domain server in
// http mode. Call Reload afterwards.
func (g *ConfigGenerator) WriteSpeedtestConfig(domain, subpath, filePath, certPath, keyPath string) error {
	httpFront := g.frontMode() == models.FrontModeHTTP
	content := g.RenderSpeedtestConfig(domain, subpath, filePath, certPath, keyPath, false, httpFront)
	if err := g.writeConfig(g.SpeedtestConfigPath(), content); err != nil {
		return err
	}
	if !httpFront {
		// Speedtest domain is an HTTP domain: add its stream route to 8443.
		if err := g.SyncStreamConfig(domain); err != nil {
			return err
		}
	}
	return g.TestConfig()
}

// RemoveSpeedtestConfig deletes the managed speedtest config file (if any)
// and validates the remaining nginx config. Call Reload afterwards.
func (g *ConfigGenerator) RemoveSpeedtestConfig() error {
	path := g.SpeedtestConfigPath()
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	if !g.isManagedFile(path) {
		return fmt.Errorf("file %s exists and is not managed by Xray Panel", path)
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if g.frontMode() != models.FrontModeHTTP {
		// Drop the speedtest domain's stream route as well.
		if err := g.SyncStreamConfig(); err != nil {
			return err
		}
	}
	return g.TestConfig()
}

// StreamConfigPath is the single managed stream file in stream_dir.
func (g *ConfigGenerator) StreamConfigPath() string {
	return filepath.Join(g.streamDir, StreamConfigFileName)
}

// StreamDir returns the configured stream_dir (may be empty).
func (g *ConfigGenerator) StreamDir() string {
	return strings.TrimSpace(g.streamDir)
}

// ValidateStreamDir checks the stream prerequisite before any config is
// written: stream_dir must be configured, exist (created when possible),
// be a directory, and be writable. Failing here, before the endpoint
// http config is written, keeps a half-applied state (8443 listener
// updated but no stream route) from looking like success.
func (g *ConfigGenerator) ValidateStreamDir() error {
	dir := strings.TrimSpace(g.streamDir)
	if dir == "" {
		return fmt.Errorf("nginx stream_dir 未配置：请在 apiserver 配置中设置 nginx.stream_dir（默认 /etc/nginx/stream.d），并在主 nginx.conf 顶层加入 stream { include /etc/nginx/stream.d/*.conf; }（或在桌面端「预览并修复 nginx.conf」）")
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("nginx stream_dir %s 不存在且无法创建（不可写）: %w", dir, err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("nginx stream_dir %s 不可访问: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("nginx stream_dir %s 不是目录", dir)
	}
	probe, err := os.CreateTemp(dir, ".xray-panel-write-test-*")
	if err != nil {
		return fmt.Errorf("nginx stream_dir %s 不可写: %w", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

// StreamDirProblem is the read-only stream_dir check used by
// precheck/plan assembly: it reports why the stream file could not
// be written without creating directories or probe files.
func (g *ConfigGenerator) StreamDirProblem() string {
	dir := strings.TrimSpace(g.streamDir)
	if dir == "" {
		return "nginx stream_dir 未配置：请在 apiserver 配置中设置 nginx.stream_dir（默认 /etc/nginx/stream.d），并在主 nginx.conf 顶层加入 stream { include /etc/nginx/stream.d/*.conf; }（或在桌面端「预览并修复 nginx.conf」）"
	}
	info, err := os.Stat(dir)
	if err != nil {
		// MkdirAll can create intermediate directories too; only
		// the nearest existing ancestor must be a writable dir.
		ancestor := filepath.Dir(dir)
		for {
			pinfo, perr := os.Stat(ancestor)
			if perr == nil {
				if !pinfo.IsDir() || pinfo.Mode().Perm()&0200 == 0 {
					return fmt.Sprintf("nginx stream_dir %s 不存在且父目录不可写，无法创建", dir)
				}
				return ""
			}
			parent := filepath.Dir(ancestor)
			if parent == ancestor {
				return fmt.Sprintf("nginx stream_dir %s 不存在且父目录不可写，无法创建", dir)
			}
			ancestor = parent
		}
	}
	if !info.IsDir() {
		return fmt.Sprintf("nginx stream_dir %s 不是目录", dir)
	}
	if info.Mode().Perm()&0200 == 0 {
		return fmt.Sprintf("nginx stream_dir %s 不可写", dir)
	}
	return ""
}

// StreamIncludeWarning reports whether nginx actually loads the
// managed stream file. Writing the file is not enough: without
// `stream { include <stream_dir>/*.conf; }` at the top level of the
// main nginx.conf, nginx never loads it and the SNI route silently
// does nothing.
//
// Detection parses the main config first (see stream_include.go):
// ready means no warning, missing/conflict warn and point at the
// desktop 「预览并修复 nginx.conf」 flow. Only when the main config
// cannot be read or parsed (unknown) does the `nginx -T` dump act as
// a supplement: if the running config demonstrably includes the
// stream file there is nothing to warn about, otherwise the warning
// stands. A failed detection also warns, never blocks the enable.
// Non-system config dirs (tests) skip the dump unless one was
// injected, so temp-dir tests never inspect the host nginx; a parsed
// main config in a temp dir is still honoured because it was
// explicitly injected.
func (g *ConfigGenerator) StreamIncludeWarning() string {
	if g.frontMode() == models.FrontModeHTTP {
		return ""
	}
	fixHint := "请在桌面端「预览并修复 nginx.conf」预览并修复，或手动在主 nginx.conf 顶层加入 stream { include " + strings.TrimSpace(g.streamDir) + "/*.conf; } 后 reload nginx"
	a := g.analyzeStreamInclude()
	switch a.status {
	case StreamIncludeReady:
		return ""
	case StreamIncludeMissing:
		return "未检测到 nginx 已 include stream 配置 " + g.StreamConfigPath() + "：文件已写入但 nginx 不会加载，SNI 路由不会生效；" + fixHint
	case StreamIncludeConflict:
		return "检测到 nginx 443 冲突，stream SNI 路由可能不生效：" + strings.Join(a.conflicts, "；") + "；" + fixHint
	}
	// Unknown: fall back to the nginx -T dump as a supplement.
	var out []byte
	var err error
	if g.nginxDump != nil {
		out, err = g.nginxDump()
	} else {
		if filepath.Clean(g.configDir) != "/etc/nginx/conf.d" {
			return ""
		}
		if _, lookErr := exec.LookPath("nginx"); lookErr != nil {
			return "无法检测 nginx 是否已 include stream 配置（未找到 nginx 命令；" + a.message + "）；" + fixHint
		}
		out, err = exec.Command("nginx", "-T").CombinedOutput()
	}
	if err != nil {
		return fmt.Sprintf("无法检测 nginx 是否已 include stream 配置（nginx -T 失败: %v；%s）；%s", err, a.message, fixHint)
	}
	dump := string(out)
	if strings.Contains(dump, StreamConfigFileName) || strings.Contains(dump, "$ssl_preread_server_name") {
		return ""
	}
	return "未检测到 nginx 已 include stream 配置 " + g.StreamConfigPath() + "：文件已写入但 nginx 不会加载，SNI 路由不会生效（" + a.message + "）；" + fixHint
}

// effectiveInboundDomain returns the domain an inbound is reached at:
// the generated ActualDomain (e.g. a random subdomain for a wildcard
// domain) wins over the Domain row itself.
func effectiveInboundDomain(inb models.Inbound) string {
	if d := strings.TrimSpace(inb.ActualDomain); d != "" {
		return d
	}
	if inb.Domain != nil {
		return strings.TrimSpace(inb.Domain.Domain)
	}
	return ""
}

// validStreamDomain rejects values that would break out of the nginx map
// (whitespace, delimiters, template or variable syntax). Wildcards are
// allowed only as a leading "*.".
func validStreamDomain(domain string) bool {
	if domain == "" || strings.ContainsAny(domain, " \t\r\n;{}$'\"\\<>") {
		return false
	}
	if !strings.Contains(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || label == "*" {
			continue
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// GenerateStreamConfig writes the single L4 SNI passthrough file for the
// given enabled inbounds and HTTP domains.
//
//   - Each inbound domain maps by SNI to its xray TCP loopback port
//     (127.0.0.1:<port>). Xray terminates TLS itself for that domain, so
//     there is no Nginx http server block for node domains anymore.
//     Inbounds without a usable TCP port are skipped with a warning.
//   - Each httpDomain (panel / subscription / API / speedtest) maps to the
//     internal http listener (127.0.0.1:8443), which terminates TLS for it.
//   - A domain that maps to two different upstreams is a hard error
//     (fail-closed): one SNI can only go to one place, so a subscription /
//     API domain must not share a node domain.
//
// Adding an inbound in the panel only regenerates this one file on Apply;
// nobody hand-edits nginx.conf per inbound.
func (g *ConfigGenerator) GenerateStreamConfig(inbounds []models.Inbound, httpDomains []string) error {
	if err := g.ValidateStreamDir(); err != nil {
		return err
	}
	body, _, err := g.RenderStreamConfig(inbounds, httpDomains)
	if err != nil {
		return err
	}
	filename := g.StreamConfigPath()
	if err := g.writeConfig(filename, body); err != nil {
		return err
	}
	if err := g.recordConfig("", "", filename, "stream"); err != nil {
		applogger.Warn("failed to record nginx stream config: %v", err)
	}
	return nil
}

// checkStreamFileTakeover refuses to regenerate over a stream file
// that exists, is non-empty, and is not panel-managed.
func (g *ConfigGenerator) checkStreamFileTakeover() error {
	path := g.StreamConfigPath()
	if data, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(data)) != "" && !g.isManagedFile(path) {
		return fmt.Errorf("文件 %s 已存在且不是面板受管文件，拒绝接管；手动 stream 配置请另建 stream.d 文件", path)
	}
	return nil
}

// RenderStreamConfig renders the stream file body (without the
// managed header) plus merge warnings, without writing anything, so
// callers can assemble and validate a whole file set before
// replacing live files.
func (g *ConfigGenerator) RenderStreamConfig(inbounds []models.Inbound, httpDomains []string) (string, []string, error) {
	if err := g.checkStreamFileTakeover(); err != nil {
		return "", nil, err
	}

	routes := make([]streamRouteData, 0, len(inbounds)+len(httpDomains))
	seen := make(map[string]string, len(routes))
	add := func(domain, upstream string) error {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			return nil
		}
		if !validStreamDomain(domain) {
			return fmt.Errorf("invalid SNI domain %q for stream map", domain)
		}
		key := strings.ToLower(domain)
		if prev, ok := seen[key]; ok {
			if prev != upstream {
				return fmt.Errorf("stream SNI conflict: domain %s maps to both %s and %s; use a separate domain for the HTTP endpoint", domain, prev, upstream)
			}
			return nil
		}
		seen[key] = upstream
		routes = append(routes, streamRouteData{Domain: domain, Upstream: upstream})
		return nil
	}

	for _, inb := range inbounds {
		if !inb.Enabled || inb.Domain == nil {
			continue
		}
		domain := effectiveInboundDomain(inb)
		if domain == "" {
			continue
		}
		if inb.Port <= 0 {
			applogger.Warn("skipping stream route for inbound %s (%s): no TCP port; set a TCP port", inb.Tag, domain)
			continue
		}
		if err := add(domain, fmt.Sprintf("127.0.0.1:%d", inb.Port)); err != nil {
			return "", nil, err
		}
	}
	for _, d := range httpDomains {
		if err := add(d, InternalHTTPAddr); err != nil {
			return "", nil, err
		}
	}

	sort.Slice(routes, func(i, j int) bool { return routes[i].Domain < routes[j].Domain })

	// Preserve manual map entries outside the managed marker block;
	// on a domain conflict the manual entry wins (see stream_manual.go).
	manualLines, routes := g.mergeManualStreamRoutes(routes)

	var buf bytes.Buffer
	if err := streamConfigTmpl.Execute(&buf, streamTmplData{Routes: routes, ManualLines: manualLines}); err != nil {
		return "", nil, fmt.Errorf("failed to execute stream template: %w", err)
	}
	return buf.String(), g.LastStreamWarnings(), nil
}

// RenderStreamManualOnlyConfig renders the stream file for http
// front mode: managed routes and the 443 stream server removed,
// manual map entries preserved (with a warning that nothing
// references them until switching back to stream).
func (g *ConfigGenerator) RenderStreamManualOnlyConfig() (string, []string, error) {
	if err := g.checkStreamFileTakeover(); err != nil {
		return "", nil, err
	}
	manualLines, _ := g.mergeManualStreamRoutes(nil)
	warnings := g.LastStreamWarnings()
	hasManual := false
	for _, line := range strings.Split(manualLines, "\n") {
		if streamMapEntryRe.MatchString(strings.TrimSpace(line)) {
			hasManual = true
		}
	}
	if hasManual {
		warnings = append(warnings, "stream map 手动条目已保留，但 http 前置模式下没有 stream server 引用它们，切回 stream 模式后恢复生效")
	}
	var buf bytes.Buffer
	if err := streamManualOnlyTmpl.Execute(&buf, streamTmplData{ManualLines: manualLines}); err != nil {
		return "", nil, fmt.Errorf("failed to execute stream manual-only template: %w", err)
	}
	return buf.String(), warnings, nil
}

// collectHTTPDomains returns the HTTP domains that must reach the internal
// http listener: subscription / API / speedtest from settings, standalone
// endpoint rows, and server_name values of existing managed conf.d files
// (the panel file written via CLI has no DB row). Domains already owned by
// a node inbound are excluded here; a genuine sub/API-vs-node collision is
// caught by GenerateStreamConfig when the caller passes them explicitly.
func (g *ConfigGenerator) collectHTTPDomains(exclude map[string]bool) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" || seen[strings.ToLower(d)] || exclude[strings.ToLower(d)] {
			return
		}
		seen[strings.ToLower(d)] = true
		out = append(out, d)
	}

	if g.db != nil {
		if models.GetSubNginxEnabled(g.db) {
			add(models.GetSubDomain(g.db))
		}
		if models.GetAPINginxEnabled(g.db) {
			add(models.GetAPIDomain(g.db))
		}
		if models.GetSettingValue(g.db, "speedtest_enabled", "false") == "true" {
			add(models.GetSettingValue(g.db, "speedtest_domain", ""))
		}
		var rows []models.NginxConfig
		if err := g.db.Where("config_type IN ?", []string{"subscription", "api", "endpoint"}).Find(&rows).Error; err == nil {
			for _, r := range rows {
				add(r.Domain)
			}
		}
	}

	if entries, err := os.ReadDir(g.configDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			p := filepath.Join(g.configDir, e.Name())
			if !g.isManagedFile(p) {
				continue
			}
			add(parseServerName(p))
		}
	}
	return out
}

// ScanManagedServerNames maps lower-cased server_name to file path
// for managed conf.d files, skipping skipFiles (paths the caller is
// about to delete or replace).
func (g *ConfigGenerator) ScanManagedServerNames(skipFiles map[string]bool) map[string]string {
	out := map[string]string{}
	for _, p := range g.ManagedConfDFiles() {
		if skipFiles[p] {
			continue
		}
		if name := parseServerName(p); name != "" {
			if _, exists := out[strings.ToLower(name)]; !exists {
				out[strings.ToLower(name)] = p
			}
		}
	}
	return out
}

// parseServerName returns the first server_name in an nginx file, or "".
func parseServerName(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "server_name ") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "server_name "))
		if len(fields) == 0 {
			return ""
		}
		return strings.TrimSuffix(fields[0], ";")
	}
	return ""
}

// SyncStreamConfig regenerates the stream file from DB state: enabled
// inbounds plus all HTTP domains, plus any extra HTTP domains passed in
// (e.g. the panel domain from the CLI, which has no DB row).
func (g *ConfigGenerator) SyncStreamConfig(extraHTTPDomains ...string) error {
	var inbounds []models.Inbound
	if g.db != nil {
		if err := g.db.Preload("Domain").Where("enabled = ?", true).Order("id ASC").Find(&inbounds).Error; err != nil {
			return err
		}
	}
	exclude := make(map[string]bool)
	for _, inb := range inbounds {
		if d := effectiveInboundDomain(inb); d != "" {
			exclude[strings.ToLower(d)] = true
		}
	}
	httpDomains := g.collectHTTPDomains(exclude)
	httpDomains = append(httpDomains, extraHTTPDomains...)
	return g.GenerateStreamConfig(inbounds, httpDomains)
}

// RemoveLegacyInboundHTTPConfigs deletes the old per-domain http 443 files
// for node inbounds (written by the pre-stream generator). Domains in
// keepDomains (standalone HTTP endpoints) are left alone: SyncEndpointProxies
// overwrites them with the internal 8443 version. Call after the stream
// file is written, before nginx -t: a leftover http server on 443 would
// conflict with the stream listener on the same port.
func (g *ConfigGenerator) RemoveLegacyInboundHTTPConfigs(inbounds []models.Inbound, keepDomains []string) error {
	keep := make(map[string]bool, len(keepDomains))
	for _, d := range keepDomains {
		keep[strings.ToLower(strings.TrimSpace(d))] = true
	}
	for _, inb := range inbounds {
		domain := effectiveInboundDomain(inb)
		if domain == "" || keep[strings.ToLower(domain)] {
			continue
		}
		filename := filepath.Join(g.configDir, fmt.Sprintf("%s.conf", domain))
		if _, err := os.Stat(filename); err != nil {
			continue
		}
		if !g.isManagedFile(filename) {
			continue
		}
		if err := os.Remove(filename); err != nil {
			return err
		}
		if g.db != nil {
			_ = g.db.Where("inbound_id = ? AND config_path = ?", inb.ID, filename).Delete(&models.NginxConfig{}).Error
		}
	}
	return nil
}

// EndpointProxySpec describes standalone HTTPS Nginx reverse proxy routing for a domain.
type EndpointProxySpec struct {
	Domain    string
	CertPath  string
	KeyPath   string
	SubPath   string
	ExposeAPI bool
	// Panel folds the panel fallback location into this server
	// instead of the default 404 (mode conversion / shared domain).
	Panel bool
	// SpeedtestSubPath/SpeedtestFilePath fold the exact speedtest
	// file location in when both are set.
	SpeedtestSubPath  string
	SpeedtestFilePath string
}

// RenderEndpointConfig renders one standalone endpoint (subscription
// and/or API, internal 8443) server file body without the managed
// header, without writing anything.
func (g *ConfigGenerator) RenderEndpointConfig(spec EndpointProxySpec) (string, error) {
	subPath := ""
	if spec.SubPath != "" {
		subPath = models.NormalizeSubPath(spec.SubPath)
	}
	data := subTmplData{
		Domain:            spec.Domain,
		CertPath:          spec.CertPath,
		KeyPath:           spec.KeyPath,
		SubPath:           subPath,
		ExposeAPI:         spec.ExposeAPI,
		Panel:             spec.Panel,
		PanelTarget:       g.panelTarget(),
		SpeedtestSubPath:  spec.SpeedtestSubPath,
		SpeedtestFilePath: spec.SpeedtestFilePath,
	}
	var buf bytes.Buffer
	if err := subConfigTmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("failed to execute endpoint nginx template for %s: %w", spec.Domain, err)
	}
	return buf.String(), nil
}

// SyncEndpointProxies writes standalone endpoint proxy configs (API and/or subscription) for desired domains
// and cleans up any previously managed endpoint configs that are no longer desired (or now shared by an inbound).
func (g *ConfigGenerator) SyncEndpointProxies(desired map[string]EndpointProxySpec) (map[string]string, error) {
	if g.db != nil {
		var existing []models.NginxConfig
		if err := g.db.Where("config_type IN ?", []string{"subscription", "api", "endpoint"}).Find(&existing).Error; err == nil {
			for _, cfg := range existing {
				keep := false
				for dom := range desired {
					if strings.EqualFold(cfg.Domain, dom) {
						keep = true
						break
					}
				}
				if !keep {
					if cfg.IsManaged && g.isManagedFile(cfg.ConfigPath) {
						_ = os.Remove(cfg.ConfigPath)
					}
					_ = g.db.Delete(&cfg).Error
				}
			}
		}
	}

	written := make(map[string]string, len(desired))
	for _, spec := range desired {
		filename := filepath.Join(g.configDir, fmt.Sprintf("%s.conf", spec.Domain))
		if spec.SpeedtestFilePath == "" && g.db != nil && models.GetSettingValue(g.db, "speedtest_enabled", "false") == "true" {
			speedDom := strings.TrimSpace(models.GetSettingValue(g.db, "speedtest_domain", ""))
			if speedDom != "" && strings.EqualFold(spec.Domain, speedDom) {
				sub := models.GetSettingValue(g.db, "speedtest_subpath", "/speedtest")
				if !strings.HasPrefix(sub, "/") {
					sub = "/" + sub
				}
				spec.SpeedtestSubPath = strings.TrimRight(sub, "/")
				spec.SpeedtestFilePath = filepath.Join(g.SpeedtestFileDir(), "50mb.bin")
			}
		}
		body, err := g.RenderEndpointConfig(spec)
		if err != nil {
			return nil, err
		}
		if err := g.writeConfig(filename, body); err != nil {
			return nil, err
		}
		if err := g.recordConfig("", spec.Domain, filename, "endpoint"); err != nil {
			applogger.Warn("failed to record endpoint nginx config for %s: %v", spec.Domain, err)
		}
		written[strings.ToLower(spec.Domain)] = filename
	}
	return written, nil
}

// GenerateSubscriptionConfig generates a standalone subscription-only Nginx HTTPS server config
// for domain if no active inbound config already owns that domain, cleaning up stale subscription files.
func (g *ConfigGenerator) GenerateSubscriptionConfig(domain, subPath, certPath, keyPath string, sharedWithInbound bool) (string, error) {
	if err := g.CleanupSubscriptionConfigsExcept(domain, sharedWithInbound); err != nil {
		applogger.Warn("cleanup stale subscription nginx configs failed: %v", err)
	}

	filename := filepath.Join(g.configDir, fmt.Sprintf("%s.conf", domain))
	if sharedWithInbound {
		return filename, nil
	}

	written, err := g.SyncEndpointProxies(map[string]EndpointProxySpec{
		strings.ToLower(domain): {
			Domain:   domain,
			CertPath: certPath,
			KeyPath:  keyPath,
			SubPath:  subPath,
		},
	})
	if err != nil {
		return "", err
	}
	return written[strings.ToLower(domain)], nil
}

// CleanupSubscriptionConfigsExcept removes managed standalone endpoint/subscription Nginx configs.
func (g *ConfigGenerator) CleanupSubscriptionConfigsExcept(keepDomain string, removeAllForKeep bool) error {
	if g.db == nil {
		return nil
	}
	var configs []models.NginxConfig
	if err := g.db.Where("config_type IN ?", []string{"subscription", "api", "endpoint"}).Find(&configs).Error; err != nil {
		return err
	}
	for _, cfg := range configs {
		if keepDomain != "" && !removeAllForKeep && strings.EqualFold(cfg.Domain, keepDomain) {
			continue
		}
		if !removeAllForKeep || !strings.EqualFold(cfg.Domain, keepDomain) {
			if cfg.IsManaged && g.isManagedFile(cfg.ConfigPath) {
				_ = os.Remove(cfg.ConfigPath)
			}
		}
		_ = g.db.Delete(&cfg).Error
	}
	return nil
}

// CleanupSubscriptionConfigs removes all managed standalone endpoint Nginx configs.
func (g *ConfigGenerator) CleanupSubscriptionConfigs() error {
	return g.CleanupSubscriptionConfigsExcept("", false)
}

// TestConfig validates nginx syntax when running against system Nginx config or an explicit test command.
// When using a non-system temp directory (or reload/test mocked to "true"/"none"), host /etc/nginx/nginx.conf is skipped.
func (g *ConfigGenerator) TestConfig() error {
	testCmd := strings.TrimSpace(g.testCmd)
	if testCmd == "" || testCmd == "true" || testCmd == "none" {
		return nil
	}
	if testCmd == "nginx -t" {
		// Never run system `nginx -t` (which touches /etc/nginx/nginx.conf and /run/nginx.pid)
		// during tests using temporary directories or mocked reload commands.
		if strings.TrimSpace(g.reloadCmd) == "true" || filepath.Clean(g.configDir) != "/etc/nginx/conf.d" {
			return nil
		}
		if _, err := exec.LookPath("nginx"); err != nil {
			return nil
		}
	}
	parts := strings.Fields(testCmd)
	if len(parts) == 0 {
		return nil
	}
	out, err := exec.Command(parts[0], parts[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}
