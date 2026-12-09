package proton

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/proxy"

	"xray-panel-server/internal/utils"
)

const (
	ConfigFileName  = "wireproxy.conf"
	SessionFileName = "session.json"
	ServersFileName = "servers.json"
	PIDFileName     = "wireproxy.pid"
	// WireproxyLogFileName is where wireproxy stdout/stderr go on every
	// start (truncated). A failed start leaves its real error here
	// instead of discarding it to /dev/null.
	WireproxyLogFileName = "wireproxy.log"
)

// DefaultWireproxyStartTimeout bounds how long Start waits for the SOCKS
// listener to come up before declaring the start failed.
const DefaultWireproxyStartTimeout = 5 * time.Second

// ErrNotLoggedIn is returned by the read-only list endpoints
// (GetCountries/GetServers) when no Proton session exists, so merely
// opening the page or refreshing the lists never triggers an implicit
// guest login. Login only happens on explicit user actions: guest login,
// session import, or Connect (which goes through SelectServer).
var ErrNotLoggedIn = errors.New("未登录：请先在 Proton 出口页点「访客登录」")

// Pinned wireproxy release. Upstream publishes checksums.txt, and the
// hashes below were verified against it (2026-12-03); they are pinned in
// code anyway so a swapped release asset is refused even if the checksums
// file itself were replaced. Bump the version together with the hashes.
const wireproxyVersion = "v1.0.9"

const maxWireproxyArchiveBytes = 16 << 20 // 16 MiB safety limit

var wireproxySHA256ByArch = map[string]string{
	"amd64": "beea2016a34e24762d539d7ff727188ab6709e58072d7a69085c5d4f0ae665dc",
	"arm64": "5fdf917567e690369aadfc3422397633848f758f726de2132de187e3d4fe0213",
}

// ManagerConfig holds configurations for proton manager.
type ManagerConfig struct {
	DataDir    string
	BinaryPath string
	SocksHost  string
	SocksPort  int
	RepoURL    string
	// StartTimeout bounds how long Start waits for the SOCKS listener
	// after spawning wireproxy. Zero means DefaultWireproxyStartTimeout.
	StartTimeout time.Duration
	// IPCheckURL is the endpoint GetRealIP queries through the SOCKS
	// proxy to learn the exit IP. Empty means DefaultIPCheckURL.
	IPCheckURL string
	// HealthCheckURL is the endpoint checkHealthAndFailover probes
	// through the SOCKS proxy. Empty means DefaultHealthCheckURL.
	HealthCheckURL string
}

// DefaultIPCheckURL is the exit-IP lookup used when no override is
// configured. DefaultHealthCheckURL is the connectivity probe used by
// the watchdog. Both are overridable via ManagerConfig (and via the
// pvpn.ip_check_url / pvpn.health_check_url config keys) so a blocked
// or rate-limited default does not make the status page misreport.
const (
	DefaultIPCheckURL     = "https://ipinfo.io/json"
	DefaultHealthCheckURL = "http://connectivitycheck.gstatic.com/generate_204"
)

// Manager coordinates Proton VPN guest credentials, server lists, and WireProxy runtime.
type Manager struct {
	cfg        ManagerConfig
	client     *Client
	httpClient *http.Client
	mu         sync.RWMutex
	cmd        *exec.Cmd
	// exitCh is closed by the Start goroutine when cmd exits, so Stop
	// can wait for the real exit instead of racing a second Wait on
	// the same child.
	exitCh     chan struct{}
	activeSrv  *Server
	activeCC   string
	cachedSrvs []Server
	lastFetch  time.Time
	cachedIP   string
	cachedIPAt time.Time

	watchdogCancel context.CancelFunc
	failCount      int

	pendingAnonToken string
	pendingAnonUID   string
	pendingChallenge *CaptchaChallenge
}

// NewManager creates a new Proton Manager.
func NewManager(cfg ManagerConfig, client *Client) *Manager {
	if cfg.DataDir == "" {
		cfg.DataDir = "/opt/xray-panel/proton"
	}
	if cfg.SocksHost == "" {
		cfg.SocksHost = "127.0.0.1"
	}
	if cfg.SocksPort <= 0 {
		cfg.SocksPort = 1080
	}
	if cfg.StartTimeout <= 0 {
		cfg.StartTimeout = DefaultWireproxyStartTimeout
	}
	if strings.TrimSpace(cfg.IPCheckURL) == "" {
		cfg.IPCheckURL = DefaultIPCheckURL
	}
	if strings.TrimSpace(cfg.HealthCheckURL) == "" {
		cfg.HealthCheckURL = DefaultHealthCheckURL
	}
	if client == nil {
		client = NewClient("", 30*time.Second)
	}
	_ = os.MkdirAll(cfg.DataDir, 0755)

	m := &Manager{
		cfg:        cfg,
		client:     client,
		httpClient: &http.Client{Timeout: 90 * time.Second},
	}
	// Try loading cached servers and session
	m.loadCachedServers()
	return m
}

func (m *Manager) GetDataDir() string {
	return m.cfg.DataDir
}

func (m *Manager) GetSocksPort() int {
	return m.cfg.SocksPort
}

func (m *Manager) GetSocksHost() string {
	return m.cfg.SocksHost
}

func (m *Manager) GetSessionPath() string {
	return filepath.Join(m.cfg.DataDir, SessionFileName)
}

// SetHTTPClient overrides the HTTP client used for downloads (tests).
func (m *Manager) SetHTTPClient(hc *http.Client) {
	if hc != nil {
		m.httpClient = hc
	}
}

func (m *Manager) HasValidSession() bool {
	sess, err := m.LoadSession()
	return err == nil && sess != nil && sess.AccessToken != ""
}

// SetSocksPort dynamically updates the SOCKS5 listen port.
// If wireproxy is currently running, it re-renders the configuration and restarts wireproxy.
// The new port is only kept when the restart succeeds: on failure the
// previous port is restored and wireproxy is restarted on it (best
// effort), so the manager never claims a port it is not listening on.
func (m *Manager) SetSocksPort(ctx context.Context, port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("invalid port: %d (must be between 1 and 65535)", port)
	}

	m.mu.Lock()
	oldPort := m.cfg.SocksPort
	m.cfg.SocksPort = port
	activeSrv := m.activeSrv
	m.mu.Unlock()

	if m.IsRunning() && activeSrv != nil {
		if err := m.Start(ctx, activeSrv); err != nil {
			m.mu.Lock()
			m.cfg.SocksPort = oldPort
			m.mu.Unlock()
			// Best effort: bring the previous instance back so a bad
			// port change does not leave the tunnel down. The original
			// error is still the one reported.
			_ = m.Start(ctx, activeSrv)
			return err
		}
	}
	return nil
}

// LocateWireproxy finds the wireproxy executable.
func (m *Manager) LocateWireproxy() (string, error) {
	var candidates []string
	if m.cfg.BinaryPath != "" {
		candidates = append(candidates, m.cfg.BinaryPath)
	}
	candidates = append(candidates,
		filepath.Join(m.cfg.DataDir, "wireproxy"),
		"/usr/local/bin/wireproxy",
		"/usr/bin/wireproxy",
	)
	if p, err := exec.LookPath("wireproxy"); err == nil {
		candidates = append(candidates, p)
	}

	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("wireproxy binary not found")
}

// EnsureWireproxy checks if wireproxy exists; if not, downloads and installs it.
func (m *Manager) EnsureWireproxy(ctx context.Context) (string, error) {
	if p, err := m.LocateWireproxy(); err == nil {
		return p, nil
	}

	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return "", fmt.Errorf("unsupported architecture for wireproxy: %s", arch)
	}
	expectedSHA256 := wireproxySHA256ByArch[arch]
	if expectedSHA256 == "" {
		return "", fmt.Errorf("no pinned SHA-256 for wireproxy %s, refusing to install", arch)
	}

	fileName := fmt.Sprintf("wireproxy_linux_%s.tar.gz", arch)
	url := fmt.Sprintf("https://github.com/pufferffish/wireproxy/releases/download/%s/%s", wireproxyVersion, fileName)

	destPath := filepath.Join(m.cfg.DataDir, "wireproxy")
	targetBin := "/usr/local/bin/wireproxy"

	// Download to a verified temp file first: the archive is hashed while
	// streaming, size-capped, and the digest checked before anything is
	// extracted. A tampered or swapped release is refused here.
	archivePath, err := utils.DownloadVerified(ctx, m.httpClient, url, expectedSHA256, maxWireproxyArchiveBytes, m.cfg.DataDir, "wireproxy-*.tar.gz")
	if err != nil {
		return "", err
	}
	defer os.Remove(archivePath)

	archiveFile, err := os.Open(archivePath)
	if err != nil {
		return "", fmt.Errorf("open verified wireproxy archive failed: %w", err)
	}
	defer archiveFile.Close()

	gzr, err := gzip.NewReader(archiveFile)
	if err != nil {
		return "", fmt.Errorf("open gzip stream failed: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	var found bool
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read tar archive failed: %w", err)
		}
		if filepath.Base(header.Name) == "wireproxy" {
			outFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
			if err != nil {
				return "", fmt.Errorf("create wireproxy binary file failed: %w", err)
			}
			if _, err := io.Copy(outFile, tr); err != nil {
				outFile.Close()
				return "", fmt.Errorf("extract wireproxy failed: %w", err)
			}
			outFile.Close()
			found = true
			break
		}
	}

	if !found {
		return "", fmt.Errorf("wireproxy binary not found inside archive")
	}

	_ = os.Chmod(destPath, 0755)
	// Try copying to /usr/local/bin if writable
	if data, err := os.ReadFile(destPath); err == nil {
		if err := os.WriteFile(targetBin, data, 0755); err == nil {
			return targetBin, nil
		}
	}

	return destPath, nil
}

// LoadSession reads session.json from DataDir.
func (m *Manager) LoadSession() (*Session, error) {
	path := filepath.Join(m.cfg.DataDir, SessionFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("corrupted session file removed: %w", err)
	}
	if sess.AccessToken == "" {
		_ = os.Remove(path)
		return nil, fmt.Errorf("empty access token in session")
	}
	return &sess, nil
}

// SaveSession writes session.json atomically.
func (m *Manager) SaveSession(sess *Session) error {
	path := filepath.Join(m.cfg.DataDir, SessionFileName)
	tmpPath := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// EnsureValidSession loads a valid session or performs guest login and issues a cert.
func (m *Manager) EnsureValidSession(ctx context.Context) (*Session, error) {
	sess, err := m.LoadSession()
	now := time.Now().Unix()

	if err != nil || sess == nil {
		// Perform fresh guest login
		newSess, err := m.client.LoginGuest(ctx)
		if err != nil {
			return nil, fmt.Errorf("guest login failed: %w", err)
		}
		if err := m.client.RegisterCertificate(ctx, newSess); err != nil {
			return nil, fmt.Errorf("register certificate failed: %w", err)
		}
		if err := m.SaveSession(newSess); err != nil {
			return nil, fmt.Errorf("save session failed: %w", err)
		}
		return newSess, nil
	}

	// Check if certificate is missing or expiring in < 2 hours (Proton v4 certs are 24 hours)
	needsRenew := sess.WGPrivateKey == "" || sess.CertExpiresAt == 0 || (sess.CertExpiresAt-now) < 7200
	if needsRenew {
		if err := m.client.RegisterCertificate(ctx, sess); err != nil {
			// Renewal failed (e.g. AccessToken expired). Try refreshing token if RefreshToken is present
			renewed := false
			if sess.RefreshToken != "" {
				if rErr := m.client.RefreshSession(ctx, sess); rErr == nil {
					_ = m.SaveSession(sess)
					if cErr := m.client.RegisterCertificate(ctx, sess); cErr == nil {
						renewed = true
					}
				}
			}
			if !renewed {
				// Retry full guest login as fallback if not an imported session
				if sess.AuthMode == "guest" {
					newSess, loginErr := m.client.LoginGuest(ctx)
					if loginErr != nil {
						return nil, fmt.Errorf("certificate renew & re-login failed: %w (login: %v)", err, loginErr)
					}
					if err := m.client.RegisterCertificate(ctx, newSess); err != nil {
						return nil, fmt.Errorf("register certificate on fresh session failed: %w", err)
					}
					if err := m.SaveSession(newSess); err != nil {
						return nil, fmt.Errorf("save fresh session failed: %w", err)
					}
					return newSess, nil
				}
				return nil, fmt.Errorf("certificate renew failed: %w", err)
			}
		}
		_ = m.SaveSession(sess)
	}

	return sess, nil
}

// ForceLoginGuest performs an explicit fresh guest login or resumes with a solved captcha token.
func (m *Manager) ForceLoginGuest(ctx context.Context, captchaToken string) (*Session, *CaptchaChallenge, error) {
	return m.forceLoginGuest(ctx, m.client, captchaToken)
}

// ForceLoginGuestWithProxy performs guest login via a specified API proxy URL (e.g. Deno proxy) to bypass datacenter IP CAPTCHA.
//
// The proxy applies only to this login: it runs on a request-scoped
// client derived from the shared one, so concurrent logins or other API
// calls are never redirected and the shared client's base URL is never
// mutated (the old SetBaseURL + defer-restore pattern raced with any
// concurrent request).
func (m *Manager) ForceLoginGuestWithProxy(ctx context.Context, proxyURL, captchaToken string) (*Session, *CaptchaChallenge, error) {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return m.ForceLoginGuest(ctx, captchaToken)
	}
	return m.forceLoginGuest(ctx, m.client.WithBaseURL(proxyURL), captchaToken)
}

// forceLoginGuest is ForceLoginGuest run against an explicit client so a
// per-request proxy URL can be used without touching m.client.
func (m *Manager) forceLoginGuest(ctx context.Context, client *Client, captchaToken string) (*Session, *CaptchaChallenge, error) {
	m.mu.Lock()
	anonToken := m.pendingAnonToken
	anonUID := m.pendingAnonUID
	m.mu.Unlock()

	newSess, challenge, err := client.LoginGuestWithCaptcha(ctx, anonToken, anonUID, captchaToken)
	if err != nil {
		return nil, nil, fmt.Errorf("guest login failed: %w", err)
	}
	if challenge != nil {
		m.mu.Lock()
		m.pendingAnonToken = challenge.AnonToken
		m.pendingAnonUID = challenge.AnonUID
		m.pendingChallenge = challenge
		m.mu.Unlock()
		return nil, challenge, nil
	}

	m.mu.Lock()
	m.pendingAnonToken = ""
	m.pendingAnonUID = ""
	m.pendingChallenge = nil
	m.mu.Unlock()

	if err := client.RegisterCertificate(ctx, newSess); err != nil {
		return nil, nil, fmt.Errorf("register certificate failed: %w", err)
	}
	if err := m.SaveSession(newSess); err != nil {
		return nil, nil, fmt.Errorf("save session failed: %w", err)
	}

	// Refresh server list (best-effort) with the same request-scoped
	// client. The session was just created, so no EnsureValidSession
	// re-login is needed here; going through RefreshServers would route
	// this fetch via the shared client instead of the login proxy.
	if srvs, err := client.FetchServers(ctx, newSess); err == nil {
		_ = m.saveCachedServers(srvs)
	}

	// Hot-reload wireproxy if running
	if m.IsRunning() {
		m.mu.RLock()
		activeSrv := m.activeSrv
		m.mu.RUnlock()
		if activeSrv != nil {
			_ = m.Start(ctx, activeSrv)
		}
	}

	return newSess, nil, nil
}

func (m *Manager) GetClientBaseURL() string {
	if m.client != nil {
		return m.client.GetBaseURL()
	}
	return ProtonAPIBaseURL
}

func (m *Manager) SetClientBaseURL(u string) {
	if m.client != nil {
		m.client.SetBaseURL(u)
	}
}

// ImportSession writes a pre-configured or externally obtained session to disk and activates it.
func (m *Manager) ImportSession(ctx context.Context, sess *Session) error {
	if sess == nil || sess.AccessToken == "" {
		return fmt.Errorf("access token is required")
	}
	if sess.UID == "" {
		sess.UID = sess.AccessToken
	}
	if sess.AuthMode == "" {
		sess.AuthMode = "imported"
	}

	now := time.Now().Unix()
	if sess.WGPrivateKey == "" || sess.CertExpiresAt == 0 || (sess.CertExpiresAt-now) < 60 {
		if err := m.client.RegisterCertificate(ctx, sess); err != nil {
			// If 401 or expired, attempt token refresh if RefreshToken is provided
			if sess.RefreshToken != "" {
				if rErr := m.client.RefreshSession(ctx, sess); rErr == nil {
					err = m.client.RegisterCertificate(ctx, sess)
				}
			}
			if err != nil {
				return fmt.Errorf("使用凭据向 Proton 签发 WireGuard 证书失败: %w", err)
			}
		}
	}

	if err := m.SaveSession(sess); err != nil {
		return fmt.Errorf("save imported session failed: %w", err)
	}

	_, _ = m.RefreshServers(ctx)

	if m.IsRunning() {
		m.mu.RLock()
		activeSrv := m.activeSrv
		m.mu.RUnlock()
		if activeSrv != nil {
			_ = m.Start(ctx, activeSrv)
		}
	}

	return nil
}

func (m *Manager) loadCachedServers() []Server {
	m.mu.RLock()
	if len(m.cachedSrvs) > 0 {
		srvs := m.cachedSrvs
		m.mu.RUnlock()
		return srvs
	}
	m.mu.RUnlock()

	path := filepath.Join(m.cfg.DataDir, ServersFileName)
	data, err := os.ReadFile(path)
	if err == nil {
		var srvs []Server
		if json.Unmarshal(data, &srvs) == nil && len(srvs) > 0 {
			m.mu.Lock()
			m.cachedSrvs = srvs
			m.mu.Unlock()
			return srvs
		}
	}
	return nil
}

func (m *Manager) saveCachedServers(srvs []Server) error {
	m.mu.Lock()
	m.cachedSrvs = srvs
	m.lastFetch = time.Now()
	m.mu.Unlock()

	path := filepath.Join(m.cfg.DataDir, ServersFileName)
	tmpPath := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	data, err := json.Marshal(srvs)
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// refreshServersIfLoggedIn refreshes the server list, but only when a
// session already exists. Without a session it fails fast with
// ErrNotLoggedIn instead of performing an implicit guest login via
// EnsureValidSession. Used by the read-only list endpoints; explicit
// actions (Connect via SelectServer, ImportSession) call RefreshServers
// directly because the user has already opted in.
func (m *Manager) refreshServersIfLoggedIn(ctx context.Context) ([]Server, error) {
	if !m.HasValidSession() {
		return nil, ErrNotLoggedIn
	}
	return m.RefreshServers(ctx)
}

// RefreshServers updates the server cache via Proton API.
func (m *Manager) RefreshServers(ctx context.Context) ([]Server, error) {
	sess, err := m.EnsureValidSession(ctx)
	if err != nil {
		return nil, err
	}

	srvs, err := m.client.FetchServers(ctx, sess)
	if err != nil {
		if strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "expired") {
			// Session expired, attempt refresh using RefreshToken
			if sess.RefreshToken != "" {
				if rErr := m.client.RefreshSession(ctx, sess); rErr == nil {
					_ = m.SaveSession(sess)
					srvs, err = m.client.FetchServers(ctx, sess)
				}
			} else if sess.AuthMode == "guest" {
				newSess, err2 := m.client.LoginGuest(ctx)
				if err2 == nil {
					_ = m.client.RegisterCertificate(ctx, newSess)
					_ = m.SaveSession(newSess)
					srvs, err = m.client.FetchServers(ctx, newSess)
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}

	_ = m.saveCachedServers(srvs)
	return srvs, nil
}

// SelectServer picks the best matching server for given country/name.
func (m *Manager) SelectServer(ctx context.Context, country, serverName string) (*Server, error) {
	srvs := m.loadCachedServers()
	if len(srvs) == 0 || time.Since(m.lastFetch) > 6*time.Hour {
		var err error
		srvs, err = m.RefreshServers(ctx)
		if err != nil && len(srvs) == 0 {
			return nil, fmt.Errorf("unable to load servers: %w", err)
		}
	}

	// 1. Direct server name match
	if serverName != "" {
		for _, s := range srvs {
			if strings.EqualFold(s.Name, serverName) || strings.EqualFold(s.ID, serverName) {
				return &s, nil
			}
		}
	}

	// 2. Filter by country and tier 0
	targetCC := strings.ToUpper(strings.TrimSpace(country))
	if targetCC == "" {
		targetCC = "US"
	}

	var candidates []Server
	for _, s := range srvs {
		if s.Tier == 0 && strings.EqualFold(s.Country, targetCC) {
			candidates = append(candidates, s)
		}
	}

	if len(candidates) == 0 {
		// No silent cross-country fallback: connecting to a different
		// country than requested (e.g. asking for JP and landing on US)
		// must be an explicit error, not a successful Connect to the
		// wrong exit. Report which countries do have Tier 0 servers so
		// the caller can pick another one.
		var totalTier0 int
		seen := make(map[string]struct{})
		var otherCCs []string
		for _, s := range srvs {
			if s.Tier != 0 {
				continue
			}
			totalTier0++
			cc := strings.ToUpper(strings.TrimSpace(s.Country))
			if cc == "" || cc == targetCC {
				continue
			}
			if _, ok := seen[cc]; !ok {
				seen[cc] = struct{}{}
				otherCCs = append(otherCCs, cc)
			}
		}
		if totalTier0 == 0 {
			return nil, fmt.Errorf("no available Tier 0 Proton servers found")
		}
		sort.Strings(otherCCs)
		if len(otherCCs) > 5 {
			otherCCs = otherCCs[:5]
		}
		return nil, fmt.Errorf("no Tier 0 Proton servers available in %s (%d Tier 0 servers in other countries: %s)", targetCC, totalTier0, strings.Join(otherCCs, ", "))
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Load < candidates[j].Load
	})

	return &candidates[0], nil
}

// Proton assigns every account the same shared tunnel address
// (10.2.0.2/32, DNS 10.2.0.1) by design, confirmed by Proton support;
// it is a convention, not something the certificate carries. Start
// still cross-checks the certificate once: if it ever embeds a tunnel
// IP (IP SAN) that differs, the config would silently blackhole
// traffic, so that is a hard error instead.
const (
	defaultWGAddress = "10.2.0.2/32"
	defaultWGDNS     = "10.2.0.1"
)

// RenderWireproxyConf creates wireproxy INI configuration string.
func RenderWireproxyConf(privateKey string, server *Server, listenHost string, listenPort int) string {
	return renderWireproxyConfWithNet(privateKey, server, listenHost, listenPort, defaultWGAddress, defaultWGDNS)
}

// renderWireproxyConfWithNet is RenderWireproxyConf with an explicit
// tunnel address/DNS, used when the certificate pins a different one.
func renderWireproxyConfWithNet(privateKey string, server *Server, listenHost string, listenPort int, wgAddress, wgDNS string) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s

[Peer]
PublicKey = %s
Endpoint = %s:%d
PersistentKeepalive = 25

[Socks5]
BindAddress = %s:%d
`,
		strings.TrimSpace(privateKey),
		strings.TrimSpace(wgAddress),
		strings.TrimSpace(wgDNS),
		strings.TrimSpace(server.X25519PublicKey),
		strings.TrimSpace(server.EntryIP),
		server.EndpointPort,
		strings.TrimSpace(listenHost),
		listenPort,
	)
}

// wireguardAddressFromCert extracts the tunnel IP a Proton WireGuard
// certificate assigns, if it carries one as an IP SAN. It returns ""
// when the certificate has no IP SAN, is not PEM/X.509, or has no IPv4
// SAN — the normal case for current Proton certificates, where the
// shared 10.2.0.2/32 convention applies instead.
func wireguardAddressFromCert(pemCert string) string {
	block, _ := pem.Decode([]byte(pemCert))
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	for _, ip := range cert.IPAddresses {
		if ip.To4() != nil {
			return ip.String() + "/32"
		}
	}
	return ""
}

// IsRunning checks whether the wireproxy process is active.
func (m *Manager) IsRunning() bool {
	m.mu.RLock()
	cmd := m.cmd
	m.mu.RUnlock()

	if cmd != nil && cmd.Process != nil {
		if err := cmd.Process.Signal(syscall.Signal(0)); err == nil {
			return true
		}
	}

	// Fallback to checking PID file. A stale pid file must not make a
	// recycled PID look like a running wireproxy, so the PID is only
	// trusted when it actually belongs to a wireproxy process.
	pidPath := filepath.Join(m.cfg.DataDir, PIDFileName)
	data, err := os.ReadFile(pidPath)
	if err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 && m.isWireproxyProcess(pid) {
			if proc, err := os.FindProcess(pid); err == nil {
				if err := proc.Signal(syscall.Signal(0)); err == nil {
					return true
				}
			}
		}
	}

	return false
}

// Start launches wireproxy with the target server and verifies it is
// actually serving: after spawning, it polls the SOCKS listen address
// until a TCP connect succeeds (or StartTimeout elapses) and fails with
// the real cause otherwise. wireproxy stdout/stderr are captured to
// wireproxy.log in DataDir so a failed start leaves its own error
// message behind instead of being discarded.
func (m *Manager) Start(ctx context.Context, server *Server) error {
	binPath, err := m.EnsureWireproxy(ctx)
	if err != nil {
		return fmt.Errorf("ensure wireproxy binary failed: %w", err)
	}

	sess, err := m.EnsureValidSession(ctx)
	if err != nil {
		return fmt.Errorf("ensure valid session failed: %w", err)
	}

	// Cross-check the tunnel address once: if the certificate pins a
	// tunnel IP different from Proton's shared 10.2.0.2/32, starting
	// with the hardcoded address would silently blackhole traffic.
	if certAddr := wireguardAddressFromCert(sess.WGCertificate); certAddr != "" && certAddr != defaultWGAddress {
		return fmt.Errorf("proton certificate assigns tunnel address %s, which differs from the configured %s; refusing to start with a mismatched address", certAddr, defaultWGAddress)
	}

	// Stop existing process if running
	_ = m.Stop()

	confContent := RenderWireproxyConf(sess.WGPrivateKey, server, m.cfg.SocksHost, m.cfg.SocksPort)
	confPath := filepath.Join(m.cfg.DataDir, ConfigFileName)
	if err := os.WriteFile(confPath, []byte(confContent), 0600); err != nil {
		return fmt.Errorf("write wireproxy.conf failed: %w", err)
	}

	logPath := filepath.Join(m.cfg.DataDir, WireproxyLogFileName)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("open wireproxy log file failed: %w", err)
	}

	cmd := exec.Command(binPath, "-c", confPath)
	cmd.Dir = m.cfg.DataDir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("spawn wireproxy failed: %w", err)
	}
	// Reap the child exactly once; closing the log file here also
	// flushes the last lines a crashed process wrote. `exited` is
	// closed (not sent on) so both the listener probe and the failure
	// cleanup below can observe the exit without racing over one value.
	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		_ = logFile.Close()
		close(exited)
	}()

	// Save PID
	pidPath := filepath.Join(m.cfg.DataDir, PIDFileName)
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(cmd.Process.Pid)), 0644)

	m.mu.Lock()
	m.cmd = cmd
	m.exitCh = exited
	m.activeSrv = server
	m.activeCC = server.Country
	m.cachedIP = ""
	m.cachedIPAt = time.Time{}
	m.failCount = 0
	m.mu.Unlock()

	// Verify the SOCKS listener really came up instead of sleeping a
	// fixed 300ms and reporting success no matter what.
	if err := m.waitForSocksListener(ctx, exited, func() error { return waitErr }); err != nil {
		_ = cmd.Process.Kill()
		<-exited
		m.mu.Lock()
		if m.cmd == cmd {
			m.cmd = nil
			m.exitCh = nil
			m.activeSrv = nil
			m.activeCC = ""
			m.cachedIP = ""
			m.cachedIPAt = time.Time{}
		}
		m.mu.Unlock()
		_ = os.Remove(pidPath)
		return err
	}

	// Ensure watchdog is active
	m.ensureWatchdog()

	return nil
}

// startTimeout returns the configured startup probe budget.
func (m *Manager) startTimeout() time.Duration {
	if m.cfg.StartTimeout <= 0 {
		return DefaultWireproxyStartTimeout
	}
	return m.cfg.StartTimeout
}

// waitForSocksListener polls the configured SOCKS address until a TCP
// connect succeeds, the process exits early, or the timeout elapses.
// exitErr reports the child's Wait error once `exited` is closed.
func (m *Manager) waitForSocksListener(ctx context.Context, exited <-chan struct{}, exitErr func() error) error {
	addr := net.JoinHostPort(m.cfg.SocksHost, strconv.Itoa(m.cfg.SocksPort))
	timeout := m.startTimeout()
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-exited:
			if err := exitErr(); err != nil {
				return fmt.Errorf("wireproxy exited during startup: %v; wireproxy log: %s", err, m.wireproxyLogTail())
			}
			return fmt.Errorf("wireproxy exited during startup; wireproxy log: %s", m.wireproxyLogTail())
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("wireproxy SOCKS port %s did not start listening within %s; wireproxy log: %s", addr, timeout, m.wireproxyLogTail())
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wireproxy startup cancelled: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// wireproxyLogTail returns the tail of the current wireproxy log file
// for inclusion in startup errors. Never returns an empty string.
func (m *Manager) wireproxyLogTail() string {
	const maxTailBytes = 2048
	data, err := os.ReadFile(filepath.Join(m.cfg.DataDir, WireproxyLogFileName))
	if err != nil {
		return "(no wireproxy log file)"
	}
	if len(data) > maxTailBytes {
		data = data[len(data)-maxTailBytes:]
	}
	if tail := strings.TrimSpace(string(data)); tail != "" {
		return tail
	}
	return "(wireproxy log is empty)"
}

// Stop stops the wireproxy process.
//
// The PID from the pid file is untrusted: apiserver may have restarted
// since it was written, and the PID may since have been recycled by an
// unrelated process. The pid-file PID is therefore signalled only after
// isWireproxyProcess confirms it really is wireproxy; the in-process
// child PID (our own spawn) is signalled directly. Either way the stale
// pid file is removed.
func (m *Manager) Stop() error {
	m.mu.Lock()
	cmd := m.cmd
	exitCh := m.exitCh
	m.cmd = nil
	m.exitCh = nil
	m.activeSrv = nil
	m.activeCC = ""
	m.cachedIP = ""
	m.cachedIPAt = time.Time{}
	m.mu.Unlock()

	pidPath := filepath.Join(m.cfg.DataDir, PIDFileName)
	var childPID int
	if cmd != nil && cmd.Process != nil {
		childPID = cmd.Process.Pid
	}
	pidFilePID := 0
	if data, err := os.ReadFile(pidPath); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 && pid != childPID {
			pidFilePID = pid
		}
	}
	_ = os.Remove(pidPath)

	if childPID > 0 {
		m.signalOwnedProcess(childPID, exitCh)
	}
	if pidFilePID > 0 && m.isWireproxyProcess(pidFilePID) {
		signalPID(pidFilePID)
	}

	return nil
}

// signalOwnedProcess SIGTERMs our own child and waits for its real exit
// (reported on exitCh by the Start reaper goroutine) before escalating
// to SIGKILL.
func (m *Manager) signalOwnedProcess(pid int, exitCh <-chan struct{}) {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return
	}
	if exitCh != nil {
		select {
		case <-exitCh:
			return
		case <-time.After(2 * time.Second):
		}
		_ = proc.Kill()
		select {
		case <-exitCh:
		case <-time.After(2 * time.Second):
		}
		return
	}
	// No exit watcher (defensive; Start always sets one): fall back to
	// a plain grace period.
	time.Sleep(500 * time.Millisecond)
	_ = proc.Kill()
}

// signalPID SIGTERMs a foreign (pid-file) process, waits briefly for it
// to disappear, and escalates to SIGKILL. It never calls Wait: the
// process is not our child, so Wait would return immediately.
func signalPID(pid int) {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return
	}
	if waitForProcessExit(pid, time.Second) {
		return
	}
	_ = proc.Kill()
	waitForProcessExit(pid, time.Second)
}

// waitForProcessExit polls until signal 0 fails for pid (i.e. it is
// gone) or the timeout elapses.
func waitForProcessExit(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		proc, err := os.FindProcess(pid)
		if err != nil {
			return true
		}
		if err := proc.Signal(syscall.Signal(0)); err != nil {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// isWireproxyProcess reports whether pid belongs to a wireproxy
// process. On Linux it inspects /proc/<pid>/cmdline: the invoked binary
// must be named wireproxy, or the command line must reference this
// manager's wireproxy.conf (covers a custom BinaryPath). A missing
// /proc entry means the process is gone. On other platforms it falls
// back to `ps -o comm=`; when neither source can confirm the identity
// the pid is treated as not ours.
func (m *Manager) isWireproxyProcess(pid int) bool {
	if pid <= 0 {
		return false
	}
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		parts := strings.Split(string(data), "\x00")
		if len(parts) == 0 || parts[0] == "" {
			return false
		}
		if filepath.Base(parts[0]) == "wireproxy" {
			return true
		}
		confPath := filepath.Join(m.cfg.DataDir, ConfigFileName)
		for _, arg := range parts {
			if arg == confPath || arg == ConfigFileName {
				return true
			}
		}
		return false
	}
	out, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "wireproxy"
}

// Connect connects or reconnects to the requested country/server.
func (m *Manager) Connect(ctx context.Context, country, serverName string) (*Server, error) {
	server, err := m.SelectServer(ctx, country, serverName)
	if err != nil {
		return nil, fmt.Errorf("select server failed: %w", err)
	}

	if err := m.Start(ctx, server); err != nil {
		return nil, err
	}

	return server, nil
}

// Disconnect stops wireproxy.
func (m *Manager) Disconnect(ctx context.Context) error {
	return m.Stop()
}

// ipCheckURL returns the configured exit-IP lookup endpoint.
func (m *Manager) ipCheckURL() string {
	if strings.TrimSpace(m.cfg.IPCheckURL) != "" {
		return strings.TrimSpace(m.cfg.IPCheckURL)
	}
	return DefaultIPCheckURL
}

// healthCheckURL returns the configured connectivity-probe endpoint.
func (m *Manager) healthCheckURL() string {
	if strings.TrimSpace(m.cfg.HealthCheckURL) != "" {
		return strings.TrimSpace(m.cfg.HealthCheckURL)
	}
	return DefaultHealthCheckURL
}

// GetRealIP checks exit IP via the local SOCKS5 proxy.
func (m *Manager) GetRealIP(ctx context.Context) string {
	if !m.IsRunning() {
		return "N/A"
	}

	m.mu.RLock()
	if m.cachedIP != "" && time.Since(m.cachedIPAt) < 60*time.Second {
		ip := m.cachedIP
		m.mu.RUnlock()
		return ip
	}
	m.mu.RUnlock()

	socksAddr := fmt.Sprintf("%s:%d", m.cfg.SocksHost, m.cfg.SocksPort)
	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		return "Proxy Error"
	}

	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			},
		},
		Timeout: 4 * time.Second,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.ipCheckURL(), nil)
	if err != nil {
		return "Unknown"
	}

	resp, err := hc.Do(req)
	if err != nil {
		return "Timeout / Unreachable"
	}
	defer resp.Body.Close()

	var res struct {
		IP string `json:"ip"`
	}
	if json.NewDecoder(resp.Body).Decode(&res) == nil && res.IP != "" {
		m.mu.Lock()
		m.cachedIP = res.IP
		m.cachedIPAt = time.Now()
		m.mu.Unlock()
		return res.IP
	}

	return "Unknown"
}

// Status returns current PVPN manager runtime status.
func (m *Manager) Status(ctx context.Context) (running bool, activeServer string, activeCountry string, exitIP string, certExpiresAt int64) {
	running = m.IsRunning()

	m.mu.RLock()
	if m.activeSrv != nil {
		activeServer = m.activeSrv.Name
	}
	activeCountry = m.activeCC
	m.mu.RUnlock()

	if running {
		exitIP = m.GetRealIP(ctx)
	} else {
		exitIP = "N/A"
	}

	if sess, err := m.LoadSession(); err == nil && sess != nil {
		certExpiresAt = sess.CertExpiresAt
	}

	return running, activeServer, activeCountry, exitIP, certExpiresAt
}

// CachedTotalServers returns the number of Tier 0 servers in the
// in-memory/on-disk cache without touching the network, so GetStatus
// can report TotalServers without triggering a login or a server fetch.
func (m *Manager) CachedTotalServers() int {
	n := 0
	for _, s := range m.loadCachedServers() {
		if s.Tier == 0 {
			n++
		}
	}
	return n
}

// GetCountries returns grouped country stats for all available Tier 0 servers.
func (m *Manager) GetCountries(ctx context.Context) ([]CountrySummary, error) {
	srvs := m.loadCachedServers()
	if len(srvs) == 0 {
		var err error
		srvs, err = m.refreshServersIfLoggedIn(ctx)
		if err != nil && len(srvs) == 0 {
			return nil, err
		}
	}

	type stats struct {
		count int
		min   int
		total int
	}
	ccMap := make(map[string]*stats)

	for _, s := range srvs {
		if s.Tier != 0 {
			continue
		}
		st, ok := ccMap[s.Country]
		if !ok {
			st = &stats{count: 0, min: 100, total: 0}
			ccMap[s.Country] = st
		}
		st.count++
		st.total += s.Load
		if s.Load < st.min {
			st.min = s.Load
		}
	}

	var res []CountrySummary
	for cc, st := range ccMap {
		avg := 50
		if st.count > 0 {
			avg = st.total / st.count
		}
		res = append(res, CountrySummary{
			Code:       cc,
			Count:      st.count,
			LowestLoad: st.min,
			AvgLoad:    avg,
		})
	}

	sort.Slice(res, func(i, j int) bool {
		return res[i].Code < res[j].Code
	})
	return res, nil
}

// GetServers returns available servers for a country.
func (m *Manager) GetServers(ctx context.Context, country string) ([]Server, error) {
	srvs := m.loadCachedServers()
	if len(srvs) == 0 {
		var err error
		srvs, err = m.refreshServersIfLoggedIn(ctx)
		if err != nil && len(srvs) == 0 {
			return nil, err
		}
	}

	targetCC := strings.ToUpper(strings.TrimSpace(country))
	var res []Server
	for _, s := range srvs {
		if s.Tier == 0 && (targetCC == "" || strings.EqualFold(s.Country, targetCC)) {
			res = append(res, s)
		}
	}

	sort.Slice(res, func(i, j int) bool {
		if res[i].Load != res[j].Load {
			return res[i].Load < res[j].Load
		}
		return res[i].Name < res[j].Name
	})

	return res, nil
}

func (m *Manager) ensureWatchdog() {
	m.mu.Lock()
	if m.watchdogCancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.watchdogCancel = cancel
	m.mu.Unlock()

	go m.watchdogLoop(ctx)
}

// certNeedsRenewal reports whether the stored session's WireGuard
// certificate is missing or expires within 2 hours. A nil session never
// needs renewal: the watchdog must not trigger an implicit guest login
// when the user has never logged in (previously the bare
// `oldExp == 0` check treated "no session at all" as "certificate
// missing" and logged in on its own).
func certNeedsRenewal(sess *Session, now int64) bool {
	if sess == nil {
		return false
	}
	if sess.CertExpiresAt == 0 {
		return true
	}
	return (sess.CertExpiresAt - now) < 7200
}

func (m *Manager) watchdogLoop(ctx context.Context) {
	tickerHealth := time.NewTicker(30 * time.Second)
	tickerCert := time.NewTicker(5 * time.Minute)
	defer tickerHealth.Stop()
	defer tickerCert.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tickerHealth.C:
			if m.IsRunning() {
				m.checkHealthAndFailover(ctx)
			}
		case <-tickerCert.C:
			// Renew the certificate when it is missing or has < 2 hours
			// left — but only for an existing session. With no session
			// at all there is nothing to renew and no implicit login.
			oldSess, _ := m.LoadSession()
			var oldExp int64
			if oldSess != nil {
				oldExp = oldSess.CertExpiresAt
			}

			if certNeedsRenewal(oldSess, time.Now().Unix()) {
				newSess, err := m.EnsureValidSession(ctx)
				if err == nil && newSess != nil && newSess.CertExpiresAt != oldExp {
					// Certificate was renewed! Hot reload wireproxy if currently running
					if m.IsRunning() {
						m.mu.RLock()
						activeSrv := m.activeSrv
						m.mu.RUnlock()
						if activeSrv != nil {
							_ = m.Start(ctx, activeSrv)
						}
					}
				}
			}
		}
	}
}

func (m *Manager) checkHealthAndFailover(ctx context.Context) {
	socksAddr := fmt.Sprintf("%s:%d", m.cfg.SocksHost, m.cfg.SocksPort)
	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		return
	}

	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			},
		},
		Timeout: 3 * time.Second,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.healthCheckURL(), nil)
	if err != nil {
		return
	}

	resp, err := hc.Do(req)
	if err == nil && resp.StatusCode == http.StatusNoContent {
		resp.Body.Close()
		m.mu.Lock()
		m.failCount = 0
		m.mu.Unlock()
		return
	}

	if resp != nil {
		resp.Body.Close()
	}

	m.mu.Lock()
	m.failCount++
	fails := m.failCount
	cc := m.activeCC
	curSrv := m.activeSrv
	m.mu.Unlock()

	// If failed 3 times, auto-failover
	if fails >= 3 && cc != "" {
		m.mu.Lock()
		m.failCount = 0
		m.mu.Unlock()

		// Pick alternative server in the same country
		srvs, _ := m.GetServers(ctx, cc)
		var nextSrv *Server
		for _, s := range srvs {
			if curSrv == nil || s.ID != curSrv.ID {
				sc := s
				nextSrv = &sc
				break
			}
		}

		if nextSrv != nil {
			_ = m.Start(ctx, nextSrv)
		}
	}
}
