package service_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/proton"
	"xray-panel-server/internal/service"
)

// fakeWireproxySrc is a minimal stand-in for the real wireproxy binary:
// it parses BindAddress out of the -c config file, listens on it, and
// accepts (then drops) connections until killed. Start's SOCKS health
// check needs a real listener; the old `exit 0` shell script would now
// correctly fail startup.
const fakeWireproxySrc = `package main

import (
	"fmt"
	"net"
	"os"
	"strings"
)

func main() {
	confPath := ""
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" && i+1 < len(args) {
			confPath = args[i+1]
		}
	}
	if confPath == "" {
		fmt.Fprintln(os.Stderr, "missing -c <conf>")
		os.Exit(1)
	}
	data, err := os.ReadFile(confPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	addr := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "BindAddress") {
			addr = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "BindAddress")), "="))
		}
	}
	if addr == "" {
		fmt.Fprintln(os.Stderr, "no BindAddress in conf")
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer ln.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Close()
	}
}
`

// buildFakeWireproxy compiles fakeWireproxySrc into an executable file.
func buildFakeWireproxy(t *testing.T, dir string) string {
	t.Helper()
	srcPath := filepath.Join(dir, "fakewireproxy.go")
	if err := os.WriteFile(srcPath, []byte(fakeWireproxySrc), 0644); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, "wireproxy")
	cmd := exec.Command("go", "build", "-o", binPath, srcPath)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake wireproxy failed: %v\n%s", err, out)
	}
	return binPath
}

func TestPVPNService(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	tempDir, err := os.MkdirTemp("", "pvpn_svc_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// Build a fake wireproxy binary that really listens, so LocateWireproxy
	// succeeds and Start's SOCKS health check passes.
	dummyBin := buildFakeWireproxy(t, tempDir)

	cfg.PVPN.Enabled = true
	cfg.PVPN.DataDir = tempDir
	cfg.PVPN.BinaryPath = dummyBin
	cfg.PVPN.SocksPort = 1080

	mockProtonAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/auth/v4/sessions":
			json.NewEncoder(w).Encode(map[string]any{
				"Code":        1000,
				"AccessToken": "anon_token_123",
				"UID":         "anon_uid_456",
			})
		case "/auth/v4/credentialless":
			json.NewEncoder(w).Encode(map[string]any{
				"Code":         1000,
				"AccessToken":  "guest_token_789",
				"UID":          "guest_uid_012",
				"RefreshToken": "refresh_xyz",
				"UserID":       "user_999",
			})
		case "/vpn/v1/certificate":
			json.NewEncoder(w).Encode(map[string]any{
				"Code":           1000,
				"Certificate":    "test_cert_content",
				"ExpirationTime": time.Now().Add(7 * 24 * time.Hour).Unix(),
			})
		case "/vpn/v2/logicals":
			json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"LogicalServers": []map[string]any{
					{
						"ID":          "US-FREE#1",
						"Name":        "US-FREE#1",
						"ExitCountry": "US",
						"City":        "New York",
						"Tier":        0,
						"Score":       1.5,
						"Load":        40,
						"Servers": []map[string]any{
							{
								"EntryIP":         "192.0.2.1",
								"X25519PublicKey": "test_public_key_abc=",
								"WGPorts": map[string]any{
									"UDP": []int{51820},
								},
							},
						},
					},
					{
						"ID":          "NL-FREE#1",
						"Name":        "NL-FREE#1",
						"ExitCountry": "NL",
						"City":        "Amsterdam",
						"Tier":        0,
						"Score":       1.2,
						"Load":        30,
						"Servers": []map[string]any{
							{
								"EntryIP":         "198.51.100.1",
								"X25519PublicKey": "test_public_key_def=",
								"WGPorts": map[string]any{
									"UDP": []int{51820},
								},
							},
						},
					},
				},
			})
		case "/vpn/v1/loads":
			json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"LogicalServers": []map[string]any{
					{"ID": "US-FREE#1", "Load": 42},
					{"ID": "NL-FREE#1", "Load": 28},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockProtonAPI.Close()

	protonClient := proton.NewClient(mockProtonAPI.URL, 5*time.Second)
	mgr := proton.NewManager(proton.ManagerConfig{
		DataDir:    tempDir,
		BinaryPath: dummyBin,
		SocksHost:  "127.0.0.1",
		SocksPort:  1080,
	}, protonClient)

	pvpnSvc := service.NewPVPNService(db, cfg)
	pvpnSvc.SetManager(mgr)

	ctx := context.Background()

	// A user-built SOCKS5 outbound sharing the proton port must NOT be
	// claimed as the proton outbound (only tag = "proton" counts).
	if err := db.WithContext(ctx).Create(&models.Outbound{
		Tag:     "custom",
		Type:    models.OutboundSOCKS5,
		Server:  "127.0.0.1",
		Port:    1080,
		Enabled: true,
	}).Error; err != nil {
		t.Fatal(err)
	}

	// 1. Test GetStatus before connect
	status, err := pvpnSvc.GetStatus(ctx)
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	if !status.Installed {
		t.Errorf("expected Installed = true")
	}
	if status.Port != 1080 {
		t.Errorf("expected Port = 1080, got %d", status.Port)
	}
	if status.OutboundTag != "proton" {
		t.Errorf("expected OutboundTag = proton, got %s", status.OutboundTag)
	}
	if status.OutboundExists {
		t.Errorf("expected OutboundExists = false: the same-port custom outbound must not be claimed")
	}
	if status.AuthMode != "guest" {
		t.Errorf("expected AuthMode = guest before any session, got %s", status.AuthMode)
	}

	// 2. GetCountries/GetServers without a session must refuse with a
	// "not logged in" error instead of auto-logging-in (opt-in login).
	if _, err := pvpnSvc.GetCountries(ctx); err == nil || !strings.Contains(err.Error(), "未登录") {
		t.Fatalf("GetCountries without session = %v, want a '未登录' error", err)
	}
	if _, err := pvpnSvc.GetServers(ctx, "US"); err == nil || !strings.Contains(err.Error(), "未登录") {
		t.Fatalf("GetServers without session = %v, want a '未登录' error", err)
	}

	// 4. Test Connect (with auto-ensuring outbound)
	connResp, err := pvpnSvc.Connect(ctx, dto.PVPNConnectRequest{
		Country:        "US",
		EnsureOutbound: true,
	})
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	if !connResp.Success {
		t.Errorf("expected Connect success = true")
	}
	if connResp.Server != "US-FREE#1" {
		t.Errorf("expected Connect Server = US-FREE#1, got %s", connResp.Server)
	}

	// 4b. After the explicit Connect (which logged in), the list
	// endpoints now work — they only refused before login.
	countriesResp, err := pvpnSvc.GetCountries(ctx)
	if err != nil {
		t.Fatalf("GetCountries after connect failed: %v", err)
	}
	if len(countriesResp.Countries) != 2 {
		t.Fatalf("expected 2 countries, got %d", len(countriesResp.Countries))
	}
	serversResp, err := pvpnSvc.GetServers(ctx, "US")
	if err != nil {
		t.Fatalf("GetServers after connect failed: %v", err)
	}
	if len(serversResp.Servers) != 1 {
		t.Fatalf("expected 1 US server, got %d", len(serversResp.Servers))
	}
	if serversResp.Servers[0].Name != "US-FREE#1" {
		t.Errorf("expected server name US-FREE#1, got %s", serversResp.Servers[0].Name)
	}

	// 5. Verify outbound exists in DB
	statusAfter, err := pvpnSvc.GetStatus(ctx)
	if err != nil {
		t.Fatalf("GetStatus after connect failed: %v", err)
	}
	if !statusAfter.OutboundExists {
		t.Errorf("expected OutboundExists = true after connect")
	}

	// 6. Test Disconnect
	disconnResp, err := pvpnSvc.Disconnect(ctx)
	if err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}
	if !disconnResp.Success {
		t.Errorf("expected Disconnect success = true")
	}

	// 7. Test ServiceAction
	actionResp, err := pvpnSvc.ServiceAction(ctx, "stop")
	if err != nil {
		t.Fatalf("ServiceAction failed: %v", err)
	}
	if !actionResp.Success {
		t.Errorf("expected ServiceAction success = true")
	}

	// 8. Test EnsureOutbound idempotency
	obDTO, err := pvpnSvc.EnsureOutbound(ctx)
	if err != nil {
		t.Fatalf("EnsureOutbound failed: %v", err)
	}
	if obDTO.Tag != "proton" {
		t.Errorf("expected obDTO.Tag = proton, got %s", obDTO.Tag)
	}
	if obDTO.Port != 1080 {
		t.Errorf("expected obDTO.Port = 1080, got %d", obDTO.Port)
	}

	// 9. Test GetConfig
	cfgResp, err := pvpnSvc.GetConfig(ctx)
	if err != nil {
		t.Fatalf("GetConfig failed: %v", err)
	}
	if cfgResp.SocksPort != 1080 {
		t.Errorf("expected SocksPort = 1080, got %d", cfgResp.SocksPort)
	}
	if cfgResp.SessionPath == "" {
		t.Errorf("expected non-empty SessionPath")
	}

	// 10. Test UpdateConfig (change port to 1088)
	updResp, err := pvpnSvc.UpdateConfig(ctx, dto.PVPNConfigRequest{SocksPort: 1088})
	if err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	if updResp.SocksPort != 1088 {
		t.Errorf("expected updated SocksPort = 1088, got %d", updResp.SocksPort)
	}

	// Verify DB outbound updated
	obAfter, err := pvpnSvc.EnsureOutbound(ctx)
	if err != nil {
		t.Fatalf("EnsureOutbound after port update failed: %v", err)
	}
	if obAfter.Port != 1088 {
		t.Errorf("expected obAfter.Port = 1088, got %d", obAfter.Port)
	}

	// 10b. Test UpdateConfig to an occupied port: it must fail before
	// touching the manager or the DB, leaving port 1088 in place.
	occupied, err := net.Listen("tcp", "127.0.0.1:11888")
	if err != nil {
		t.Fatalf("listen on 11888 failed: %v", err)
	}
	defer occupied.Close()
	if _, err := pvpnSvc.UpdateConfig(ctx, dto.PVPNConfigRequest{SocksPort: 11888}); err == nil {
		t.Errorf("expected UpdateConfig to an occupied port to fail")
	}
	if got := models.GetSettingValue(db, "pvpn_socks_port", ""); got != "1088" {
		t.Errorf("expected DB pvpn_socks_port to stay 1088 after failed UpdateConfig, got %q", got)
	}
	cfgAfterFail, err := pvpnSvc.GetConfig(ctx)
	if err != nil {
		t.Fatalf("GetConfig after failed UpdateConfig failed: %v", err)
	}
	if cfgAfterFail.SocksPort != 1088 {
		t.Errorf("expected SocksPort to stay 1088 after failed UpdateConfig, got %d", cfgAfterFail.SocksPort)
	}

	// 11. Test Manual Login
	loginResp, err := pvpnSvc.Login(ctx, dto.PVPNLoginRequest{})
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if !loginResp.Success {
		t.Errorf("expected login success = true")
	}
	if loginResp.CertExpiresAt <= 0 {
		t.Errorf("expected positive CertExpiresAt, got %d", loginResp.CertExpiresAt)
	}

	// 12. Test ImportSession
	impResp, err := pvpnSvc.ImportSession(ctx, dto.PVPNImportSessionRequest{
		AccessToken:  "imported_access_token_abc",
		RefreshToken: "imported_refresh_token_xyz",
		UID:          "imported_uid_123",
		WGPrivateKey: "dGVzdF9wcml2YXRlX2tleQ==",
	})
	if err != nil {
		t.Fatalf("ImportSession failed: %v", err)
	}
	if !impResp.Success {
		t.Errorf("expected import success = true")
	}
	if impResp.AuthMode != "imported" {
		t.Errorf("expected AuthMode = imported, got %s", impResp.AuthMode)
	}

	// 13. Test GetStatus after import: real AuthMode, filled
	// TotalServers/Tier from the cached server list and session.
	statusImported, err := pvpnSvc.GetStatus(ctx)
	if err != nil {
		t.Fatalf("GetStatus after import failed: %v", err)
	}
	if statusImported.AuthMode != "imported" {
		t.Errorf("expected GetStatus AuthMode = imported, got %s", statusImported.AuthMode)
	}
	if statusImported.TotalServers != 2 {
		t.Errorf("expected GetStatus TotalServers = 2, got %d", statusImported.TotalServers)
	}
	if statusImported.Tier != 0 {
		t.Errorf("expected GetStatus Tier = 0, got %d", statusImported.Tier)
	}
}
