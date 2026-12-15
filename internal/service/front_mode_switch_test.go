package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"

	"xray-panel-server/internal/config"
	"xray-panel-server/internal/database"
	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/nginx"
)

const fakeNginxVersion = "nginx version: nginx/1.27.0\nconfigure arguments: --with-stream --with-stream_ssl_preread_module --with-http_v2_module --with-http_grpc_module"

// setupSwitchEnv builds a stream-mode live state: seeded DB, one
// domain-bound xhttp inbound with certificate files, managed stream
// file synced, xray config on disk, mocked nginx/xray restarts.
func setupSwitchEnv(t *testing.T) (*SystemService, *gorm.DB, *config.Config, string, *nginx.ConfigGenerator) {
	t.Helper()
	tmpDir := t.TempDir()
	db, err := database.Init(filepath.Join(tmpDir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(db); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(tmpDir, "panel.db")
	cfg.Nginx.ConfigDir = filepath.Join(tmpDir, "nginx", "conf.d")
	cfg.Nginx.StreamDir = filepath.Join(tmpDir, "nginx", "stream.d")
	cfg.Nginx.MainConfig = filepath.Join(tmpDir, "nginx", "nginx.conf")
	cfg.Nginx.CertDir = filepath.Join(tmpDir, "acme")
	cfg.Nginx.ReloadCmd = "true"
	cfg.Nginx.TestCmd = "true"
	cfg.Xray.ConfigPath = filepath.Join(tmpDir, "xray", "config.json")
	cfg.Xray.TestConfigDir = filepath.Join(tmpDir, "xray-test")
	cfg.Xray.AssetsPath = filepath.Join(tmpDir, "xray-assets")
	cfg.Xray.BinaryPath = "/bin/true"
	if _, err := database.Seed(db, cfg); err != nil {
		t.Fatal(err)
	}

	certPath := filepath.Join(tmpDir, "node.crt")
	keyPath := filepath.Join(tmpDir, "node.key")
	if err := os.WriteFile(certPath, []byte("cert"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0644); err != nil {
		t.Fatal(err)
	}
	dom := models.Domain{
		Domain: "node.example.com", Type: models.DomainTypeDirect,
		CertPath: certPath, KeyPath: keyPath, Enabled: true,
	}
	if err := db.Create(&dom).Error; err != nil {
		t.Fatal(err)
	}
	inb := models.Inbound{
		ID: "in-xhttp", Tag: "xhttp-in", Protocol: models.ProtocolVLESS,
		Transport: models.TransportXHTTP, Path: "/x/abc123", Port: 18443,
		DomainID: dom.ID, ActualDomain: "node.example.com", Enabled: true,
	}
	if err := db.Create(&inb).Error; err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Dir(cfg.Nginx.MainConfig), 0755); err != nil {
		t.Fatal(err)
	}
	mainConf := "events {}\nhttp {\n    include " + filepath.Join(cfg.Nginx.ConfigDir, "*.conf") + ";\n}\n" +
		"stream {\n    include " + filepath.Join(cfg.Nginx.StreamDir, "*.conf") + ";\n}\n"
	if err := os.WriteFile(cfg.Nginx.MainConfig, []byte(mainConf), 0644); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(cfg.Nginx.ConfigDir, 0755); err != nil {
		t.Fatal(err)
	}
	nginxGen := nginx.NewGenerator(cfg.Nginx.ConfigDir, cfg.Nginx.StreamDir, cfg.Nginx.MainConfig)
	nginxGen.SetDB(db)
	nginxGen.SetReloadCmd("true")
	nginxGen.SetTestCmd("true")
	nginxGen.SetPanelListen("127.0.0.1:8082")
	nginxGen.SetNginxVersionFunc(func() ([]byte, error) { return []byte(fakeNginxVersion), nil })

	oldRestart := restartXrayService
	restartXrayService = func() error { return nil }
	t.Cleanup(func() { restartXrayService = oldRestart })

	svc := NewSystemService(db, cfg, nginxGen)
	if _, err := syncManagedNginx(db, nginxGen, false, ""); err != nil {
		t.Fatalf("initial stream sync: %v", err)
	}
	_, configJSON, err := svc.generateXrayConfigForMode(models.FrontModeStream)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Xray.ConfigPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Xray.ConfigPath, configJSON, 0644); err != nil {
		t.Fatal(err)
	}
	if err := SetAppliedFrontMode(db, models.FrontModeStream); err != nil {
		t.Fatal(err)
	}
	return svc, db, cfg, tmpDir, nginxGen
}

func checkByKey(t *testing.T, report *dto.FrontModePrecheckReport, key string) dto.FrontModeCheck {
	t.Helper()
	for _, check := range report.Checks {
		if check.Key == key {
			return check
		}
	}
	t.Fatalf("precheck missing check %q: %+v", key, report.Checks)
	return dto.FrontModeCheck{}
}

func TestFrontModePrecheckOK(t *testing.T) {
	svc, _, cfg, _, _ := setupSwitchEnv(t)
	report, err := svc.PrecheckFrontMode("http")
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || report.AlreadyInMode || report.CurrentMode != "stream" || report.TargetMode != "http" {
		t.Fatalf("unexpected report: %+v errors=%v", report, report.Errors)
	}
	for _, key := range []string{"certificates", "location_prefix_conflicts", "same_domain",
		"manual_http_443", "stream_manual_entries", "listen_443_conflicts", "nginx_module",
		"nginx_config_test", "nginx_plan", "xray_config"} {
		checkByKey(t, report, key)
	}
	if check := checkByKey(t, report, "nginx_module"); check.Status != "ok" {
		t.Fatalf("nginx_module = %+v", check)
	}
	aggPath := filepath.Join(cfg.Nginx.ConfigDir, "node.example.com.conf")
	found := false
	for _, p := range append(append([]string{}, report.Files.Create...), report.Files.Update...) {
		if p == aggPath {
			found = true
		}
	}
	if !found {
		t.Fatalf("files preview missing aggregated create %s: %+v", aggPath, report.Files)
	}
	if len(report.Domains) != 1 || report.Domains[0].Domain != "node.example.com" ||
		len(report.Domains[0].Locations) != 1 || report.Domains[0].Locations[0].Prefix != "/x/abc123/" {
		t.Fatalf("domain preview: %+v", report.Domains)
	}
	// Precheck changes nothing.
	if _, err := os.Stat(aggPath); !os.IsNotExist(err) {
		t.Fatalf("precheck must not write aggregated file, stat err=%v", err)
	}
	if _, err := svc.PrecheckFrontMode("bogus"); err == nil {
		t.Fatal("invalid target must be rejected")
	}
}

func TestFrontModePrecheckBlockers(t *testing.T) {
	t.Run("missing certificate", func(t *testing.T) {
		svc, db, _, _, _ := setupSwitchEnv(t)
		if err := db.Model(&models.Domain{}).Where("1 = 1").Updates(map[string]interface{}{
			"cert_path": "", "key_path": "",
		}).Error; err != nil {
			t.Fatal(err)
		}
		report, err := svc.PrecheckFrontMode("http")
		if err != nil {
			t.Fatal(err)
		}
		if report.OK || checkByKey(t, report, "certificates").Status != "error" {
			t.Fatalf("missing cert must block: %+v", report.Errors)
		}
	})

	t.Run("path prefix conflict", func(t *testing.T) {
		svc, db, _, _, _ := setupSwitchEnv(t)
		var dom models.Domain
		if err := db.First(&dom).Error; err != nil {
			t.Fatal(err)
		}
		conflict := models.Inbound{
			ID: "in-grpc", Tag: "grpc-in", Protocol: models.ProtocolVLESS,
			Transport: models.TransportGRPC, ServiceName: "x", Port: 18444,
			DomainID: dom.ID, ActualDomain: "node.example.com", Enabled: true,
		}
		if err := db.Create(&conflict).Error; err != nil {
			t.Fatal(err)
		}
		report, err := svc.PrecheckFrontMode("http")
		if err != nil {
			t.Fatal(err)
		}
		if report.OK || checkByKey(t, report, "location_prefix_conflicts").Status != "error" {
			t.Fatalf("prefix conflict must block http: %+v", report.Errors)
		}
	})

	t.Run("manual same-domain 443", func(t *testing.T) {
		svc, _, cfg, _, _ := setupSwitchEnv(t)
		manual := "server {\n    listen 443 ssl;\n    server_name node.example.com;\n}\n"
		if err := os.WriteFile(filepath.Join(cfg.Nginx.ConfigDir, "manual.conf"), []byte(manual), 0644); err != nil {
			t.Fatal(err)
		}
		report, err := svc.PrecheckFrontMode("http")
		if err != nil {
			t.Fatal(err)
		}
		if report.OK || checkByKey(t, report, "manual_http_443").Status != "error" {
			t.Fatalf("manual same-domain 443 must block: %+v", report.Errors)
		}
	})

	t.Run("grpc module missing", func(t *testing.T) {
		// grpc is built in by default with http_v2 and absent from
		// configure arguments; only an explicit
		// --without-http_grpc_module is a true miss.
		svc, _, _, _, nginxGen := setupSwitchEnv(t)
		nginxGen.SetNginxVersionFunc(func() ([]byte, error) {
			return []byte("nginx version: nginx/1.27.0\nconfigure arguments: --with-stream --with-stream_ssl_preread_module --with-http_v2_module --without-http_grpc_module"), nil
		})
		report, err := svc.PrecheckFrontMode("http")
		if err != nil {
			t.Fatal(err)
		}
		check := checkByKey(t, report, "nginx_module")
		if report.OK || check.Status != "error" {
			t.Fatalf("disabled grpc module must block: %+v", report.Errors)
		}
		if !strings.Contains(strings.Join(check.Details, "\n"), "apt install nginx") {
			t.Fatalf("grpc guidance must point at apt install nginx: %v", check.Details)
		}
	})

	t.Run("http v2 module missing", func(t *testing.T) {
		svc, _, _, _, nginxGen := setupSwitchEnv(t)
		nginxGen.SetNginxVersionFunc(func() ([]byte, error) {
			return []byte("nginx version: nginx/1.27.0\nconfigure arguments: --with-stream --with-stream_ssl_preread_module"), nil
		})
		report, err := svc.PrecheckFrontMode("http")
		if err != nil {
			t.Fatal(err)
		}
		check := checkByKey(t, report, "nginx_module")
		if report.OK || check.Status != "error" || !strings.Contains(check.Message, "http_v2_module") {
			t.Fatalf("missing http_v2 must block http: %+v", check)
		}
	})

	t.Run("stock ubuntu nginx passes both targets", func(t *testing.T) {
		// Real Ubuntu nginx 1.28.3: http_v2 with no grpc token
		// (grpc statically built in), --with-stream=dynamic with
		// ssl_preread inside the dynamic stream module.
		svc, _, cfg, tmpDir, nginxGen := setupSwitchEnv(t)
		ubuntuVersion := "nginx version: nginx/1.28.3 (Ubuntu) built with OpenSSL 3.5.5 " +
			"TLS SNI support enabled configure arguments: " +
			"--with-cc-opt='-g -O2 -Werror=implicit-function-declaration -fPIC' " +
			"--prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf " +
			"--modules-path=/usr/lib/nginx/modules --with-compat --with-pcre-jit " +
			"--with-http_ssl_module --with-http_v2_module --with-http_v3_module " +
			"--with-stream_ssl_module --with-stream_ssl_preread_module --with-stream_realip_module " +
			"--with-http_geoip_module=dynamic --with-mail=dynamic --with-stream=dynamic " +
			"--with-stream_geoip_module=dynamic"
		nginxGen.SetNginxVersionFunc(func() ([]byte, error) { return []byte(ubuntuVersion), nil })

		report, err := svc.PrecheckFrontMode("http")
		if err != nil {
			t.Fatal(err)
		}
		if !report.OK || checkByKey(t, report, "nginx_module").Status != "ok" {
			t.Fatalf("stock Ubuntu nginx must pass http precheck: %+v", report.Errors)
		}

		// Dynamic stream without load_module: compiled but not
		// loaded, with the libnginx-mod-stream hint.
		report, err = svc.PrecheckFrontMode("stream")
		if err != nil {
			t.Fatal(err)
		}
		check := checkByKey(t, report, "nginx_module")
		if check.Status != "error" ||
			!strings.Contains(strings.Join(check.Details, "\n"), "apt install libnginx-mod-stream") {
			t.Fatalf("dynamic stream without load_module must flag not-loaded: %+v", check)
		}

		// Debian/Ubuntu shape: modules-enabled/*.conf included at
		// the top of nginx.conf loads the stream module.
		modulesDir := filepath.Join(tmpDir, "nginx", "modules-enabled")
		if err := os.MkdirAll(modulesDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modulesDir, "50-mod-stream.conf"),
			[]byte("load_module /usr/lib/nginx/modules/ngx_stream_module.so;\n"), 0644); err != nil {
			t.Fatal(err)
		}
		mainRaw, err := os.ReadFile(cfg.Nginx.MainConfig)
		if err != nil {
			t.Fatal(err)
		}
		mainConf := "include " + filepath.Join(modulesDir, "*.conf") + ";\n" + string(mainRaw)
		if err := os.WriteFile(cfg.Nginx.MainConfig, []byte(mainConf), 0644); err != nil {
			t.Fatal(err)
		}
		report, err = svc.PrecheckFrontMode("stream")
		if err != nil {
			t.Fatal(err)
		}
		if check := checkByKey(t, report, "nginx_module"); check.Status != "ok" {
			t.Fatalf("dynamic stream with load_module must pass stream precheck: %+v", check)
		}
	})

	t.Run("manual http 443 blocks stream target", func(t *testing.T) {
		svc, _, cfg, _, _ := setupSwitchEnv(t)
		manual := "server {\n    listen 443 ssl;\n    server_name other.example.com;\n}\n"
		if err := os.WriteFile(filepath.Join(cfg.Nginx.ConfigDir, "other.conf"), []byte(manual), 0644); err != nil {
			t.Fatal(err)
		}
		// Http target: manual http 443 coexists.
		report, err := svc.PrecheckFrontMode("http")
		if err != nil {
			t.Fatal(err)
		}
		if check := checkByKey(t, report, "listen_443_conflicts"); check.Status != "ok" {
			t.Fatalf("http target must tolerate manual http 443: %+v", check)
		}
		// Stream target: same file is a 443 conflict (inverted rule).
		report, err = svc.PrecheckFrontMode("stream")
		if err != nil {
			t.Fatal(err)
		}
		if report.OK || checkByKey(t, report, "listen_443_conflicts").Status != "error" {
			t.Fatalf("stream target must flag manual http 443: %+v", report.Errors)
		}
	})
}

func TestFrontModeSwitchStreamToHTTPAndBack(t *testing.T) {
	svc, db, cfg, tmpDir, nginxGen := setupSwitchEnv(t)
	// Manual stream map entry outside the markers.
	streamPath := filepath.Join(cfg.Nginx.StreamDir, nginx.StreamConfigFileName)
	raw, err := os.ReadFile(streamPath)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), "# BEGIN xray-panel managed routes",
		"    manual.example.com 127.0.0.1:19090;\n    # BEGIN xray-panel managed routes", 1))
	if err := os.WriteFile(streamPath, raw, 0644); err != nil {
		t.Fatal(err)
	}
	// Nginx restart recorder: reload cmd script, Restart swaps in restart.
	logPath := filepath.Join(tmpDir, "nginx-calls.log")
	scriptPath := filepath.Join(tmpDir, "fake-nginx-ctl.sh")
	script := "#!/bin/sh\necho \"$@\" >> " + logPath + "\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	nginxGen.SetReloadCmd(scriptPath + " reload nginx")
	xrayRestarts := 0
	restartXrayService = func() error { xrayRestarts++; return nil }

	resp, err := svc.SwitchFrontMode("http")
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Applied || resp.RolledBack || resp.FrontMode != "http" || !resp.NginxRestarted || !resp.XrayRestarted {
		t.Fatalf("switch resp: %+v", resp)
	}
	if resp.Preview == nil || !resp.Preview.OK {
		t.Fatalf("switch must carry preview: %+v", resp.Preview)
	}
	if models.GetFrontMode(db) != models.FrontModeHTTP || GetAppliedFrontMode(db) != models.FrontModeHTTP {
		t.Fatal("front_mode/applied mode must be http after switch")
	}
	aggRaw, err := os.ReadFile(filepath.Join(cfg.Nginx.ConfigDir, "node.example.com.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(aggRaw), "grpc_pass grpc://127.0.0.1:18443;") ||
		!strings.Contains(string(aggRaw), "listen 443 ssl;") {
		t.Fatalf("aggregated config:\n%s", aggRaw)
	}
	streamRaw, err := os.ReadFile(streamPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(streamRaw), "listen 443") {
		t.Fatalf("stream server must be removed in http mode:\n%s", streamRaw)
	}
	if !strings.Contains(string(streamRaw), "manual.example.com 127.0.0.1:19090;") {
		t.Fatalf("manual stream entry must be preserved:\n%s", streamRaw)
	}
	warned := false
	for _, w := range resp.Warnings {
		if strings.Contains(w, "手动") && strings.Contains(w, "stream") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("manual stream entry warning missing: %v", resp.Warnings)
	}
	xrayRaw, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(xrayRaw), "tlsSettings") || !strings.Contains(string(xrayRaw), `"security": "none"`) {
		t.Fatalf("http xray config must be plaintext:\n%s", xrayRaw)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(calls), "restart nginx") {
		t.Fatalf("nginx must be restarted (not reloaded): %q err=%v", calls, err)
	}
	if xrayRestarts != 1 {
		t.Fatalf("xray restarts = %d, want 1", xrayRestarts)
	}

	// Already in mode: no-op.
	resp, err = svc.SwitchFrontMode("http")
	if err != nil || resp.Applied || resp.RolledBack {
		t.Fatalf("already-in-mode switch must no-op: %+v err=%v", resp, err)
	}

	// Manual location outside markers: lost on switch back, warned.
	aggPath := filepath.Join(cfg.Nginx.ConfigDir, "node.example.com.conf")
	aggRaw, err = os.ReadFile(aggPath)
	if err != nil {
		t.Fatal(err)
	}
	manualLoc := "    location /blog/ {\n        proxy_pass http://127.0.0.1:18080;\n    }\n"
	aggRaw = []byte(strings.Replace(string(aggRaw), "# END xray-panel managed locations",
		"# END xray-panel managed locations\n"+manualLoc, 1))
	if err := os.WriteFile(aggPath, aggRaw, 0644); err != nil {
		t.Fatal(err)
	}
	report, err := svc.PrecheckFrontMode("stream")
	if err != nil {
		t.Fatal(err)
	}
	if check := checkByKey(t, report, "manual_location_loss"); check.Status != "warning" {
		t.Fatalf("manual location loss must warn: %+v", check)
	}

	resp, err = svc.SwitchFrontMode("stream")
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Applied || resp.FrontMode != "stream" {
		t.Fatalf("switch back resp: %+v", resp)
	}
	streamRaw, err = os.ReadFile(streamPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(streamRaw), "listen 443") ||
		!strings.Contains(string(streamRaw), "manual.example.com 127.0.0.1:19090;") {
		t.Fatalf("stream config after switch back:\n%s", streamRaw)
	}
	if _, err := os.Stat(aggPath); !os.IsNotExist(err) {
		t.Fatalf("aggregated file must be removed in stream mode, stat err=%v", err)
	}
	xrayRaw, err = os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(xrayRaw), "tlsSettings") {
		t.Fatalf("stream xray config must terminate TLS again:\n%s", xrayRaw)
	}
	if models.GetFrontMode(db) != models.FrontModeStream || GetAppliedFrontMode(db) != models.FrontModeStream {
		t.Fatal("front_mode/applied mode must be stream after switch back")
	}
}

func TestFrontModeSwitchRollbackNginxRestartFailure(t *testing.T) {
	svc, db, cfg, tmpDir, nginxGen := setupSwitchEnv(t)
	streamPath := filepath.Join(cfg.Nginx.StreamDir, nginx.StreamConfigFileName)
	beforeStream, err := os.ReadFile(streamPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeXray, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	// Restart fails once (the switch), succeeds on rollback restart.
	marker := filepath.Join(tmpDir, "restart-failed-once")
	scriptPath := filepath.Join(tmpDir, "fake-nginx-ctl.sh")
	script := "#!/bin/sh\nif [ \"$1\" = restart ] && [ ! -f " + marker + " ]; then touch " + marker + "; exit 1; fi\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	nginxGen.SetReloadCmd(scriptPath + " reload nginx")

	resp, err := svc.SwitchFrontMode("http")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Applied || !resp.RolledBack || resp.FrontMode != "stream" {
		t.Fatalf("resp: %+v", resp)
	}
	if models.GetFrontMode(db) != models.FrontModeStream || GetAppliedFrontMode(db) != models.FrontModeStream {
		t.Fatal("front_mode must roll back to stream")
	}
	afterStream, err := os.ReadFile(streamPath)
	if err != nil || string(afterStream) != string(beforeStream) {
		t.Fatalf("stream file must be restored byte-identical:\n%s", afterStream)
	}
	if _, err := os.Stat(filepath.Join(cfg.Nginx.ConfigDir, "node.example.com.conf")); !os.IsNotExist(err) {
		t.Fatalf("aggregated file created by failed switch must be removed, stat err=%v", err)
	}
	afterXray, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil || string(afterXray) != string(beforeXray) {
		t.Fatal("xray config must be restored")
	}
}

func TestFrontModeSwitchRollbackXrayRestartFailure(t *testing.T) {
	svc, db, cfg, _, _ := setupSwitchEnv(t)
	beforeXray, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	restartXrayService = func() error {
		calls++
		if calls == 1 {
			return errors.New("xray restart boom")
		}
		return nil
	}
	resp, err := svc.SwitchFrontMode("http")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Applied || !resp.RolledBack || resp.FrontMode != "stream" {
		t.Fatalf("resp: %+v", resp)
	}
	if calls != 2 {
		t.Fatalf("rollback must restart xray with old config, calls=%d", calls)
	}
	if models.GetFrontMode(db) != models.FrontModeStream {
		t.Fatal("front_mode must roll back")
	}
	afterXray, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil || string(afterXray) != string(beforeXray) {
		t.Fatal("xray config must be restored")
	}
	if _, err := os.Stat(filepath.Join(cfg.Nginx.ConfigDir, "node.example.com.conf")); !os.IsNotExist(err) {
		t.Fatalf("aggregated file must be removed on rollback, stat err=%v", err)
	}
}

func TestFrontModeSwitchStagedNginxTestFailureChangesNothing(t *testing.T) {
	svc, db, cfg, tmpDir, nginxGen := setupSwitchEnv(t)
	streamPath := filepath.Join(cfg.Nginx.StreamDir, nginx.StreamConfigFileName)
	beforeStream, err := os.ReadFile(streamPath)
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(tmpDir, "fake-nginx-test.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho 'nginx: [emerg] boom' >&2\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	nginxGen.SetTestCmd(scriptPath + " -t")

	resp, err := svc.SwitchFrontMode("http")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Applied || resp.RolledBack || !strings.Contains(resp.Message, "nginx -t") {
		t.Fatalf("resp: %+v", resp)
	}
	if models.GetFrontMode(db) != models.FrontModeStream {
		t.Fatal("front_mode must not change on staged test failure")
	}
	afterStream, err := os.ReadFile(streamPath)
	if err != nil || string(afterStream) != string(beforeStream) {
		t.Fatal("live stream file must be untouched")
	}
	if _, err := os.Stat(filepath.Join(cfg.Nginx.ConfigDir, "node.example.com.conf")); !os.IsNotExist(err) {
		t.Fatalf("aggregated file must not be created, stat err=%v", err)
	}
}

func TestUpdateSettingsFrontModeSwitch(t *testing.T) {
	svc, db, _, _, _ := setupSwitchEnv(t)
	httpMode := "http"
	settings, err := svc.UpdateSettings(dto.UpdateSettingsRequest{FrontMode: &httpMode})
	if err != nil {
		t.Fatal(err)
	}
	if settings.FrontMode != "http" || GetAppliedFrontMode(db) != models.FrontModeHTTP {
		t.Fatalf("settings after switch: %+v applied=%s", settings, GetAppliedFrontMode(db))
	}

	// Failure rolls back the other settings in the same request.
	svc2, db2, cfg2, _, _ := setupSwitchEnv(t)
	manual := "server {\n    listen 443 ssl;\n    server_name node.example.com;\n}\n"
	if err := os.WriteFile(filepath.Join(cfg2.Nginx.ConfigDir, "manual.conf"), []byte(manual), 0644); err != nil {
		t.Fatal(err)
	}
	title := "Should Not Stick"
	if _, err := svc2.UpdateSettings(dto.UpdateSettingsRequest{
		FrontMode: &httpMode, PanelTitle: &title,
	}); err == nil || !strings.Contains(err.Error(), "front_mode") {
		t.Fatalf("blocked switch must error, got: %v", err)
	}
	settings, err = svc2.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.FrontMode != "stream" || settings.PanelTitle == title {
		t.Fatalf("failed switch must roll back settings: %+v", settings)
	}
	if GetAppliedFrontMode(db2) != models.FrontModeStream {
		t.Fatal("applied mode must stay stream")
	}
}

// Regression (2026-12-16): an inbound bound to a certificate-less
// domain record but covered by a wildcard certificate record could
// switch stream -> http (cert enrichment existed for http) yet
// http -> stream generation failed / left the plaintext config,
// because enrichment was http-only. Both directions must now
// generate, write and restart with the matching certificate.
func TestFrontModeSwitchBackWithWildcardCertOnly(t *testing.T) {
	svc, db, cfg, tmpDir, _ := setupSwitchEnv(t)
	// Wildcard record carries the certificate files; the bound
	// record (node.example.com) carries none.
	wild := models.Domain{
		Domain: "example.com", Type: models.DomainTypeDirect, IsWildcard: true,
		CertPath: filepath.Join(tmpDir, "node.crt"), KeyPath: filepath.Join(tmpDir, "node.key"),
		Enabled: true,
	}
	if err := db.Create(&wild).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&models.Domain{}).Where("domain = ?", "node.example.com").
		Updates(map[string]interface{}{"cert_path": "", "key_path": ""}).Error; err != nil {
		t.Fatal(err)
	}
	xrayRestarts := 0
	restartXrayService = func() error { xrayRestarts++; return nil }

	resp, err := svc.SwitchFrontMode("http")
	if err != nil || !resp.Applied {
		t.Fatalf("switch to http: %+v err=%v", resp, err)
	}
	raw, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"security": "none"`) || strings.Contains(string(raw), "tlsSettings") {
		t.Fatalf("http config must be plaintext:\n%s", raw)
	}

	resp, err = svc.SwitchFrontMode("stream")
	if err != nil || !resp.Applied || resp.RolledBack {
		t.Fatalf("switch back to stream must apply: %+v err=%v", resp, err)
	}
	raw, err = os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"security": "tls"`) ||
		!strings.Contains(string(raw), filepath.Join(tmpDir, "node.crt")) {
		t.Fatalf("stream config must restore TLS with wildcard cert:\n%s", raw)
	}
	if xrayRestarts != 2 {
		t.Fatalf("xray restarts = %d, want 2 (one per switch)", xrayRestarts)
	}
	if models.GetFrontMode(db) != models.FrontModeStream || GetAppliedFrontMode(db) != models.FrontModeStream {
		t.Fatal("front_mode/applied must be stream after switch back")
	}
}

// Regression (2026-12-16): configured/applied mode already stream
// but the on-disk xray config still has the http plaintext shape.
// Switching to stream must repair (regenerate, write, restart)
// instead of no-oping on AlreadyInMode.
func TestFrontModeSwitchRepairsDiskDrift(t *testing.T) {
	svc, _, cfg, _, _ := setupSwitchEnv(t)
	_, httpJSON, err := svc.generateXrayConfigForMode(models.FrontModeHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Xray.ConfigPath, httpJSON, 0644); err != nil {
		t.Fatal(err)
	}
	xrayRestarts := 0
	restartXrayService = func() error { xrayRestarts++; return nil }

	resp, err := svc.SwitchFrontMode("stream")
	if err != nil || !resp.Applied || resp.RolledBack {
		t.Fatalf("drift repair switch must apply: %+v err=%v", resp, err)
	}
	raw, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"security": "tls"`) || strings.Contains(string(raw), `"security": "none"`) {
		t.Fatalf("drifted config must be rewritten to TLS shape:\n%s", raw)
	}
	if xrayRestarts != 1 {
		t.Fatalf("xray restarts = %d, want 1", xrayRestarts)
	}

	// Now in sync: a second switch is a true no-op.
	resp, err = svc.SwitchFrontMode("stream")
	if err != nil || resp.Applied || resp.RolledBack {
		t.Fatalf("in-sync switch must no-op: %+v err=%v", resp, err)
	}
	if xrayRestarts != 1 {
		t.Fatalf("no-op must not restart xray, restarts=%d", xrayRestarts)
	}
}

// Regression (2026-12-16, mirror of TestFrontModeSwitchRepairsDiskDrift):
// configured/applied mode already http but the on-disk xray config
// still has the stream TLS shape. Switching to http must repair
// (regenerate plaintext, write, restart) instead of no-oping.
func TestFrontModeSwitchRepairsDiskDriftHTTP(t *testing.T) {
	svc, _, cfg, _, _ := setupSwitchEnv(t)
	xrayRestarts := 0
	restartXrayService = func() error { xrayRestarts++; return nil }

	resp, err := svc.SwitchFrontMode("http")
	if err != nil || !resp.Applied {
		t.Fatalf("switch to http: %+v err=%v", resp, err)
	}
	// Drift: disk config reverts to the stream TLS shape.
	_, streamJSON, err := svc.generateXrayConfigForMode(models.FrontModeStream)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Xray.ConfigPath, streamJSON, 0644); err != nil {
		t.Fatal(err)
	}

	resp, err = svc.SwitchFrontMode("http")
	if err != nil || !resp.Applied || resp.RolledBack {
		t.Fatalf("drift repair switch must apply: %+v err=%v", resp, err)
	}
	raw, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"security": "none"`) || strings.Contains(string(raw), "tlsSettings") {
		t.Fatalf("drifted config must be rewritten to plaintext shape:\n%s", raw)
	}
	if xrayRestarts != 2 {
		t.Fatalf("xray restarts = %d, want 2 (switch + drift repair)", xrayRestarts)
	}

	// Now in sync: a second switch is a true no-op.
	resp, err = svc.SwitchFrontMode("http")
	if err != nil || resp.Applied || resp.RolledBack {
		t.Fatalf("in-sync switch must no-op: %+v err=%v", resp, err)
	}
	if xrayRestarts != 2 {
		t.Fatalf("no-op must not restart xray, restarts=%d", xrayRestarts)
	}
}

// The generation self-check must reject a config whose inbound
// security shape disagrees with the target mode in both directions,
// and accept the matching shape in both directions.
func TestVerifyXrayConfigForModeBidirectional(t *testing.T) {
	svc, _, _, _, _ := setupSwitchEnv(t)
	streamCfg, _, err := svc.generateXrayConfigForMode(models.FrontModeStream)
	if err != nil {
		t.Fatal(err)
	}
	httpCfg, _, err := svc.generateXrayConfigForMode(models.FrontModeHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.verifyXrayConfigForMode(streamCfg, models.FrontModeStream); err != nil {
		t.Fatalf("stream config must pass stream check: %v", err)
	}
	if err := svc.verifyXrayConfigForMode(httpCfg, models.FrontModeHTTP); err != nil {
		t.Fatalf("http config must pass http check: %v", err)
	}
	if err := svc.verifyXrayConfigForMode(httpCfg, models.FrontModeStream); err == nil {
		t.Fatal("plaintext config must be rejected for stream target")
	}
	if err := svc.verifyXrayConfigForMode(streamCfg, models.FrontModeHTTP); err == nil {
		t.Fatal("TLS config must be rejected for http target")
	}
}

// Regression (2026-12-16): Apply / force-apply must repair mode vs
// disk drift, not report unchanged. Stream mode with the http
// plaintext shape on disk: even though the recorded applied hash
// already equals the generated stream config, Apply must rewrite
// the file to the TLS shape and restart xray. A second Apply is a
// true unchanged (no restart).
func TestApplyRepairsStreamDiskDrift(t *testing.T) {
	svc, db, cfg, _, _ := setupSwitchEnv(t)
	_, streamJSON, err := svc.generateXrayConfigForMode(models.FrontModeStream)
	if err != nil {
		t.Fatal(err)
	}
	_, httpJSON, err := svc.generateXrayConfigForMode(models.FrontModeHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Xray.ConfigPath, httpJSON, 0644); err != nil {
		t.Fatal(err)
	}
	// Records claim stream is fully applied; only the disk drifted.
	if err := SetAppliedConfigHash(db, sha256Hex(streamJSON)); err != nil {
		t.Fatal(err)
	}
	preview, err := svc.GetXrayConfigPreview()
	if err != nil {
		t.Fatal(err)
	}
	if !preview.Dirty {
		t.Fatal("preview must report dirty when disk config drifted from generated")
	}
	xrayRestarts := 0
	restartXrayService = func() error { xrayRestarts++; return nil }

	res, err := svc.ApplyXrayConfig(dto.XrayApplyRequest{Force: true})
	if err != nil || !res.Applied || !res.Changed || res.Method != "force_restart" {
		t.Fatalf("force apply must repair drift: %+v err=%v", res, err)
	}
	raw, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"security": "tls"`) || strings.Contains(string(raw), `"security": "none"`) {
		t.Fatalf("force apply must rewrite disk to TLS shape:\n%s", raw)
	}
	if xrayRestarts != 1 {
		t.Fatalf("xray restarts = %d, want 1", xrayRestarts)
	}

	res, err = svc.ApplyXrayConfig()
	if err != nil || res.Applied || res.Changed || res.Method != "unchanged" {
		t.Fatalf("in-sync apply must be unchanged: %+v err=%v", res, err)
	}
	if xrayRestarts != 1 {
		t.Fatalf("unchanged apply must not restart xray, restarts=%d", xrayRestarts)
	}
}

// Mirror: http mode with the stream TLS shape on disk. Plain Apply
// (no force) must rewrite to plaintext and restart; a second Apply
// is a true unchanged.
func TestApplyRepairsHTTPDiskDrift(t *testing.T) {
	svc, _, cfg, _, _ := setupSwitchEnv(t)
	xrayRestarts := 0
	restartXrayService = func() error { xrayRestarts++; return nil }
	resp, err := svc.SwitchFrontMode("http")
	if err != nil || !resp.Applied {
		t.Fatalf("switch to http: %+v err=%v", resp, err)
	}
	_, streamJSON, err := svc.generateXrayConfigForMode(models.FrontModeStream)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Xray.ConfigPath, streamJSON, 0644); err != nil {
		t.Fatal(err)
	}
	preview, err := svc.GetXrayConfigPreview()
	if err != nil {
		t.Fatal(err)
	}
	if !preview.Dirty {
		t.Fatal("preview must report dirty when disk config drifted from generated")
	}

	res, err := svc.ApplyXrayConfig()
	if err != nil || !res.Applied || !res.Changed {
		t.Fatalf("apply must repair drift: %+v err=%v", res, err)
	}
	raw, err := os.ReadFile(cfg.Xray.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"security": "none"`) || strings.Contains(string(raw), "tlsSettings") {
		t.Fatalf("apply must rewrite disk to plaintext shape:\n%s", raw)
	}
	if xrayRestarts != 2 {
		t.Fatalf("xray restarts = %d, want 2 (switch + apply repair)", xrayRestarts)
	}

	res, err = svc.ApplyXrayConfig()
	if err != nil || res.Applied || res.Changed || res.Method != "unchanged" {
		t.Fatalf("in-sync apply must be unchanged: %+v err=%v", res, err)
	}
	if xrayRestarts != 2 {
		t.Fatalf("unchanged apply must not restart xray, restarts=%d", xrayRestarts)
	}
}
