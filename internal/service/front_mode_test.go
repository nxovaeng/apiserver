package service_test

import (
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
	"xray-panel-server/internal/service"
)

// setupFrontModeEnv builds a seeded DB with one domain + certificate
// and xhttp/grpc/ws inbounds bound to it, plus a mocked nginx gen.
func setupFrontModeEnv(t *testing.T) (*gorm.DB, *config.Config, string, *nginx.ConfigGenerator, models.Domain) {
	t.Helper()
	db, cfg, tmpDir := setupTestEnv(t)
	if _, err := database.Seed(db, cfg); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(tmpDir, "node.crt")
	keyPath := filepath.Join(tmpDir, "node.key")
	writeSelfSignedCert(t, certPath, keyPath, []string{"node.example.com"})
	dom := models.Domain{
		Domain: "node.example.com", Type: models.DomainTypeDirect,
		CertPath: certPath, KeyPath: keyPath, Enabled: true,
	}
	if err := db.Create(&dom).Error; err != nil {
		t.Fatal(err)
	}
	inbounds := []models.Inbound{
		{ID: "in-xhttp", Tag: "xhttp-in", Protocol: models.ProtocolVLESS, Transport: models.TransportXHTTP, Path: "/x/abc123", Port: 18443, DomainID: dom.ID, ActualDomain: "node.example.com", Enabled: true},
		{ID: "in-grpc", Tag: "grpc-in", Protocol: models.ProtocolVLESS, Transport: models.TransportGRPC, ServiceName: "mysvc", Port: 18444, DomainID: dom.ID, ActualDomain: "node.example.com", Enabled: true},
		{ID: "in-ws", Tag: "ws-in", Protocol: models.ProtocolVLESS, Transport: models.TransportWS, Path: "/ws-path", Port: 18445, DomainID: dom.ID, ActualDomain: "node.example.com", Enabled: true},
	}
	for i := range inbounds {
		if err := db.Create(&inbounds[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	nginxGen := nginx.NewGenerator(cfg.Nginx.ConfigDir, cfg.Nginx.StreamDir, cfg.Nginx.MainConfig)
	nginxGen.SetDB(db)
	nginxGen.SetReloadCmd("true")
	nginxGen.SetTestCmd("true")
	nginxGen.SetPanelListen("127.0.0.1:8082")
	return db, cfg, tmpDir, nginxGen, dom
}

func setFrontModeSetting(t *testing.T, db *gorm.DB, mode string) {
	t.Helper()
	var setting models.Setting
	if err := db.Where("key = ?", "front_mode").First(&setting).Error; err == nil {
		setting.Value = mode
		if err := db.Save(&setting).Error; err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := db.Create(&models.Setting{Key: "front_mode", Value: mode}).Error; err != nil {
		t.Fatal(err)
	}
}

func TestFrontModeSettingsValidation(t *testing.T) {
	db, cfg, _, nginxGen, _ := setupFrontModeEnv(t)
	sysSvc := service.NewSystemService(db, cfg, nginxGen)

	settings, err := sysSvc.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.FrontMode != "stream" {
		t.Fatalf("default front_mode = %q, want stream", settings.FrontMode)
	}
	bad := "bogus"
	if _, err := sysSvc.UpdateSettings(dto.UpdateSettingsRequest{FrontMode: &bad}); err == nil ||
		!strings.Contains(err.Error(), "front_mode") {
		t.Fatalf("invalid front_mode must be rejected, got: %v", err)
	}
	settings, err = sysSvc.GetSettings()
	if err != nil || settings.FrontMode != "stream" {
		t.Fatalf("rejected update must not change front_mode: %+v err=%v", settings, err)
	}
}

// Http mode lifts the same-domain ban: subscription and API merge
// into the node domain's aggregated 443 server. Stream mode keeps
// rejecting it.
func TestFrontModeSameDomainCoexistence(t *testing.T) {
	db, cfg, _, nginxGen, _ := setupFrontModeEnv(t)
	sysSvc := service.NewSystemService(db, cfg, nginxGen)
	subDom := "node.example.com"
	if _, err := sysSvc.UpdateSettings(dto.UpdateSettingsRequest{SubDomain: &subDom, APIDomain: &subDom}); err != nil {
		t.Fatal(err)
	}

	// Stream mode: same domain as node inbound is rejected.
	if _, err := sysSvc.ApplySubscriptionNginx(""); err == nil ||
		!strings.Contains(err.Error(), "与节点域名相同") {
		t.Fatalf("stream mode must reject sub domain == node domain, got: %v", err)
	}

	setFrontModeSetting(t, db, "http")
	subResp, err := sysSvc.ApplySubscriptionNginx("")
	if err != nil {
		t.Fatalf("http mode ApplySubscriptionNginx same domain: %v", err)
	}
	if _, err := sysSvc.ApplyAPINginx(""); err != nil {
		t.Fatalf("http mode ApplyAPINginx same domain: %v", err)
	}
	raw, err := os.ReadFile(subResp.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(raw)
	for _, want := range []string{
		"listen 443 ssl;",
		"location ^~ /x/abc123/ {",
		"grpc_pass grpc://127.0.0.1:18443;",
		"location ^~ /mysvc/ {",
		"location ^~ /ws-path {",
		"location ^~ /d/ {",
		"location ^~ /api/v1/ {",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("aggregated config missing %q:\n%s", want, conf)
		}
	}
	// Stream file reduced to manual-only: no 443 stream server.
	streamRaw, err := os.ReadFile(filepath.Join(cfg.Nginx.StreamDir, nginx.StreamConfigFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(streamRaw), "listen 443") {
		t.Errorf("http mode stream file must not listen on 443:\n%s", streamRaw)
	}
	// Disabling subscription keeps node/API locations in the file.
	if _, err := sysSvc.DisableSubscriptionNginx(); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(subResp.ConfigPath)
	if err != nil {
		t.Fatalf("aggregated file must survive sub disable: %v", err)
	}
	if strings.Contains(string(raw), "location ^~ /d/ {") || !strings.Contains(string(raw), "location ^~ /x/abc123/ {") {
		t.Errorf("sub location removal wrong:\n%s", raw)
	}
}

// Inbound save-time location prefix conflict validation in http mode.
func TestFrontModeInboundPrefixConflictOnSave(t *testing.T) {
	db, cfg, _, nginxGen, dom := setupFrontModeEnv(t)
	setFrontModeSetting(t, db, "http")
	inbSvc := service.NewInboundService(db, cfg, nginxGen)

	// grpc serviceName "x" -> /x/ contains existing /x/abc123/.
	_, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "grpc-clash", Protocol: "vless", Transport: "grpc",
		ServiceName: "x", DomainID: dom.ID, Port: 18450,
	})
	if err == nil || !strings.Contains(err.Error(), "前缀冲突") {
		t.Fatalf("prefix-conflicting inbound must be rejected on save, got: %v", err)
	}
	// Non-conflicting same-domain inbound saves fine.
	created, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "xhttp-second", Protocol: "vless", Transport: "xhttp",
		Path: "/x/def456", DomainID: dom.ID, Port: 18451,
	})
	if err != nil {
		t.Fatalf("non-conflicting same-domain inbound must save: %v", err)
	}
	if created.ActualDomain != "node.example.com" {
		t.Fatalf("actual domain = %q", created.ActualDomain)
	}
}

// Subscription links are byte-identical across front modes: the
// migration needs no link changes.
func TestSubscriptionLinksUnchangedAcrossFrontModes(t *testing.T) {
	db, _, _, _, dom := setupFrontModeEnv(t)
	user := models.User{
		UUID: "550e8400-e29b-41d4-a716-446655440000", Name: "alice",
		Email: "alice@example.com", Enabled: true, SubPath: "alice-sub",
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	// Endpoint fan-out on the xhttp inbound.
	ep := models.InboundEndpoint{InboundID: "in-xhttp", Remark: "优选1", Address: "cdn-preferred.example.com", Port: 443, Mode: "packet-up", Enabled: true}
	if err := db.Create(&ep).Error; err != nil {
		t.Fatal(err)
	}
	_ = dom
	subSvc := service.NewSubscriptionService(db)
	outputs := map[string]map[string]string{}
	for _, mode := range []string{"stream", "http"} {
		setFrontModeSetting(t, db, mode)
		outputs[mode] = map[string]string{}
		for _, format := range []string{"plain", "base64", "yaml"} {
			out, err := subSvc.Generate("alice-sub", format)
			if err != nil {
				t.Fatalf("%s %s: %v", mode, format, err)
			}
			outputs[mode][format] = out.TextBody
		}
	}
	for _, format := range []string{"plain", "base64", "yaml"} {
		if outputs["stream"][format] != outputs["http"][format] {
			t.Errorf("subscription %s output differs across front modes:\nstream:\n%s\nhttp:\n%s",
				format, outputs["stream"][format], outputs["http"][format])
		}
	}
	if !strings.Contains(outputs["http"]["plain"], "sni=node.example.com") {
		t.Errorf("expected sni=node.example.com in links:\n%s", outputs["http"]["plain"])
	}
}
