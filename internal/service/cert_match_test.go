package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/database"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/nginx"
)

func TestFindMatchingDomainCertReasons(t *testing.T) {
	tmpDir := t.TempDir()
	db, err := database.Init(filepath.Join(tmpDir, "panel.db"))
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}
	if err := database.Migrate(db); err != nil {
		t.Fatalf("database.Migrate: %v", err)
	}

	certFile := filepath.Join(tmpDir, "fullchain.pem")
	keyFile := filepath.Join(tmpDir, "key.pem")
	for _, p := range []string{certFile, keyFile} {
		if err := os.WriteFile(p, []byte("dummy"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	missingCert := filepath.Join(tmpDir, "gone", "fullchain.pem")

	add := func(d models.Domain) {
		t.Helper()
		if err := db.Create(&d).Error; err != nil {
			t.Fatalf("create domain %s: %v", d.Domain, err)
		}
	}

	// 1. No record at all.
	dom, reason, err := findMatchingDomainCert(db, "sub.example.com")
	if err != nil || dom != nil || !strings.Contains(reason, "没有sub.example.com、*.example.com 或 example.com（通配符证书）的记录") {
		t.Fatalf("no-record case: dom=%+v reason=%q err=%v", dom, reason, err)
	}

	// 2. Matching record but disabled.
	add(models.Domain{Domain: "sub.example.com", Type: models.DomainTypeDirect, CertPath: certFile, KeyPath: keyFile, Enabled: false})
	dom, reason, err = findMatchingDomainCert(db, "sub.example.com")
	if err != nil || dom != nil || !strings.Contains(reason, "sub.example.com") || !strings.Contains(reason, "已禁用") {
		t.Fatalf("disabled case: dom=%+v reason=%q err=%v", dom, reason, err)
	}

	// 3. Enabled record but cert file missing (key present): reason names
	// the record and the missing path only.
	if err := db.Model(&models.Domain{}).Where("domain = ?", "sub.example.com").
		Updates(map[string]interface{}{"enabled": true, "cert_path": missingCert}).Error; err != nil {
		t.Fatal(err)
	}
	dom, reason, err = findMatchingDomainCert(db, "sub.example.com")
	if err != nil || dom != nil || !strings.Contains(reason, "证书文件不存在: "+missingCert) || strings.Contains(reason, "私钥文件不存在") {
		t.Fatalf("missing-file case: dom=%+v reason=%q err=%v", dom, reason, err)
	}

	// 4. Exact match succeeds once files exist.
	if err := db.Model(&models.Domain{}).Where("domain = ?", "sub.example.com").
		Update("cert_path", certFile).Error; err != nil {
		t.Fatal(err)
	}
	dom, reason, err = findMatchingDomainCert(db, "sub.example.com")
	if err != nil || dom == nil || dom.Domain != "sub.example.com" || reason != "" {
		t.Fatalf("exact match: dom=%+v reason=%q err=%v", dom, reason, err)
	}

	// 5. Wildcard match succeeds for a sibling subdomain.
	add(models.Domain{Domain: "*.example.org", Type: models.DomainTypeCDN, IsWildcard: true, CertPath: certFile, KeyPath: keyFile, Enabled: true})
	dom, reason, err = findMatchingDomainCert(db, "api.example.org")
	if err != nil || dom == nil || dom.Domain != "*.example.org" || reason != "" {
		t.Fatalf("wildcard match: dom=%+v reason=%q err=%v", dom, reason, err)
	}

	// 6. Wildcard cert stored under the parent name (user typed the base
	// domain, SAN set IsWildcard) covers a one-level subdomain. This is the
	// record shape visible in the inbound dropdown that previously reported
	// "no certificate" for the subscription/API proxy.
	add(models.Domain{Domain: "example.com", Type: models.DomainTypeDirect, IsWildcard: true, CertPath: certFile, KeyPath: keyFile, Enabled: true})
	dom, reason, err = findMatchingDomainCert(db, "other.example.com")
	if err != nil || dom == nil || dom.Domain != "example.com" || reason != "" {
		t.Fatalf("parent-name wildcard match: dom=%+v reason=%q err=%v", dom, reason, err)
	}

	// 7. A one-level wildcard does not cover a deeper subdomain, in either
	// stored form.
	dom, reason, err = findMatchingDomainCert(db, "a.b.example.com")
	if err != nil || dom != nil || !strings.Contains(reason, "没有a.b.example.com、*.b.example.com 或 b.example.com（通配符证书）的记录") {
		t.Fatalf("multi-level case: dom=%+v reason=%q err=%v", dom, reason, err)
	}
	dom, reason, err = findMatchingDomainCert(db, "a.api.example.org")
	if err != nil || dom != nil || !strings.Contains(reason, "没有a.api.example.org") {
		t.Fatalf("multi-level *.parent case: dom=%+v reason=%q err=%v", dom, reason, err)
	}

	// 8. A non-wildcard parent record does not cover its subdomains.
	add(models.Domain{Domain: "plain.example.net", Type: models.DomainTypeDirect, IsWildcard: false, CertPath: certFile, KeyPath: keyFile, Enabled: true})
	dom, reason, err = findMatchingDomainCert(db, "sub.plain.example.net")
	if err != nil || dom != nil || !strings.Contains(reason, "没有sub.plain.example.net") {
		t.Fatalf("non-wildcard parent case: dom=%+v reason=%q err=%v", dom, reason, err)
	}

	// 9. Disabled parent-name wildcard record reports the disabled reason,
	// naming that record.
	add(models.Domain{Domain: "disabled.example.io", Type: models.DomainTypeCDN, IsWildcard: true, CertPath: certFile, KeyPath: keyFile, Enabled: false})
	dom, reason, err = findMatchingDomainCert(db, "sub.disabled.example.io")
	if err != nil || dom != nil || !strings.Contains(reason, "disabled.example.io") || !strings.Contains(reason, "已禁用") {
		t.Fatalf("disabled parent-name wildcard case: dom=%+v reason=%q err=%v", dom, reason, err)
	}
}

func TestValidateProxyDomainRejectsWildcard(t *testing.T) {
	if err := validateProxyDomain("订阅域名", "*.example.com"); err == nil || !strings.Contains(err.Error(), "不能含 *") {
		t.Fatalf("wildcard sub domain: err=%v", err)
	}
	if err := validateProxyDomain("API 域名", "api.example.com"); err != nil {
		t.Fatalf("concrete api domain: err=%v", err)
	}
	if err := validateProxyDomain("订阅域名", ""); err != nil {
		t.Fatalf("empty (clear) should pass: err=%v", err)
	}
}

func TestResolveCertDomainByID(t *testing.T) {
	tmpDir := t.TempDir()
	db, err := database.Init(filepath.Join(tmpDir, "panel.db"))
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}
	if err := database.Migrate(db); err != nil {
		t.Fatalf("database.Migrate: %v", err)
	}
	certFile := filepath.Join(tmpDir, "fullchain.pem")
	keyFile := filepath.Join(tmpDir, "key.pem")
	for _, p := range []string{certFile, keyFile} {
		if err := os.WriteFile(p, []byte("dummy"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	wild := models.Domain{Domain: "example.com", Type: models.DomainTypeDirect, IsWildcard: true, CertPath: certFile, KeyPath: keyFile, Enabled: true}
	if err := db.Create(&wild).Error; err != nil {
		t.Fatal(err)
	}
	// Picked parent-name wildcard record covers the subdomain.
	dom, reason, err := resolveCertDomainByID(db, wild.ID, "sub.example.com")
	if err != nil || dom == nil || dom.ID != wild.ID || reason != "" {
		t.Fatalf("picked wildcard: dom=%+v reason=%q err=%v", dom, reason, err)
	}
	// Picked record that does not cover the domain: classified error.
	dom, reason, err = resolveCertDomainByID(db, wild.ID, "sub.other.com")
	if err != nil || dom != nil || !strings.Contains(reason, "不覆盖域名") {
		t.Fatalf("not-cover case: dom=%+v reason=%q err=%v", dom, reason, err)
	}
	// Unknown ID.
	dom, reason, err = resolveCertDomainByID(db, "no-such-id", "sub.example.com")
	if err != nil || dom != nil || !strings.Contains(reason, "不存在") {
		t.Fatalf("unknown id case: dom=%+v reason=%q err=%v", dom, reason, err)
	}
	// Key file missing: frontend only sees a non-empty key_path, backend
	// must name the missing key file.
	broken := models.Domain{Domain: "api.example.com", Type: models.DomainTypeDirect, CertPath: certFile, KeyPath: filepath.Join(tmpDir, "gone-key.pem"), Enabled: true}
	if err := db.Create(&broken).Error; err != nil {
		t.Fatal(err)
	}
	dom, reason, err = resolveCertDomainByID(db, broken.ID, "api.example.com")
	if err != nil || dom != nil || !strings.Contains(reason, "私钥文件不存在") {
		t.Fatalf("missing key case: dom=%+v reason=%q err=%v", dom, reason, err)
	}
	// Disabled picked record.
	if err := db.Model(&models.Domain{}).Where("id = ?", wild.ID).Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	dom, reason, err = resolveCertDomainByID(db, wild.ID, "sub.example.com")
	if err != nil || dom != nil || !strings.Contains(reason, "已禁用") {
		t.Fatalf("disabled picked case: dom=%+v reason=%q err=%v", dom, reason, err)
	}
}

// Enabling with a picked cert_domain_id uses exactly that record even when
// name matching would pick a different (exact-name) record, and persists
// the pick so later syncs keep using it. Empty ID keeps legacy matching.
func TestApplySubscriptionNginxWithPickedCertID(t *testing.T) {
	tmpDir := t.TempDir()
	db, err := database.Init(filepath.Join(tmpDir, "panel.db"))
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}
	if err := database.Migrate(db); err != nil {
		t.Fatalf("database.Migrate: %v", err)
	}
	certFile := filepath.Join(tmpDir, "fullchain.pem")
	keyFile := filepath.Join(tmpDir, "key.pem")
	for _, p := range []string{certFile, keyFile} {
		if err := os.WriteFile(p, []byte("dummy"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	exact := models.Domain{Domain: "sub.example.com", Type: models.DomainTypeDirect, CertPath: certFile, KeyPath: keyFile, Enabled: true}
	wild := models.Domain{Domain: "example.com", Type: models.DomainTypeCDN, IsWildcard: true, CertPath: certFile, KeyPath: keyFile, Enabled: true}
	for _, d := range []*models.Domain{&exact, &wild} {
		if err := db.Create(d).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := upsertSettingKV(db, "sub_domain", "sub.example.com"); err != nil {
		t.Fatal(err)
	}
	gen := nginx.NewGenerator(filepath.Join(tmpDir, "conf.d"), filepath.Join(tmpDir, "stream.d"), filepath.Join(tmpDir, "nginx.conf"))
	gen.SetDB(db)
	gen.SetReloadCmd("true")
	gen.SetTestCmd("true")
	gen.SetPanelListen("127.0.0.1:8082")
	svc := NewSystemService(db, nil, gen)

	resp, err := svc.ApplySubscriptionNginx(wild.ID)
	if err != nil || !resp.Enabled || resp.MatchedCertDomain != "example.com" {
		t.Fatalf("apply with picked id: resp=%+v err=%v", resp, err)
	}
	if resp.StreamRoute != "sub.example.com -> 127.0.0.1:8443" || !strings.HasSuffix(resp.StreamConfigPath, nginx.StreamConfigFileName) {
		t.Fatalf("stream route/path missing in response: %+v", resp)
	}
	if streamBytes, err := os.ReadFile(resp.StreamConfigPath); err != nil || !strings.Contains(string(streamBytes), "sub.example.com 127.0.0.1:8443;") {
		t.Fatalf("stream file route: err=%v content=%s", err, streamBytes)
	}
	if got := models.GetSettingValue(db, "sub_cert_domain_id", ""); got != wild.ID {
		t.Fatalf("picked id not persisted: %q", got)
	}
	// Picked record that does not cover the domain fails and rolls back.
	other := models.Domain{Domain: "other.com", Type: models.DomainTypeDirect, CertPath: certFile, KeyPath: keyFile, Enabled: true}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplySubscriptionNginx(other.ID); err == nil || !strings.Contains(err.Error(), "不覆盖域名") {
		t.Fatalf("apply with non-covering id: err=%v", err)
	}
	if got := models.GetSettingValue(db, "sub_cert_domain_id", ""); got != wild.ID {
		t.Fatalf("picked id not rolled back: %q", got)
	}
	// Legacy no-ID path still works (uses persisted pick).
	resp, err = svc.ApplySubscriptionNginx("")
	if err != nil || resp.MatchedCertDomain != "example.com" {
		t.Fatalf("apply without id: resp=%+v err=%v", resp, err)
	}
}

// Enabling without stream_dir fails before writing the 8443 endpoint
// config and rolls the enabled flag back; a missing stream include in
// the main nginx.conf surfaces as a response warning, not silent success.
func TestApplySubscriptionNginxStreamPrereqs(t *testing.T) {
	tmpDir := t.TempDir()
	db, err := database.Init(filepath.Join(tmpDir, "panel.db"))
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}
	if err := database.Migrate(db); err != nil {
		t.Fatalf("database.Migrate: %v", err)
	}
	certFile := filepath.Join(tmpDir, "fullchain.pem")
	keyFile := filepath.Join(tmpDir, "key.pem")
	for _, p := range []string{certFile, keyFile} {
		if err := os.WriteFile(p, []byte("dummy"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dom := models.Domain{Domain: "sub.example.com", Type: models.DomainTypeDirect, CertPath: certFile, KeyPath: keyFile, Enabled: true}
	if err := db.Create(&dom).Error; err != nil {
		t.Fatal(err)
	}
	if err := upsertSettingKV(db, "sub_domain", "sub.example.com"); err != nil {
		t.Fatal(err)
	}

	noStream := nginx.NewGenerator(filepath.Join(tmpDir, "conf.d"), "", filepath.Join(tmpDir, "nginx.conf"))
	noStream.SetDB(db)
	noStream.SetReloadCmd("true")
	noStream.SetTestCmd("true")
	svc := NewSystemService(db, nil, noStream)
	if _, err := svc.ApplySubscriptionNginx(dom.ID); err == nil || !strings.Contains(err.Error(), "stream_dir 未配置") {
		t.Fatalf("apply without stream_dir: err=%v", err)
	}
	if models.GetSubNginxEnabled(db) {
		t.Fatalf("enabled flag not rolled back after stream_dir failure")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "conf.d", "sub.example.com.conf")); !os.IsNotExist(err) {
		t.Fatalf("endpoint config written despite stream_dir failure: %v", err)
	}

	gen := nginx.NewGenerator(filepath.Join(tmpDir, "conf.d"), filepath.Join(tmpDir, "stream.d"), filepath.Join(tmpDir, "nginx.conf"))
	gen.SetDB(db)
	gen.SetReloadCmd("true")
	gen.SetTestCmd("true")
	gen.SetStreamIncludeDumpFunc(func() ([]byte, error) {
		return []byte("http {}"), nil
	})
	svc = NewSystemService(db, nil, gen)
	resp, err := svc.ApplySubscriptionNginx(dom.ID)
	if err != nil || !resp.Enabled {
		t.Fatalf("apply with missing include: resp=%+v err=%v", resp, err)
	}
	if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "未检测到") || !strings.Contains(resp.Warnings[0], "stream { include") {
		t.Fatalf("include warning missing: %+v", resp.Warnings)
	}
}
