package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/database"
	"xray-panel-server/internal/models"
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
