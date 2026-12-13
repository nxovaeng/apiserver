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
	if err != nil || dom != nil || !strings.Contains(reason, "没有 sub.example.com 或 *.example.com 的记录") {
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
}
