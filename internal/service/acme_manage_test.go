package service_test

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/service"
)

func writeAcmeConfFixture(t *testing.T, certHome, domain string, ecc bool, extra map[string]string) string {
	t.Helper()
	dirName := domain
	if ecc {
		dirName = domain + "_ecc"
	}
	dir := filepath.Join(certHome, dirName)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		"Le_Domain='" + domain + "'",
		"Le_Alt='*." + domain + "'",
		"Le_Keylength='ec-256'",
		"Le_NextRenewTime='1893456000'",
		"SAVED_CF_Token='should-never-leak'",
	}
	for k, v := range extra {
		lines = append(lines, k+"='"+v+"'")
	}
	if err := os.WriteFile(filepath.Join(dir, domain+".conf"), []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAcmeAccountSlugAndLifecycle(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	svc := service.NewDomainService(db, cfg)

	// Default account is created lazily and keeps the historical layout.
	accounts, err := svc.ListAcmeAccounts()
	if err != nil || len(accounts.Accounts) != 1 || !accounts.Accounts[0].IsDefault ||
		accounts.Accounts[0].Slug != "default" || accounts.Accounts[0].CertHome != cfg.Nginx.CertDir {
		t.Fatalf("default account: %+v err=%v", accounts, err)
	}
	if _, err := svc.DeleteAcmeAccount(accounts.Accounts[0].ID); err == nil {
		t.Fatal("default account must not be deletable")
	}

	for _, bad := range []string{"../etc", "a/b", "Default", "-x", strings.Repeat("a", 33)} {
		if _, err := svc.CreateAcmeAccount(dto.CreateAcmeAccountRequest{Name: "x", Slug: bad}); err == nil {
			t.Fatalf("slug %q must be rejected", bad)
		}
	}
	if _, err := svc.CreateAcmeAccount(dto.CreateAcmeAccountRequest{Name: "中文帐户"}); err == nil {
		t.Fatal("non-ascii name without slug must ask for a slug")
	}

	acct, err := svc.CreateAcmeAccount(dto.CreateAcmeAccountRequest{
		Name: "CF Second", CAServer: "zerossl", Email: "ops@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if acct.Slug != "cf-second" || acct.IsDefault {
		t.Fatalf("derived slug: %+v", acct)
	}
	wantDir := filepath.Join(cfg.Nginx.CertDir, "accounts", "cf-second")
	if acct.ConfigHome != wantDir || acct.CertHome != wantDir {
		t.Fatalf("account dirs: %+v want %s", acct, wantDir)
	}
	if info, err := os.Stat(wantDir); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("account dir perms: %v %v", info, err)
	}
	if _, err := svc.CreateAcmeAccount(dto.CreateAcmeAccountRequest{Name: "dup", Slug: "cf-second"}); err == nil {
		t.Fatal("duplicate slug must conflict")
	}

	// Deletion refused while certs remain, allowed after cleanup, and
	// the directory is removed.
	writeAcmeConfFixture(t, wantDir, "keep.example.com", true, nil)
	if _, err := svc.DeleteAcmeAccount(acct.ID); err == nil {
		t.Fatal("account with certs must not be deletable")
	}
	if err := os.RemoveAll(filepath.Join(wantDir, "keep.example.com_ecc")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteAcmeAccount(acct.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wantDir); !os.IsNotExist(err) {
		t.Fatalf("account dir should be gone, stat err=%v", err)
	}
}

func TestAcmeCertListMergeAndConfParsing(t *testing.T) {
	db, cfg, tmpDir := setupTestEnv(t)
	svc := service.NewDomainService(db, cfg)
	reloadB64 := base64.StdEncoding.EncodeToString([]byte("systemctl reload nginx; systemctl restart xray"))
	realFull := filepath.Join(tmpDir, "ssl", "fullchain.pem")
	dir := writeAcmeConfFixture(t, cfg.Nginx.CertDir, "example.com", true, map[string]string{
		"Le_ReloadCmd":         reloadB64,
		"Le_RealFullChainPath": realFull,
		"Le_RealKeyPath":       filepath.Join(tmpDir, "ssl", "key.pem"),
	})
	writeAcmeConfFixture(t, cfg.Nginx.CertDir, "orphan.example.com", true, nil)

	runner := &fakeAcmeRunner{certDir: cfg.Nginx.CertDir, listOut: strings.Join([]string{
		"Main_Domain|KeyLength|SAN_Domains|Profile|CA|Created|Renew",
		`example.com|"ec-256"|*.example.com||LetsEncrypt|2026-01-01T00:00:00Z|2026-03-01T00:00:00Z`,
		`orphan.example.com|"2048"|||ZeroSSL|2026-01-02T00:00:00Z|2026-03-02T00:00:00Z`,
	}, "\n")}
	svc.SetAcmeRunner(runner)

	// Panel records: wildcard-stored linked + manual panel-only.
	if err := db.Create(&models.Domain{
		Domain: "*.example.com", Type: models.DomainTypeDirect, IsWildcard: true,
		CertPath: filepath.Join(dir, "fullchain.cer"), KeyPath: filepath.Join(dir, "example.com.key"),
		Enabled: true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.Domain{
		Domain: "manual.example.com", Type: models.DomainTypeDirect,
		CertPath: filepath.Join(tmpDir, "manual.pem"), KeyPath: filepath.Join(tmpDir, "manual.key"),
		Enabled: true,
	}).Error; err != nil {
		t.Fatal(err)
	}

	res, err := svc.ListAcmeCerts(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	// acme.sh's raw-list flag is --listraw; --raw is rejected on a real
	// box ("Unknown parameter: --raw", v0.3.9 field report).
	foundList := false
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "--list" {
			foundList = true
			if strings.Join(call, " ") != "--list --listraw" {
				t.Fatalf("list args: %v", call)
			}
		}
	}
	if !foundList {
		t.Fatal("--list not called")
	}
	byDomain := map[string]dto.AcmeCertDTO{}
	for _, c := range res.Certs {
		byDomain[c.Domain] = c
		if strings.Contains(c.ReloadCmd, "should-never-leak") {
			t.Fatal("credential leaked into DTO")
		}
	}
	linked := byDomain["example.com"]
	if linked.Status != "linked" || !linked.IsECC || linked.PanelDomain != "*.example.com" ||
		linked.ReloadCmd != "systemctl reload nginx; systemctl restart xray" ||
		linked.RealFullChain != realFull || linked.NextRenewAt == nil || linked.NextRenewAt.Unix() != 1893456000 {
		t.Fatalf("linked row: %+v", linked)
	}
	if byDomain["orphan.example.com"].Status != "acme_only" || byDomain["orphan.example.com"].IsECC {
		t.Fatalf("orphan row: %+v", byDomain["orphan.example.com"])
	}
	if byDomain["manual.example.com"].Status != "panel_only" {
		t.Fatalf("panel-only row: %+v", byDomain["manual.example.com"])
	}
}

func TestAcmeRemoveReferenceGuardAndFileFence(t *testing.T) {
	db, cfg, tmpDir := setupTestEnv(t)
	svc := service.NewDomainService(db, cfg)
	outside := filepath.Join(tmpDir, "outside-fullchain.pem")
	if err := os.WriteFile(outside, []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	dir := writeAcmeConfFixture(t, cfg.Nginx.CertDir, "example.com", true, map[string]string{
		"Le_RealFullChainPath": outside,
	})
	runner := &fakeAcmeRunner{certDir: cfg.Nginx.CertDir, out: "removed",
		listOut: "Main_Domain|KeyLength|SAN_Domains|Profile|CA|Created|Renew\n" +
			`example.com|"ec-256"|*.example.com||LetsEncrypt|2026-01-01T00:00:00Z|2026-03-01T00:00:00Z`}
	svc.SetAcmeRunner(runner)

	rec := models.Domain{Domain: "*.example.com", Type: models.DomainTypeDirect, IsWildcard: true,
		CertPath: filepath.Join(dir, "fullchain.cer"), KeyPath: filepath.Join(dir, "example.com.key"), Enabled: true}
	if err := db.Create(&rec).Error; err != nil {
		t.Fatal(err)
	}
	inb := models.Inbound{Tag: "vless-xhttp", Protocol: models.ProtocolVLESS, Transport: "xhttp", Port: 8443, DomainID: rec.ID}
	if err := db.Create(&inb).Error; err != nil {
		t.Fatal(err)
	}

	// Referenced: refuse before touching acme.
	if _, err := svc.RemoveAcmeCert(context.Background(), dto.RemoveAcmeCertRequest{
		Domain: "example.com", DeletePanelRecord: true, DeleteFiles: true,
	}); err == nil || !strings.Contains(err.Error(), "vless-xhttp") {
		t.Fatalf("expected reference refusal naming inbound, got %v", err)
	}
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "--remove" {
			t.Fatal("--remove must not run when references block panel deletion")
		}
	}

	// Unbind, then remove: panel record + in-cert-home files go, the
	// outside real path stays.
	if err := db.Model(&models.Inbound{}).Where("id = ?", inb.ID).Update("domain_id", "").Error; err != nil {
		t.Fatal(err)
	}
	res, err := svc.RemoveAcmeCert(context.Background(), dto.RemoveAcmeCertRequest{
		Domain: "example.com", DeletePanelRecord: true, DeleteFiles: true,
	})
	if err != nil || !res.Removed || !res.PanelRecordDeleted || !res.FilesDeleted {
		t.Fatalf("remove: %+v err=%v", res, err)
	}
	var count int64
	db.Model(&models.Domain{}).Where("id = ?", rec.ID).Count(&count)
	if count != 0 {
		t.Fatal("panel record should be deleted")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("cert dir inside cert-home should be deleted")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("real path outside cert-home must be preserved")
	}
	foundRemove := false
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "--remove" {
			foundRemove = true
			if strings.Join(call, " ") != "--remove -d example.com --ecc" {
				t.Fatalf("remove args: %v", call)
			}
		}
	}
	if !foundRemove {
		t.Fatal("--remove not called")
	}
}

func TestAcmeReloadCmdSavePreservesRealPaths(t *testing.T) {
	db, cfg, tmpDir := setupTestEnv(t)
	svc := service.NewDomainService(db, cfg)
	realCert := filepath.Join(tmpDir, "ssl", "cert.pem")
	realKey := filepath.Join(tmpDir, "ssl", "key.pem")
	realFull := filepath.Join(tmpDir, "ssl", "fullchain.pem")
	writeAcmeConfFixture(t, cfg.Nginx.CertDir, "example.com", true, map[string]string{
		"Le_RealCertPath": realCert, "Le_RealKeyPath": realKey, "Le_RealFullChainPath": realFull,
	})
	runner := &fakeAcmeRunner{certDir: cfg.Nginx.CertDir, out: "ok",
		listOut: "Main_Domain|KeyLength|SAN_Domains|Profile|CA|Created|Renew\n" +
			`example.com|"ec-256"|||LetsEncrypt|2026-01-01T00:00:00Z|2026-03-01T00:00:00Z`}
	svc.SetAcmeRunner(runner)

	res, err := svc.UpdateAcmeReloadCmd(context.Background(), dto.UpdateAcmeReloadCmdRequest{
		Domain: "example.com", ReloadCmd: service.AcmeReloadNginxAndXray,
	})
	if err != nil || res.ReloadCmd != service.AcmeReloadNginxAndXray {
		t.Fatalf("reload save: %+v err=%v", res, err)
	}
	var installCall []string
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "--install-cert" {
			installCall = call
		}
	}
	joined := strings.Join(installCall, " ")
	for _, want := range []string{
		"--install-cert -d example.com --ecc",
		"--cert-file " + realCert, "--key-file " + realKey, "--fullchain-file " + realFull,
		"--reloadcmd " + service.AcmeReloadNginxAndXray,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("install-cert args missing %q: %s", want, joined)
		}
	}
	if _, err := svc.UpdateAcmeReloadCmd(context.Background(), dto.UpdateAcmeReloadCmdRequest{
		Domain: "example.com", ReloadCmd: "  ",
	}); err == nil {
		t.Fatal("empty reload cmd must be rejected")
	}
}

func TestAcmeIssueAccountIsolationAndCron(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	svc := service.NewDomainService(db, cfg)
	runner := &fakeAcmeRunner{certDir: cfg.Nginx.CertDir, out: "issued"}
	svc.SetAcmeRunner(runner)

	crontab := "17 3,9,15,21 * * * \"/root/.acme.sh\"/acme.sh --cron --home \"/root/.acme.sh\" > /dev/null\n"
	svc.SetCrontabFuncs(
		func() (string, error) { return crontab, nil },
		func(content string) error { crontab = content; return nil },
	)

	acct, err := svc.CreateAcmeAccount(dto.CreateAcmeAccountRequest{Name: "CF2", Slug: "cf2", Email: "ops@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.IssueCertificate(context.Background(), dto.IssueCertRequest{
		AccountID: acct.ID, Domain: "second.example.com", Provider: "cf", CFToken: "tok2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.AccountID != acct.ID || len(res.Warnings) != 0 {
		t.Fatalf("issue response: %+v", res)
	}
	wantDir := filepath.Join(cfg.Nginx.CertDir, "accounts", "cf2")
	if !strings.HasPrefix(res.Domain.CertPath, wantDir) {
		t.Fatalf("cert must land in account cert-home: %s", res.Domain.CertPath)
	}
	last := runner.accounts[len(runner.accounts)-1]
	if last.IsDefault || last.ConfigHome != wantDir || last.CertHome != wantDir {
		t.Fatalf("runner account dirs: %+v", last)
	}
	// Default reload preset = nginx reload + xray restart (cfg reload
	// cmd is "true" in the test env and is kept as the first half).
	foundReload := false
	for _, call := range runner.calls {
		for i, a := range call {
			if a == "--reloadcmd" && i+1 < len(call) {
				foundReload = true
				if call[i+1] != "true; systemctl restart xray" {
					t.Fatalf("default reload preset: %q", call[i+1])
				}
			}
		}
	}
	if !foundReload {
		t.Fatal("issue must pass --reloadcmd")
	}
	// Cron: default entry preserved, account entry appended once.
	if !strings.Contains(crontab, "--home \"/root/.acme.sh\" > /dev/null") {
		t.Fatalf("default cron entry lost:\n%s", crontab)
	}
	if strings.Count(crontab, "--config-home \""+wantDir+"\"") != 1 {
		t.Fatalf("account cron entry count wrong:\n%s", crontab)
	}
	if _, err := svc.IssueCertificate(context.Background(), dto.IssueCertRequest{
		AccountID: acct.ID, Domain: "second.example.com", Provider: "cf", CFToken: "tok2",
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(crontab, "--config-home \""+wantDir+"\"") != 1 {
		t.Fatalf("account cron entry duplicated:\n%s", crontab)
	}

	// Default account issue stays in cert_dir root.
	res2, err := svc.IssueCertificate(context.Background(), dto.IssueCertRequest{
		Domain: "first.example.com", Provider: "cf", CFToken: "tok1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res2.Domain.CertPath, "accounts") {
		t.Fatalf("default account cert path changed: %s", res2.Domain.CertPath)
	}
}

// When `acme.sh --list` fails (e.g. Unknown parameter on a mismatched
// build), the list degrades to scanning cert-home domain confs instead
// of going blank; three-state panel matching still applies.
func TestAcmeCertListLocalScanFallback(t *testing.T) {
	db, cfg, tmpDir := setupTestEnv(t)
	svc := service.NewDomainService(db, cfg)
	reloadB64 := base64.StdEncoding.EncodeToString([]byte("systemctl reload nginx; systemctl restart xray"))
	dir := writeAcmeConfFixture(t, cfg.Nginx.CertDir, "example.com", true, map[string]string{
		"Le_API":               "https://acme-v02.api.letsencrypt.org/directory",
		"Le_CertCreateTimeStr": "2026-01-01T00:00:00Z",
		"Le_ReloadCmd":         reloadB64,
		"Le_RealFullChainPath": filepath.Join(tmpDir, "ssl", "fullchain.pem"),
		"Le_RealKeyPath":       filepath.Join(tmpDir, "ssl", "key.pem"),
	})
	writeAcmeConfFixture(t, cfg.Nginx.CertDir, "orphan.example.com", false, map[string]string{
		"Le_Keylength": "2048",
		"Le_API":       "https://acme.zerossl.com/v2/DV90",
	})
	// A removed entry (conf renamed away) must not reappear.
	removed := writeAcmeConfFixture(t, cfg.Nginx.CertDir, "gone.example.com", true, nil)
	if err := os.Rename(filepath.Join(removed, "gone.example.com.conf"),
		filepath.Join(removed, "gone.example.com.conf.removed")); err != nil {
		t.Fatal(err)
	}

	runner := &fakeAcmeRunner{certDir: cfg.Nginx.CertDir, listFail: true}
	svc.SetAcmeRunner(runner)
	if err := db.Create(&models.Domain{
		Domain: "*.example.com", Type: models.DomainTypeDirect, IsWildcard: true,
		CertPath: filepath.Join(dir, "fullchain.cer"), KeyPath: filepath.Join(dir, "example.com.key"),
		Enabled: true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.Domain{
		Domain: "manual.example.com", Type: models.DomainTypeDirect,
		CertPath: filepath.Join(tmpDir, "manual.pem"), KeyPath: filepath.Join(tmpDir, "manual.key"),
		Enabled: true,
	}).Error; err != nil {
		t.Fatal(err)
	}

	res, err := svc.ListAcmeCerts(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "本地扫描") ||
		!strings.Contains(res.Warnings[0], "Unknown parameter") {
		t.Fatalf("degraded warning: %v", res.Warnings)
	}
	byDomain := map[string]dto.AcmeCertDTO{}
	for _, c := range res.Certs {
		byDomain[c.Domain] = c
		if strings.Contains(c.ReloadCmd, "should-never-leak") {
			t.Fatal("credential leaked into DTO")
		}
	}
	linked := byDomain["example.com"]
	if linked.Status != "linked" || !linked.IsECC || linked.SANDomains != "*.example.com" ||
		linked.KeyLength != "ec-256" || linked.CA != "LetsEncrypt.org" ||
		linked.CreatedAt != "2026-01-01T00:00:00Z" ||
		linked.ReloadCmd != "systemctl reload nginx; systemctl restart xray" ||
		linked.CertDir != dir || linked.NextRenewAt == nil || linked.NextRenewAt.Unix() != 1893456000 {
		t.Fatalf("scan linked row: %+v", linked)
	}
	orphan := byDomain["orphan.example.com"]
	if orphan.Status != "acme_only" || orphan.IsECC || orphan.CA != "ZeroSSL.com" || orphan.KeyLength != "2048" {
		t.Fatalf("scan orphan row: %+v", orphan)
	}
	if byDomain["manual.example.com"].Status != "panel_only" {
		t.Fatalf("panel-only row: %+v", byDomain["manual.example.com"])
	}
	if _, ok := byDomain["gone.example.com"]; ok {
		t.Fatal("removed entry must not reappear via scan")
	}

	// Scan itself impossible (cert-home gone): hard failure warning, and
	// panel-only rows still list.
	cfg.Nginx.CertDir = filepath.Join(tmpDir, "no-such-dir")
	res, err = svc.ListAcmeCerts(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "本地扫描证书目录也失败") {
		t.Fatalf("hard-failure warning: %v", res.Warnings)
	}
	for _, c := range res.Certs {
		if c.Status != "panel_only" {
			t.Fatalf("only panel-only rows expected, got %+v", c)
		}
	}
}

// acme.sh stores Le_ReloadCmd as __ACME_BASE64__START_<b64>__ACME_BASE64__END_
// (field report v0.3.10: the marked string was shown undecoded). Bare
// base64 also decodes; plaintext and corrupt values pass through unchanged.
func TestAcmeReloadCmdBase64Forms(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	svc := service.NewDomainService(db, cfg)
	cases := map[string]struct{ stored, want string }{
		"marked.example.com": {
			"__ACME_BASE64__START_L3Vzci9sb2NhbC9iaW4vcmVsb2FkLXNlcnZpY2VzLnNo__ACME_BASE64__END_",
			"/usr/local/bin/reload-services.sh",
		},
		"bare.example.com": {
			base64.StdEncoding.EncodeToString([]byte("systemctl reload nginx")),
			"systemctl reload nginx",
		},
		"plain.example.com": {
			"/usr/local/bin/reload-services.sh",
			"/usr/local/bin/reload-services.sh",
		},
		"broken.example.com": {
			"__ACME_BASE64__START_!!!not-base64!!!__ACME_BASE64__END_",
			"__ACME_BASE64__START_!!!not-base64!!!__ACME_BASE64__END_",
		},
	}
	for domain, c := range cases {
		writeAcmeConfFixture(t, cfg.Nginx.CertDir, domain, true, map[string]string{
			"Le_ReloadCmd": c.stored,
		})
	}
	svc.SetAcmeRunner(&fakeAcmeRunner{certDir: cfg.Nginx.CertDir, listFail: true})
	res, err := svc.ListAcmeCerts(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	byDomain := map[string]string{}
	for _, c := range res.Certs {
		byDomain[c.Domain] = c.ReloadCmd
	}
	for domain, c := range cases {
		if byDomain[domain] != c.want {
			t.Fatalf("%s reload: got %q want %q", domain, byDomain[domain], c.want)
		}
	}
}
