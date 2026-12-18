package service

import (
	"context"
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/utils"
)

// Reload command presets offered by the UI. The nginx+xray preset is the
// default for new issuances: stream mode xray terminates TLS itself and
// only picks up a renewed certificate after a restart.
const (
	AcmeReloadNginxOnly    = "systemctl reload nginx"
	AcmeReloadNginxAndXray = "systemctl reload nginx; systemctl restart xray"
)

var acmeSlugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// --- account resolution -------------------------------------------------

func (s *DomainService) ensureDefaultAcmeAccount() (*models.AcmeAccount, error) {
	var acct models.AcmeAccount
	if err := s.db.Where("is_default = ?", true).First(&acct).Error; err == nil {
		return &acct, nil
	}
	acct = models.AcmeAccount{
		Name:      "默认帐户",
		Slug:      "default",
		CAServer:  "letsencrypt",
		IsDefault: true,
	}
	if err := s.db.Create(&acct).Error; err != nil {
		// Concurrent creation: re-read.
		var again models.AcmeAccount
		if err2 := s.db.Where("is_default = ?", true).First(&again).Error; err2 == nil {
			return &again, nil
		}
		return nil, NewInternalError("创建默认 ACME 帐户失败", err)
	}
	return &acct, nil
}

// accountDirs maps an account row to its on-disk homes. The default
// account keeps the historical layout untouched.
func (s *DomainService) accountDirs(acct *models.AcmeAccount) AcmeAccountDirs {
	if acct.IsDefault {
		return AcmeAccountDirs{IsDefault: true, CertHome: s.certDir()}
	}
	dir := filepath.Join(s.certDir(), "accounts", acct.Slug)
	return AcmeAccountDirs{ConfigHome: dir, CertHome: dir}
}

// resolveAcmeAccount accepts an account ID, a slug, or empty/"default".
func (s *DomainService) resolveAcmeAccount(idOrSlug string) (*models.AcmeAccount, AcmeAccountDirs, error) {
	key := strings.TrimSpace(idOrSlug)
	if key == "" || key == "default" {
		acct, err := s.ensureDefaultAcmeAccount()
		if err != nil {
			return nil, AcmeAccountDirs{}, err
		}
		return acct, s.accountDirs(acct), nil
	}
	var acct models.AcmeAccount
	if err := s.db.Where("id = ? OR slug = ?", key, key).First(&acct).Error; err != nil {
		return nil, AcmeAccountDirs{}, NewNotFoundError("ACME 帐户不存在: " + key)
	}
	if !acct.IsDefault && !acmeSlugRegex.MatchString(acct.Slug) {
		return nil, AcmeAccountDirs{}, NewValidationError("ACME 帐户 slug 无效: " + acct.Slug)
	}
	return &acct, s.accountDirs(&acct), nil
}

func deriveAcmeSlug(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	lastDash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if b.Len() > 0 && !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 32 {
		slug = strings.Trim(slug[:32], "-")
	}
	return slug
}

func (s *DomainService) toAcmeAccountDTO(acct models.AcmeAccount) dto.AcmeAccountDTO {
	dirs := s.accountDirs(&acct)
	configHome := dirs.ConfigHome
	if configHome == "" {
		configHome = s.certDir()
	}
	return dto.AcmeAccountDTO{
		ID:         acct.ID,
		Name:       acct.Name,
		Slug:       acct.Slug,
		CAServer:   acct.CAServer,
		Email:      acct.Email,
		IsDefault:  acct.IsDefault,
		CertCount:  countAcmeCertDirs(dirs.CertHome),
		ConfigHome: configHome,
		CertHome:   dirs.CertHome,
		CreatedAt:  acct.CreatedAt,
		UpdatedAt:  acct.UpdatedAt,
	}
}

func (s *DomainService) ListAcmeAccounts() (*dto.AcmeAccountListResponse, error) {
	if _, err := s.ensureDefaultAcmeAccount(); err != nil {
		return nil, err
	}
	var accounts []models.AcmeAccount
	if err := s.db.Order("is_default DESC, created_at ASC").Find(&accounts).Error; err != nil {
		return nil, NewInternalError("查询 ACME 帐户失败", err)
	}
	dtos := make([]dto.AcmeAccountDTO, len(accounts))
	for i, a := range accounts {
		dtos[i] = s.toAcmeAccountDTO(a)
	}
	return &dto.AcmeAccountListResponse{Accounts: dtos}, nil
}

func (s *DomainService) CreateAcmeAccount(req dto.CreateAcmeAccountRequest) (*dto.AcmeAccountDTO, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, NewValidationError("帐户名称不能为空")
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if slug == "" {
		slug = deriveAcmeSlug(name)
	}
	if slug == "default" || !acmeSlugRegex.MatchString(slug) {
		return nil, NewValidationError("帐户 slug 无效（小写字母/数字/连字符，1-32 位，不能为 default）: " + slug)
	}
	caServer := strings.ToLower(strings.TrimSpace(req.CAServer))
	if caServer == "" {
		caServer = "letsencrypt"
	}
	if caServer != "letsencrypt" && caServer != "zerossl" {
		return nil, NewValidationError("不支持的 CA 服务商，允许值: letsencrypt, zerossl")
	}
	email := strings.TrimSpace(req.Email)
	if email != "" && !strings.Contains(email, "@") {
		return nil, NewValidationError("邮箱格式无效: " + email)
	}
	var existing models.AcmeAccount
	if err := s.db.Where("slug = ?", slug).First(&existing).Error; err == nil {
		return nil, NewConflictError("帐户 slug 已存在: " + slug)
	}

	acct := models.AcmeAccount{Name: name, Slug: slug, CAServer: caServer, Email: email}
	dirs := s.accountDirs(&acct)
	if err := os.MkdirAll(dirs.ConfigHome, 0700); err != nil {
		return nil, NewInternalError("创建帐户目录失败", err)
	}
	_ = os.Chmod(filepath.Join(s.certDir(), "accounts"), 0700)
	_ = os.Chmod(dirs.ConfigHome, 0700)
	if err := s.db.Create(&acct).Error; err != nil {
		_ = os.Remove(dirs.ConfigHome)
		if isUniqueConstraintErr(err) {
			return nil, NewConflictError("帐户 slug 已存在: " + slug)
		}
		return nil, NewInternalError("创建 ACME 帐户失败", err)
	}
	d := s.toAcmeAccountDTO(acct)
	return &d, nil
}

func (s *DomainService) DeleteAcmeAccount(id string) (*dto.DeleteResponse, error) {
	acct, dirs, err := s.resolveAcmeAccount(id)
	if err != nil {
		return nil, err
	}
	if acct.IsDefault {
		return nil, NewValidationError("默认帐户不能删除")
	}
	if n := countAcmeCertDirs(dirs.CertHome); n > 0 {
		return nil, NewConflictError(fmt.Sprintf("帐户 %s 仍有 %d 张证书，请先在 acme 管理区逐个移除后再删帐户", acct.Name, n))
	}
	// Directory removal is fenced to cert_dir/accounts/<slug>.
	accountsRoot := filepath.Join(s.certDir(), "accounts")
	if filepath.Dir(dirs.ConfigHome) != accountsRoot || !acmeSlugRegex.MatchString(acct.Slug) {
		return nil, NewValidationError("帐户目录路径异常，拒绝删除: " + dirs.ConfigHome)
	}
	if err := s.db.Delete(&models.AcmeAccount{}, "id = ?", acct.ID).Error; err != nil {
		return nil, NewInternalError("删除 ACME 帐户失败", err)
	}
	s.removeAccountCron(dirs.ConfigHome)
	if err := os.RemoveAll(dirs.ConfigHome); err != nil {
		return nil, NewInternalError("帐户记录已删，但目录删除失败，请手动清理: "+dirs.ConfigHome, err)
	}
	return &dto.DeleteResponse{ID: acct.ID, Deleted: true}, nil
}

// countAcmeCertDirs counts renewal entries by scanning cert-home domain
// directories for their <domain>.conf (a .removed conf no longer counts).
func countAcmeCertDirs(certHome string) int {
	entries, err := os.ReadDir(certHome)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		base := strings.TrimSuffix(e.Name(), "_ecc")
		if fileExists(filepath.Join(certHome, e.Name(), base+".conf")) {
			n++
		}
	}
	return n
}

// --- acme.sh --list / domain conf parsing --------------------------------

type acmeListEntry struct {
	Domain    string
	KeyLength string
	SAN       string
	CA        string
	Created   string
	Renew     string
	IsECC     bool
}

// parseAcmeListRaw parses `acme.sh --list --listraw` output:
// Main_Domain|KeyLength|SAN_Domains|Profile|CA|Created|Renew with the
// key length quoted, e.g. example.com|"ec-256"|*.example.com||LetsEncrypt|...
func parseAcmeListRaw(output string) []acmeListEntry {
	var entries []acmeListEntry
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Main_Domain|") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 7 {
			continue
		}
		keyLen := strings.Trim(parts[1], "\"")
		entries = append(entries, acmeListEntry{
			Domain:    strings.TrimSpace(parts[0]),
			KeyLength: keyLen,
			SAN:       strings.TrimSpace(parts[2]),
			CA:        strings.TrimSpace(parts[4]),
			Created:   strings.TrimSpace(parts[5]),
			Renew:     strings.TrimSpace(parts[6]),
			IsECC:     strings.HasPrefix(strings.ToLower(keyLen), "ec"),
		})
	}
	return entries
}

// acmeDomainConfKeys is the whitelist read from a domain .conf. The file
// is shell-sourced by acme.sh and may sit next to credential material;
// we only ever read these keys and never execute the file.
var acmeDomainConfKeys = map[string]bool{
	"Le_Domain": true, "Le_Alt": true, "Le_Keylength": true, "Le_API": true,
	"Le_ReloadCmd": true, "Le_RealCertPath": true, "Le_RealKeyPath": true,
	"Le_RealCACertPath": true, "Le_RealFullChainPath": true,
	"Le_NextRenewTime": true, "Le_CertCreateTime": true,
	"Le_NextRenewTimeStr": true, "Le_CertCreateTimeStr": true,
}

func readAcmeDomainConf(path string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		eq := strings.Index(line, "=")
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		if !acmeDomainConfKeys[key] {
			continue
		}
		val := strings.TrimSpace(line[eq+1:])
		val = strings.Trim(val, "'\"")
		if acmeBase64ConfKeys[key] && val != "" {
			val = decodeAcmeBase64ConfValue(val)
		}
		out[key] = val
	}
	return out
}

// acmeBase64ConfKeys are the domain-conf keys acme.sh stores base64-encoded
// (its _BASE64_ENCODED_CFGS). Only Le_ReloadCmd is whitelisted for display
// today; the rest are listed so a future whitelist addition decodes too.
var acmeBase64ConfKeys = map[string]bool{
	"Le_ReloadCmd": true, "Le_PreHook": true, "Le_PostHook": true,
	"Le_RenewHook": true, "Le_Preferred_Chain": true,
}

// decodeAcmeBase64ConfValue unwraps acme.sh's marked base64 storage form
// (__ACME_BASE64__START_<b64>__ACME_BASE64__END_) and also accepts a bare
// base64 value. Anything that does not decode is returned unchanged so a
// plaintext or corrupt value is shown as-is instead of being swallowed.
func decodeAcmeBase64ConfValue(val string) string {
	inner := strings.Trim(val, "'\"")
	inner = strings.TrimPrefix(inner, "__ACME_BASE64__START_")
	inner = strings.TrimSuffix(inner, "__ACME_BASE64__END_")
	inner = strings.Trim(inner, "'\"")
	if decoded, err := base64.StdEncoding.DecodeString(inner); err == nil {
		return string(decoded)
	}
	return val
}

// acmeCertDirFor locates a domain's directory inside cert-home.
func acmeCertDirFor(certHome, domain string, isECC bool) string {
	candidates := []string{domain + "_ecc", domain}
	if !isECC {
		candidates = []string{domain, domain + "_ecc"}
	}
	for _, c := range candidates {
		dir := filepath.Join(certHome, c)
		if fileExists(filepath.Join(dir, domain+".conf")) {
			return dir
		}
	}
	return filepath.Join(certHome, candidates[0])
}

// acmeCAShortName mirrors acme.sh _getCAShortName for the CAs this panel
// can issue from; unknown API URLs pass through, empty means the old
// LetsEncrypt default.
func acmeCAShortName(api string) string {
	switch strings.ToLower(strings.TrimSpace(api)) {
	case "", "https://acme-v02.api.letsencrypt.org/directory":
		return "LetsEncrypt.org"
	case "https://acme.zerossl.com/v2/dv90":
		return "ZeroSSL.com"
	case "https://acme-staging-v02.api.letsencrypt.org/directory":
		return "LetsEncrypt.org_test"
	default:
		return api
	}
}

// acmeCertDTOFromConf builds one list row from a domain conf (whitelist
// keys only). List-derived fields (SAN/CA/created) win when present; the
// conf supplies them on the local-scan fallback path.
func acmeCertDTOFromConf(acctID, domain, dir string, isECC bool, conf map[string]string, e *acmeListEntry) dto.AcmeCertDTO {
	cert := dto.AcmeCertDTO{
		AccountID:     acctID,
		Domain:        domain,
		SANDomains:    conf["Le_Alt"],
		KeyLength:     conf["Le_Keylength"],
		IsECC:         isECC,
		CA:            acmeCAShortName(conf["Le_API"]),
		CreatedAt:     conf["Le_CertCreateTimeStr"],
		ReloadCmd:     conf["Le_ReloadCmd"],
		RealCertPath:  conf["Le_RealCertPath"],
		RealKeyPath:   conf["Le_RealKeyPath"],
		RealFullChain: conf["Le_RealFullChainPath"],
		CertDir:       dir,
		Status:        "acme_only",
	}
	if cert.CreatedAt == "" {
		if ts, err := strconv.ParseInt(conf["Le_CertCreateTime"], 10, 64); err == nil && ts > 0 {
			cert.CreatedAt = time.Unix(ts, 0).UTC().Format(time.RFC3339)
		}
	}
	if e != nil {
		cert.SANDomains, cert.KeyLength, cert.CA, cert.CreatedAt = e.SAN, e.KeyLength, e.CA, e.Created
	}
	if ts, err := strconv.ParseInt(conf["Le_NextRenewTime"], 10, 64); err == nil && ts > 0 {
		t := time.Unix(ts, 0)
		cert.NextRenewAt = &t
	}
	// Expiry from the issued fullchain on disk (real path preferred).
	expiryPath := cert.RealFullChain
	if expiryPath == "" || !fileExists(expiryPath) {
		expiryPath = filepath.Join(dir, "fullchain.cer")
	}
	if _, expiry, _, _, err := utils.ParseCertificateDetails(expiryPath); err == nil {
		cert.CertExpiryDate = &expiry
		days := int(time.Until(expiry).Hours() / 24)
		cert.DaysToExpiry = &days
	}
	return cert
}

// scanAcmeCertHome rebuilds the renewal list straight from the account's
// cert-home domain directories — the same source `acme.sh --list` itself
// scans — for when the acme.sh invocation fails (bad flag on an old/new
// build, broken install). A .removed conf no longer counts, matching
// --remove semantics. Error only when cert-home itself is unreadable.
func scanAcmeCertHome(acct *models.AcmeAccount, dirs AcmeAccountDirs) ([]dto.AcmeCertDTO, error) {
	entries, err := os.ReadDir(dirs.CertHome)
	if err != nil {
		return nil, err
	}
	certs := []dto.AcmeCertDTO{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		base := strings.TrimSuffix(e.Name(), "_ecc")
		dir := filepath.Join(dirs.CertHome, e.Name())
		confPath := filepath.Join(dir, base+".conf")
		if !fileExists(confPath) {
			continue
		}
		conf := readAcmeDomainConf(confPath)
		domain := conf["Le_Domain"]
		if domain == "" {
			domain = base
		}
		isECC := strings.HasSuffix(e.Name(), "_ecc") ||
			strings.HasPrefix(strings.ToLower(conf["Le_Keylength"]), "ec")
		certs = append(certs, acmeCertDTOFromConf(acct.ID, domain, dir, isECC, conf, nil))
	}
	return certs, nil
}

// listAcmeEntries returns the acme-side rows. On acme.sh failure it
// degrades to a local cert-home scan with a warning instead of an empty
// list; nil certs + warning means even the scan failed.
func (s *DomainService) listAcmeEntries(ctx context.Context, acct *models.AcmeAccount, dirs AcmeAccountDirs) ([]dto.AcmeCertDTO, []string) {
	output, _, runErr := s.acmeRunner.RunAccount(ctx, dirs, []string{"--list", "--listraw"}, nil)
	if runErr != nil {
		certs, scanErr := scanAcmeCertHome(acct, dirs)
		if scanErr != nil {
			return nil, []string{"读取 acme.sh 续期列表失败（acme.sh 未安装或不可用），本地扫描证书目录也失败: " +
				strings.TrimSpace(output) + " / " + scanErr.Error()}
		}
		return certs, []string{"acme.sh --list 执行失败，已降级为本地扫描证书目录生成列表（续期状态以 acme.sh 实际为准）: " +
			strings.TrimSpace(output)}
	}
	entries := parseAcmeListRaw(output)
	certs := make([]dto.AcmeCertDTO, 0, len(entries))
	for _, e := range entries {
		dir := acmeCertDirFor(dirs.CertHome, e.Domain, e.IsECC)
		conf := readAcmeDomainConf(filepath.Join(dir, e.Domain+".conf"))
		certs = append(certs, acmeCertDTOFromConf(acct.ID, e.Domain, dir, e.IsECC, conf, &e))
	}
	return certs, nil
}

// matchPanelDomain finds the panel Domain record for an acme main domain:
// exact, wildcard-stored (*.example.com), or cert_path inside the acme dir.
func matchPanelDomain(records []models.Domain, mainDomain, certDir string) *models.Domain {
	for i := range records {
		r := &records[i]
		base := strings.TrimPrefix(strings.ToLower(r.Domain), "*.")
		if base == strings.ToLower(mainDomain) {
			return r
		}
		if certDir != "" && r.CertPath != "" &&
			strings.HasPrefix(filepath.Clean(r.CertPath), filepath.Clean(certDir)+string(os.PathSeparator)) {
			return r
		}
	}
	return nil
}

func (s *DomainService) ListAcmeCerts(ctx context.Context, accountID string) (*dto.AcmeCertListResponse, error) {
	acct, dirs, err := s.resolveAcmeAccount(accountID)
	if err != nil {
		return nil, err
	}
	certs, warnings := s.listAcmeEntries(ctx, acct, dirs)

	var records []models.Domain
	if err := s.db.Order("created_at DESC").Find(&records).Error; err != nil {
		return nil, NewInternalError("查询域名记录失败", err)
	}
	matched := map[string]bool{}
	for i := range certs {
		if rec := matchPanelDomain(records, certs[i].Domain, certs[i].CertDir); rec != nil {
			certs[i].Status = "linked"
			certs[i].PanelDomainID = rec.ID
			certs[i].PanelDomain = rec.Domain
			matched[rec.ID] = true
		}
	}
	// Panel records with no acme entry: for the default account every
	// unmatched record counts (manual/upload certs live there); for an
	// extra account only records whose cert_path sits in its cert-home.
	accountsRoot := filepath.Join(s.certDir(), "accounts")
	for _, rec := range records {
		if matched[rec.ID] {
			continue
		}
		inAccounts := rec.CertPath != "" &&
			strings.HasPrefix(filepath.Clean(rec.CertPath), filepath.Clean(accountsRoot)+string(os.PathSeparator))
		if acct.IsDefault && inAccounts {
			continue
		}
		if !acct.IsDefault {
			inThis := rec.CertPath != "" &&
				strings.HasPrefix(filepath.Clean(rec.CertPath), filepath.Clean(dirs.CertHome)+string(os.PathSeparator))
			if !inThis {
				continue
			}
		}
		row := dto.AcmeCertDTO{
			AccountID:     acct.ID,
			Domain:        strings.TrimPrefix(rec.Domain, "*."),
			Status:        "panel_only",
			PanelDomainID: rec.ID,
			PanelDomain:   rec.Domain,
			RealFullChain: rec.CertPath,
			RealKeyPath:   rec.KeyPath,
		}
		if rec.CertPath != "" {
			if _, expiry, _, _, err := utils.ParseCertificateDetails(rec.CertPath); err == nil {
				row.CertExpiryDate = &expiry
				days := int(time.Until(expiry).Hours() / 24)
				row.DaysToExpiry = &days
			}
		}
		certs = append(certs, row)
	}
	sort.SliceStable(certs, func(i, j int) bool { return certs[i].Domain < certs[j].Domain })
	if certs == nil {
		certs = []dto.AcmeCertDTO{}
	}
	return &dto.AcmeCertListResponse{
		Account:  s.toAcmeAccountDTO(*acct),
		Certs:    certs,
		Warnings: warnings,
	}, nil
}

// --- remove / reload ------------------------------------------------------

// domainRecordReferences lists everything that still points at a panel
// Domain record: inbound bindings and the subscription/API cert picks.
func (s *DomainService) domainRecordReferences(panelID string) []string {
	var refs []string
	var inbounds []models.Inbound
	if err := s.db.Where("domain_id = ?", panelID).Find(&inbounds).Error; err == nil {
		for _, inb := range inbounds {
			refs = append(refs, "入站 "+inb.Tag)
		}
	}
	if models.GetSettingValue(s.db, "sub_cert_domain_id", "") == panelID {
		refs = append(refs, "订阅反代证书")
	}
	if models.GetSettingValue(s.db, "api_cert_domain_id", "") == panelID {
		refs = append(refs, "API 反代证书")
	}
	return refs
}

func (s *DomainService) findAcmeEntry(ctx context.Context, acct *models.AcmeAccount, dirs AcmeAccountDirs, domain string) (*dto.AcmeCertDTO, error) {
	certs, warnings := s.listAcmeEntries(ctx, acct, dirs)
	for i := range certs {
		if strings.EqualFold(certs[i].Domain, domain) {
			return &certs[i], nil
		}
	}
	// Degraded local-scan results still identify entries; only a hard
	// failure (nil certs) blocks remove/reload.
	if certs == nil && len(warnings) > 0 {
		return nil, NewSystemCommandError(warnings[0], fmt.Errorf("acme list failed"))
	}
	return nil, NewNotFoundError("acme.sh 续期列表中没有该域名: " + domain)
}

func (s *DomainService) RemoveAcmeCert(ctx context.Context, req dto.RemoveAcmeCertRequest) (*dto.RemoveAcmeCertResponse, error) {
	domain := strings.TrimPrefix(strings.TrimSpace(req.Domain), "*.")
	if !validateDomainFormat(domain) {
		return nil, NewValidationError("域名格式无效")
	}
	acct, dirs, err := s.resolveAcmeAccount(req.AccountID)
	if err != nil {
		return nil, err
	}
	entry, err := s.findAcmeEntry(ctx, acct, dirs, domain)
	if err != nil {
		return nil, err
	}

	var panelRec *models.Domain
	if req.DeletePanelRecord {
		var records []models.Domain
		_ = s.db.Find(&records).Error
		panelRec = matchPanelDomain(records, domain, entry.CertDir)
		if panelRec != nil {
			if refs := s.domainRecordReferences(panelRec.ID); len(refs) > 0 {
				return nil, NewConflictError(fmt.Sprintf(
					"域名记录 %s 仍被引用（%s），先解除引用再删记录；acme 续期未动",
					panelRec.Domain, strings.Join(refs, "、")))
			}
		}
	}

	args := []string{"--remove", "-d", domain}
	if entry.IsECC {
		args = append(args, "--ecc")
	}
	output, _, runErr := s.acmeRunner.RunAccount(ctx, dirs, args, nil)
	if runErr != nil {
		return nil, NewSystemCommandError("acme.sh --remove 失败: "+strings.TrimSpace(output), runErr)
	}

	resp := &dto.RemoveAcmeCertResponse{Domain: domain, Removed: true, Output: strings.TrimSpace(output)}

	if req.DeleteFiles {
		// Only paths inside this account's cert-home are ever deleted.
		certHome := filepath.Clean(dirs.CertHome)
		targets := []string{entry.CertDir, entry.RealCertPath, entry.RealKeyPath, entry.RealFullChain}
		for _, target := range targets {
			if target == "" {
				continue
			}
			clean := filepath.Clean(target)
			if clean == certHome || !strings.HasPrefix(clean, certHome+string(os.PathSeparator)) {
				continue
			}
			if err := os.RemoveAll(clean); err == nil {
				resp.FilesDeleted = true
			}
		}
	}

	if panelRec != nil {
		if err := s.db.Delete(&models.Domain{}, "id = ?", panelRec.ID).Error; err != nil {
			return nil, NewInternalError("acme 续期已移除，但面板域名记录删除失败", err)
		}
		resp.PanelRecordDeleted = true
	}
	return resp, nil
}

func (s *DomainService) UpdateAcmeReloadCmd(ctx context.Context, req dto.UpdateAcmeReloadCmdRequest) (*dto.UpdateAcmeReloadCmdResponse, error) {
	domain := strings.TrimPrefix(strings.TrimSpace(req.Domain), "*.")
	if !validateDomainFormat(domain) {
		return nil, NewValidationError("域名格式无效")
	}
	reloadCmd := strings.TrimSpace(req.ReloadCmd)
	if reloadCmd == "" {
		return nil, NewValidationError("reload 命令不能为空")
	}
	acct, dirs, err := s.resolveAcmeAccount(req.AccountID)
	if err != nil {
		return nil, err
	}
	entry, err := s.findAcmeEntry(ctx, acct, dirs, domain)
	if err != nil {
		return nil, err
	}
	conf := readAcmeDomainConf(filepath.Join(entry.CertDir, domain+".conf"))

	// --install-cert rewrites every Le_Real* key from its flags, so pass
	// the existing install paths back unchanged; omitted flags would
	// wipe them. It also copies the cert files and runs the reload
	// command once immediately.
	args := []string{"--install-cert", "-d", domain}
	if entry.IsECC {
		args = append(args, "--ecc")
	}
	if v := conf["Le_RealCertPath"]; v != "" {
		args = append(args, "--cert-file", v)
	}
	if v := conf["Le_RealKeyPath"]; v != "" {
		args = append(args, "--key-file", v)
	}
	if v := conf["Le_RealCACertPath"]; v != "" {
		args = append(args, "--ca-file", v)
	}
	if v := conf["Le_RealFullChainPath"]; v != "" {
		args = append(args, "--fullchain-file", v)
	}
	args = append(args, "--reloadcmd", reloadCmd)

	output, _, runErr := s.acmeRunner.RunAccount(ctx, dirs, args, nil)
	if runErr != nil {
		return nil, NewSystemCommandError("保存 reload 命令失败（--install-cert 会立即执行一次该命令）: "+strings.TrimSpace(output), runErr)
	}
	return &dto.UpdateAcmeReloadCmdResponse{
		Domain:    domain,
		ReloadCmd: reloadCmd,
		Output:    strings.TrimSpace(output),
	}, nil
}

// --- per-account cron -----------------------------------------------------

// ensureAccountCron makes sure a non-default account has its own renewal
// cron entry. acme.sh --install-cronjob refuses to add a second entry
// when any acme.sh --cron line already exists (the default account's),
// so after trying it we check the crontab ourselves and append a
// --config-home line if still missing. Returns a warning string when
// renewal cron could not be confirmed; issuance itself already succeeded.
func (s *DomainService) ensureAccountCron(ctx context.Context, acct *models.AcmeAccount, dirs AcmeAccountDirs) string {
	current, err := s.crontabList()
	if err != nil {
		return "无法读取 crontab，该帐户证书可能不会自动续期，请手动添加 cron: " + s.accountCronLine(acct, dirs)
	}
	if cronHasConfigHome(current, dirs.ConfigHome) {
		return ""
	}
	// Fresh machines: let acme.sh install its entry (it carries
	// --config-home because the runner passes it).
	_, _, _ = s.acmeRunner.RunAccount(ctx, dirs, []string{"--install-cronjob"}, nil)
	current, err = s.crontabList()
	if err == nil && cronHasConfigHome(current, dirs.ConfigHome) {
		return ""
	}
	line := s.accountCronLine(acct, dirs)
	next := strings.TrimRight(current, "\n")
	if next != "" {
		next += "\n"
	}
	next += line + "\n"
	if err := s.crontabInstall(next); err != nil {
		return "写入 crontab 失败，该帐户证书可能不会自动续期，请手动添加 cron: " + line
	}
	return ""
}

func cronHasConfigHome(crontab, configHome string) bool {
	for _, line := range strings.Split(crontab, "\n") {
		if strings.Contains(line, "--cron") && strings.Contains(line, "--config-home") &&
			strings.Contains(line, configHome) {
			return true
		}
	}
	return false
}

func (s *DomainService) accountCronLine(acct *models.AcmeAccount, dirs AcmeAccountDirs) string {
	bin, home := s.acmeBinAndHome()
	h := fnv.New32a()
	_, _ = h.Write([]byte(acct.Slug))
	sum := h.Sum32()
	minute := sum % 60
	hour := (sum / 60) % 6
	return fmt.Sprintf("%d %d,%d,%d,%d * * * \"%s\" --cron --home \"%s\" --config-home \"%s\" > /dev/null",
		minute, hour, hour+6, hour+12, hour+18, bin, home, dirs.ConfigHome)
}

func (s *DomainService) acmeBinAndHome() (string, string) {
	candidates := []string{filepath.Join(s.certDir(), "acme.sh")}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".acme.sh", "acme.sh"))
	}
	candidates = append(candidates, "/root/.acme.sh/acme.sh")
	for _, c := range candidates {
		if fileExists(c) {
			return c, resolveAcmeHomeDir(c)
		}
	}
	if p, err := exec.LookPath("acme.sh"); err == nil {
		return p, resolveAcmeHomeDir(p)
	}
	return filepath.Join(s.certDir(), "acme.sh"), s.certDir()
}

func (s *DomainService) removeAccountCron(configHome string) {
	current, err := s.crontabList()
	if err != nil || !cronHasConfigHome(current, configHome) {
		return
	}
	var kept []string
	for _, line := range strings.Split(current, "\n") {
		if strings.Contains(line, "--cron") && strings.Contains(line, "--config-home") &&
			strings.Contains(line, configHome) {
			continue
		}
		kept = append(kept, line)
	}
	_ = s.crontabInstall(strings.Join(kept, "\n"))
}

func (s *DomainService) crontabList() (string, error) {
	if s.crontabListFn != nil {
		return s.crontabListFn()
	}
	out, err := exec.Command("crontab", "-l").CombinedOutput()
	if err != nil {
		if strings.Contains(strings.ToLower(string(out)), "no crontab") {
			return "", nil
		}
		return "", err
	}
	return string(out), nil
}

func (s *DomainService) crontabInstall(content string) error {
	if s.crontabInstallFn != nil {
		return s.crontabInstallFn(content)
	}
	cmd := exec.Command("crontab", "-")
	cmd.Stdin = strings.NewReader(content)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("crontab install: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
