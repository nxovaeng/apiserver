package service

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gorm.io/gorm"

	applogger "xray-panel-server/internal/logger"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/nginx"
)

// managedNginxSyncInfo reports what a managed-nginx sync produced.
type managedNginxSyncInfo struct {
	FrontMode        string
	SubConfigPath    string
	SubMatchedCert   string
	APIConfigPath    string
	APIMatchedCert   string
	StreamConfigPath string
	Warnings         []string
}

// managedNginxPlan is a complete desired managed file set for one
// front mode, assembled without writing anything: files to write
// (full content, managed header included), managed files to delete,
// and the NginxConfig rows that should exist afterwards. Assembling
// first is what lets the front-mode switch validate the new set
// (nginx -t on a staged copy) before replacing live files, and roll
// back to a snapshot when any step fails.
type managedNginxPlan struct {
	mode    models.FrontMode
	files   map[string]string
	deletes []string
	records []models.NginxConfig
	info    managedNginxSyncInfo
	// specs is the http-mode aggregated spec per lower-cased domain
	// (precheck preview); empty in stream mode.
	specs map[string]nginx.HTTPFrontSpec
}

func inboundEffectiveDomain(inb models.Inbound) string {
	if d := strings.TrimSpace(inb.ActualDomain); d != "" {
		return d
	}
	if inb.Domain != nil {
		return strings.TrimSpace(inb.Domain.Domain)
	}
	return ""
}

func hasInboundForDomain(inbounds []models.Inbound, targetDomain string) bool {
	for _, inb := range inbounds {
		if inb.Domain == nil {
			continue
		}
		if strings.EqualFold(inboundEffectiveDomain(inb), targetDomain) {
			return true
		}
	}
	return false
}

// syncManagedNginx regenerates the managed nginx file set for the
// current front mode, validates it, and optionally reloads nginx.
// strictTarget ("sub" / "api" / "speedtest") makes certificate
// resolution for that target a hard error instead of a warning, so
// enabling a proxy whose certificate is missing fails loudly and the
// caller can roll back the enable flag.
func syncManagedNginx(db *gorm.DB, nginxGen *nginx.ConfigGenerator, reload bool, strictTarget string) (managedNginxSyncInfo, error) {
	var info managedNginxSyncInfo
	if nginxGen == nil {
		return info, nil
	}
	mode := models.GetFrontMode(db)
	if _, ok := models.NormalizeFrontMode(string(mode)); !ok {
		return info, NewValidationError(fmt.Sprintf("无效的 front_mode %q，允许值: stream, http", mode))
	}
	plan, err := buildManagedNginxPlan(db, nginxGen, strictTarget, mode)
	if err != nil {
		return plan.info, err
	}
	if err := applyManagedNginxPlan(db, nginxGen, plan); err != nil {
		return plan.info, err
	}
	info = plan.info
	if err := nginxGen.TestConfig(); err != nil {
		return info, NewSystemCommandError("Nginx 配置校验失败 (nginx -t): "+err.Error(), err)
	}
	if mode == models.FrontModeStream {
		if warn := nginxGen.StreamIncludeWarning(); warn != "" {
			applogger.Warn("%s", warn)
			info.Warnings = append(info.Warnings, warn)
		}
	}
	if reload {
		if err := nginxGen.Reload(); err != nil {
			applogger.Warn("Failed to reload Nginx: %v", err)
		} else {
			applogger.Info("Nginx reloaded successfully")
		}
	}
	return info, nil
}

// buildManagedNginxPlan assembles the desired file set for mode
// without writing anything. Certificate resolution, same-domain
// rules, and location conflicts are all validated here, so a plan
// error means live files were never touched.
func buildManagedNginxPlan(db *gorm.DB, nginxGen *nginx.ConfigGenerator, strictTarget string, mode models.FrontMode) (*managedNginxPlan, error) {
	plan := &managedNginxPlan{
		mode:  mode,
		files: map[string]string{},
		specs: map[string]nginx.HTTPFrontSpec{},
	}
	plan.info.FrontMode = string(mode)
	plan.info.StreamConfigPath = nginxGen.StreamConfigPath()
	warn := func(msg string) {
		applogger.Warn("%s", msg)
		plan.info.Warnings = append(plan.info.Warnings, msg)
	}

	var inbounds []models.Inbound
	if err := db.Preload("Domain").Where("enabled = ?", true).Order("id ASC").Find(&inbounds).Error; err != nil {
		return plan, NewInternalError("Failed to load inbounds for Nginx sync", err)
	}

	// resolveEndpointCert resolves the certificate for a subscription
	// / API domain: a record picked in the UI (persisted
	// <target>_cert_domain_id) is authoritative and validated as-is;
	// otherwise match by domain name (exact, then wildcard). Returns
	// nil cert (with a warning recorded) when non-strict and nothing
	// usable exists.
	resolveEndpointCert := func(targetKey, domain, label string) (*models.Domain, error) {
		var certDom *models.Domain
		var reason string
		var err error
		if pickedID := strings.TrimSpace(models.GetSettingValue(db, targetKey+"_cert_domain_id", "")); pickedID != "" {
			certDom, reason, err = resolveCertDomainByID(db, pickedID, domain)
		} else {
			certDom, reason, err = findMatchingDomainCert(db, domain)
		}
		if err != nil {
			return nil, err
		}
		if certDom == nil {
			msg := "未找到匹配" + label + " " + domain + " 的有效 TLS 证书：" + reason
			if strictTarget == targetKey {
				return nil, NewValidationError(msg)
			}
			warn(msg)
			return nil, nil
		}
		return certDom, nil
	}

	subDomain := models.GetSubDomain(db)
	subPath := models.GetSubPath(db)
	subEnabled := models.GetSubNginxEnabled(db) && subDomain != ""
	apiDomain := models.GetAPIDomain(db)
	apiEnabled := models.GetAPINginxEnabled(db) && apiDomain != ""
	speedEnabled := models.GetSettingValue(db, "speedtest_enabled", "false") == "true"
	speedDomain := strings.TrimSpace(models.GetSettingValue(db, "speedtest_domain", ""))
	speedSubPath, speedSubErr := normalizeSpeedtestSubpath(models.GetSettingValue(db, "speedtest_subpath", "/speedtest"))
	speedFilePath := filepath.Join(nginxGen.SpeedtestFileDir(), "50mb.bin")
	panelDomains := nginxGen.DiscoverPanelDomains()

	if mode == models.FrontModeHTTP {
		err := plan.buildHTTP(db, nginxGen, strictTarget, inbounds, endpointSettings{
			subDomain: subDomain, subPath: subPath, subEnabled: subEnabled,
			apiDomain: apiDomain, apiEnabled: apiEnabled,
			speedEnabled: speedEnabled, speedDomain: speedDomain,
			speedSubPath: speedSubPath, speedSubErr: speedSubErr, speedFilePath: speedFilePath,
		}, panelDomains, resolveEndpointCert, warn)
		return plan, err
	}
	err := plan.buildStream(db, nginxGen, inbounds, endpointSettings{
		subDomain: subDomain, subPath: subPath, subEnabled: subEnabled,
		apiDomain: apiDomain, apiEnabled: apiEnabled,
		speedEnabled: speedEnabled, speedDomain: speedDomain,
		speedSubPath: speedSubPath, speedSubErr: speedSubErr, speedFilePath: speedFilePath,
	}, panelDomains, resolveEndpointCert, warn)
	return plan, err
}

type endpointSettings struct {
	subDomain, subPath string
	subEnabled         bool
	apiDomain          string
	apiEnabled         bool
	speedEnabled       bool
	speedDomain        string
	speedSubPath       string
	speedSubErr        error
	speedFilePath      string
}

type certResolver func(targetKey, domain, label string) (*models.Domain, error)

// buildStream assembles the stream-mode file set: endpoint servers
// on internal 8443, the stream SNI file, legacy node http file
// cleanup, and conversion of http-front aggregated files back to
// stream shape (panel location preserved, manual locations warned).
func (plan *managedNginxPlan) buildStream(db *gorm.DB, nginxGen *nginx.ConfigGenerator, inbounds []models.Inbound, ep endpointSettings, panelDomains map[string]nginx.PanelDiscovery, resolveEndpointCert certResolver, warn func(string)) error {
	// Stream SNI mode: one SNI can only go to one upstream, so a
	// subscription / API / speedtest domain must not share a node
	// domain. Http mode lifts this ban (location routing instead).
	if ep.speedEnabled && ep.speedDomain != "" && hasInboundForDomain(inbounds, ep.speedDomain) {
		return NewValidationError("测速域名 " + ep.speedDomain + " 与节点域名相同：stream SNI 模式下一个域名只能去一个地方，请给测速用单独的域名（或切换 http 前置模式同域名共存）")
	}

	standalone := make(map[string]nginx.EndpointProxySpec)
	resolveStandalone := func(targetKey, domain, label string) (*models.Domain, error) {
		if hasInboundForDomain(inbounds, domain) {
			return nil, NewValidationError(label + " " + domain + " 与节点域名相同：stream SNI 模式下一个域名只能去一个地方，请给" + label + "用单独的域名（或切换 http 前置模式同域名共存）")
		}
		return resolveEndpointCert(targetKey, domain, label)
	}
	if ep.subEnabled {
		certDom, err := resolveStandalone("sub", ep.subDomain, "订阅域名")
		if err != nil {
			return err
		}
		if certDom != nil {
			plan.info.SubMatchedCert = certDom.Domain
			k := strings.ToLower(ep.subDomain)
			spec := standalone[k]
			spec.Domain = ep.subDomain
			spec.CertPath = certDom.CertPath
			spec.KeyPath = certDom.KeyPath
			spec.SubPath = ep.subPath
			standalone[k] = spec
		}
	}
	if ep.apiEnabled {
		certDom, err := resolveStandalone("api", ep.apiDomain, "API 域名")
		if err != nil {
			return err
		}
		if certDom != nil {
			plan.info.APIMatchedCert = certDom.Domain
			k := strings.ToLower(ep.apiDomain)
			spec := standalone[k]
			spec.Domain = ep.apiDomain
			spec.CertPath = certDom.CertPath
			spec.KeyPath = certDom.KeyPath
			spec.ExposeAPI = true
			standalone[k] = spec
		}
	}

	// Panel domains discovered in aggregated http files must be
	// converted back: fold into the endpoint server when they share
	// its domain, into the speedtest server when they share that, or
	// render a standalone panel file. A panel domain equal to a node
	// domain cannot exist in stream mode at all. Non-aggregated
	// panel files are left untouched (existing behaviour).
	speedPanel := false
	panelFiles := map[string]nginx.PanelDiscovery{}
	for key, disc := range panelDomains {
		if !disc.Aggregated {
			continue
		}
		if hasInboundForDomain(inbounds, disc.Domain) {
			return NewValidationError("面板域名 " + disc.Domain + " 与节点域名相同：stream SNI 模式下一个域名只能去一个地方，切回 stream 前请先把面板改到单独域名")
		}
		if spec, ok := standalone[key]; ok {
			spec.Panel = true
			standalone[key] = spec
			continue
		}
		if ep.speedEnabled && strings.EqualFold(disc.Domain, ep.speedDomain) {
			speedPanel = true
			continue
		}
		panelFiles[key] = disc
	}

	// Speedtest origin: folded into the endpoint server when it
	// shares its domain, otherwise the standalone speedtest.conf.
	speedFolded := false
	if ep.speedEnabled && ep.speedDomain != "" {
		if ep.speedSubErr != nil {
			return ep.speedSubErr
		}
		if spec, ok := standalone[strings.ToLower(ep.speedDomain)]; ok {
			spec.SpeedtestSubPath = ep.speedSubPath
			spec.SpeedtestFilePath = ep.speedFilePath
			if speedPanel {
				spec.Panel = true
			}
			standalone[strings.ToLower(ep.speedDomain)] = spec
			speedFolded = true
		}
	}

	// Stream prerequisite before rendering anything else, so a
	// missing stream_dir fails before files change (certificate
	// errors above still report first).
	if err := nginxGen.ValidateStreamDir(); err != nil {
		return NewSystemCommandError(err.Error(), err)
	}

	desiredPaths := map[string]bool{}
	addFile := func(path, body string) {
		plan.files[path] = nginx.ManagedHeader + "\n" + body
		desiredPaths[path] = true
	}
	for _, spec := range standalone {
		body, err := nginxGen.RenderEndpointConfig(spec)
		if err != nil {
			return NewSystemCommandError("生成端点 Nginx 配置失败: "+err.Error(), err)
		}
		path := nginxGen.DomainConfigPath(spec.Domain)
		plan.warnManualLocationLoss(path, warn)
		addFile(path, body)
		plan.records = append(plan.records, models.NginxConfig{Domain: spec.Domain, ConfigPath: path, ConfigType: "endpoint", IsManaged: true})
	}
	if ep.subDomain != "" {
		if _, ok := standalone[strings.ToLower(ep.subDomain)]; ok {
			plan.info.SubConfigPath = nginxGen.DomainConfigPath(ep.subDomain)
		}
	}
	if ep.apiDomain != "" {
		if _, ok := standalone[strings.ToLower(ep.apiDomain)]; ok {
			plan.info.APIConfigPath = nginxGen.DomainConfigPath(ep.apiDomain)
		}
	}
	for _, disc := range panelFiles {
		certPath, keyPath := disc.CertPath, disc.KeyPath
		if certPath == "" || keyPath == "" {
			certDom, _, err := findMatchingDomainCert(db, disc.Domain)
			if err != nil {
				return err
			}
			if certDom == nil {
				return NewValidationError("面板域名 " + disc.Domain + " 缺少证书，无法生成 stream 模式面板配置")
			}
			certPath, keyPath = certDom.CertPath, certDom.KeyPath
		}
		body, err := nginxGen.RenderPanelConfig(disc.Domain, certPath, keyPath)
		if err != nil {
			return NewSystemCommandError("生成面板 Nginx 配置失败: "+err.Error(), err)
		}
		path := nginxGen.DomainConfigPath(disc.Domain)
		plan.warnManualLocationLoss(path, warn)
		addFile(path, body)
	}
	if ep.speedEnabled && ep.speedDomain != "" && !speedFolded {
		certPath, keyPath := resolveSpeedtestCert(db, ep.speedDomain)
		body := nginxGen.RenderSpeedtestConfig(ep.speedDomain, ep.speedSubPath, ep.speedFilePath, certPath, keyPath, speedPanel, false)
		addFile(nginxGen.SpeedtestConfigPath(), body)
	}

	// Deletions: stale endpoint rows, legacy per-domain http files
	// for node inbounds, aggregated http files no longer desired,
	// and the standalone speedtest file when folded/disabled.
	deleteSet := map[string]bool{}
	markDelete := func(path string) {
		if path == "" || desiredPaths[path] || deleteSet[path] {
			return
		}
		if nginxGen.IsManagedFile(path) {
			plan.warnManualLocationLoss(path, warn)
			deleteSet[path] = true
			plan.deletes = append(plan.deletes, path)
		}
	}
	var rows []models.NginxConfig
	if err := db.Where("config_type IN ?", []string{"subscription", "api", "endpoint"}).Find(&rows).Error; err == nil {
		for _, row := range rows {
			if _, keep := standalone[strings.ToLower(row.Domain)]; !keep {
				markDelete(row.ConfigPath)
			}
		}
	}
	for _, inb := range inbounds {
		if domain := inboundEffectiveDomain(inb); domain != "" {
			markDelete(nginxGen.DomainConfigPath(domain))
		}
	}
	for _, path := range nginxGen.ManagedConfDFiles() {
		if nginx.FileContainsMarker(path, nginx.HTTPFrontMarker) {
			markDelete(path)
		}
	}
	if speedFolded || !ep.speedEnabled || ep.speedDomain == "" {
		markDelete(nginxGen.SpeedtestConfigPath())
	}

	// Stream SNI file: node domains -> xray TCP ports, HTTP domains
	// -> internal 127.0.0.1:8443.
	exclude := make(map[string]bool)
	for _, inb := range inbounds {
		if d := inboundEffectiveDomain(inb); d != "" {
			exclude[strings.ToLower(d)] = true
		}
	}
	httpDomains := []string{}
	seenHTTP := map[string]bool{}
	addHTTP := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" || seenHTTP[strings.ToLower(d)] || exclude[strings.ToLower(d)] {
			return
		}
		seenHTTP[strings.ToLower(d)] = true
		httpDomains = append(httpDomains, d)
	}
	for _, spec := range standalone {
		addHTTP(spec.Domain)
	}
	if ep.subEnabled {
		addHTTP(ep.subDomain)
	}
	if ep.apiEnabled {
		addHTTP(ep.apiDomain)
	}
	if ep.speedEnabled {
		addHTTP(ep.speedDomain)
	}
	for _, disc := range panelDomains {
		addHTTP(disc.Domain)
	}
	for name := range nginxGen.ScanManagedServerNames(deleteSet) {
		addHTTP(name)
	}
	// Explicit sub/API domains must surface the SNI conflict even
	// though collect-style exclusion above dropped node domains:
	// resolveStandalone already rejected those, so httpDomains here
	// cannot collide with node routes.
	body, warnings, err := nginxGen.RenderStreamConfig(inbounds, httpDomains)
	if err != nil {
		return NewSystemCommandError("生成 Nginx stream 配置失败: "+err.Error(), err)
	}
	plan.info.Warnings = append(plan.info.Warnings, warnings...)
	addFile(nginxGen.StreamConfigPath(), body)
	plan.records = append(plan.records, models.NginxConfig{ConfigPath: nginxGen.StreamConfigPath(), ConfigType: "stream", IsManaged: true})
	sort.Strings(plan.deletes)
	return nil
}

// buildHTTP assembles the http-mode file set: one aggregated 443
// server per domain (node locations + subscription/API/panel/
// speedtest merged, same-domain coexistence allowed), stale managed
// files deleted, and the stream file reduced to manual map entries.
func (plan *managedNginxPlan) buildHTTP(db *gorm.DB, nginxGen *nginx.ConfigGenerator, strictTarget string, inbounds []models.Inbound, ep endpointSettings, panelDomains map[string]nginx.PanelDiscovery, resolveEndpointCert certResolver, warn func(string)) error {
	specs := map[string]*nginx.HTTPFrontSpec{}
	specCertDomain := map[string]string{}
	getSpec := func(domain string) *nginx.HTTPFrontSpec {
		k := strings.ToLower(domain)
		if spec, ok := specs[k]; ok {
			return spec
		}
		spec := &nginx.HTTPFrontSpec{Domain: domain}
		specs[k] = spec
		return spec
	}
	setCert := func(spec *nginx.HTTPFrontSpec, certPath, keyPath, certDomain string) error {
		if spec.CertPath == "" && spec.KeyPath == "" {
			spec.CertPath, spec.KeyPath = certPath, keyPath
			specCertDomain[strings.ToLower(spec.Domain)] = certDomain
			return nil
		}
		if spec.CertPath != certPath || spec.KeyPath != keyPath {
			return NewValidationError(fmt.Sprintf("域名 %s 的证书不一致：节点/端点解析到不同的证书文件（%s 与 %s），同一 443 server 只能用一张证书，请统一证书记录", spec.Domain, spec.CertPath, certPath))
		}
		return nil
	}

	// Node inbounds grouped by domain; certificate from the bound
	// domain record, falling back to name matching (wildcard record
	// covering the actual subdomain, cert_domain_id-style reuse).
	for _, inb := range inbounds {
		if inb.Domain == nil {
			continue
		}
		domain := inboundEffectiveDomain(inb)
		if domain == "" {
			continue
		}
		if inb.Port <= 0 {
			return NewValidationError(fmt.Sprintf("入站 %s 没有 TCP 端口，http 前置模式无法生成 location", inb.Tag))
		}
		certPath := strings.TrimSpace(inb.Domain.CertPath)
		keyPath := strings.TrimSpace(inb.Domain.KeyPath)
		certDomain := inb.Domain.Domain
		if certPath == "" || keyPath == "" {
			certDom, reason, err := findMatchingDomainCert(db, domain)
			if err != nil {
				return err
			}
			if certDom == nil {
				return NewValidationError(fmt.Sprintf("入站 %s 的域名 %s 没有可用证书：http 前置模式由 nginx 在 443 终结 TLS，需要该域名证书（%s）", inb.Tag, domain, reason))
			}
			certPath, keyPath, certDomain = certDom.CertPath, certDom.KeyPath, certDom.Domain
		}
		spec := getSpec(domain)
		if err := setCert(spec, certPath, keyPath, certDomain); err != nil {
			return err
		}
		spec.Inbounds = append(spec.Inbounds, inb)
	}

	mergeEndpoint := func(targetKey, domain, label string, apply func(spec *nginx.HTTPFrontSpec)) error {
		certDom, err := resolveEndpointCert(targetKey, domain, label)
		if err != nil {
			return err
		}
		existing := specs[strings.ToLower(domain)]
		if certDom == nil {
			if existing != nil && existing.CertPath != "" {
				warn(label + " " + domain + " 未匹配到独立证书记录，复用同域名 server 已有证书 " + specCertDomain[strings.ToLower(domain)])
				apply(existing)
				return nil
			}
			return nil // warning already recorded; location skipped
		}
		spec := getSpec(domain)
		if err := setCert(spec, certDom.CertPath, certDom.KeyPath, certDom.Domain); err != nil {
			return err
		}
		apply(spec)
		if targetKey == "sub" {
			plan.info.SubMatchedCert = certDom.Domain
		} else {
			plan.info.APIMatchedCert = certDom.Domain
		}
		return nil
	}
	if ep.subEnabled {
		if err := mergeEndpoint("sub", ep.subDomain, "订阅域名", func(spec *nginx.HTTPFrontSpec) {
			spec.SubPath = ep.subPath
		}); err != nil {
			return err
		}
		if spec := specs[strings.ToLower(ep.subDomain)]; spec != nil && spec.SubPath != "" {
			plan.info.SubConfigPath = nginxGen.DomainConfigPath(ep.subDomain)
			if plan.info.SubMatchedCert == "" {
				plan.info.SubMatchedCert = specCertDomain[strings.ToLower(ep.subDomain)]
			}
		}
	}
	if ep.apiEnabled {
		if err := mergeEndpoint("api", ep.apiDomain, "API 域名", func(spec *nginx.HTTPFrontSpec) {
			spec.ExposeAPI = true
		}); err != nil {
			return err
		}
		if spec := specs[strings.ToLower(ep.apiDomain)]; spec != nil && spec.ExposeAPI {
			plan.info.APIConfigPath = nginxGen.DomainConfigPath(ep.apiDomain)
			if plan.info.APIMatchedCert == "" {
				plan.info.APIMatchedCert = specCertDomain[strings.ToLower(ep.apiDomain)]
			}
		}
	}

	// Speedtest location merged into its domain's server.
	if ep.speedEnabled && ep.speedDomain != "" {
		if ep.speedSubErr != nil {
			return ep.speedSubErr
		}
		certPath, keyPath := resolveSpeedtestCert(db, ep.speedDomain)
		certDomain := ep.speedDomain
		if certPath == "" || keyPath == "" {
			if certDom, _, err := findMatchingDomainCert(db, ep.speedDomain); err == nil && certDom != nil {
				certPath, keyPath, certDomain = certDom.CertPath, certDom.KeyPath, certDom.Domain
			}
		}
		existing := specs[strings.ToLower(ep.speedDomain)]
		switch {
		case certPath != "" && keyPath != "":
			spec := getSpec(ep.speedDomain)
			if err := setCert(spec, certPath, keyPath, certDomain); err != nil {
				return err
			}
			spec.SpeedtestSubPath = ep.speedSubPath
			spec.SpeedtestFilePath = ep.speedFilePath
		case existing != nil && existing.CertPath != "":
			existing.SpeedtestSubPath = ep.speedSubPath
			existing.SpeedtestFilePath = ep.speedFilePath
		case strictTarget == "speedtest":
			return NewValidationError("测速域名 " + ep.speedDomain + " 没有可用证书：http 前置模式由 nginx 在 443 终结 TLS，请先给测速域名申请/上传证书")
		default:
			warn("测速域名 " + ep.speedDomain + " 没有可用证书，http 前置模式下测速 location 未生成")
		}
	}

	// Panel locations discovered from existing managed files.
	for _, disc := range panelDomains {
		spec := getSpec(disc.Domain)
		spec.Panel = true
		if disc.CertPath != "" && disc.KeyPath != "" {
			if spec.CertPath == "" {
				if err := setCert(spec, disc.CertPath, disc.KeyPath, disc.Domain); err != nil {
					return err
				}
			} else if spec.CertPath != disc.CertPath || spec.KeyPath != disc.KeyPath {
				warn("面板域名 " + disc.Domain + " 的旧证书与同域名 server 证书不一致，使用 server 证书 " + spec.CertPath)
			}
		}
		if spec.CertPath == "" {
			certDom, reason, err := findMatchingDomainCert(db, disc.Domain)
			if err != nil {
				return err
			}
			if certDom == nil {
				return NewValidationError("面板域名 " + disc.Domain + " 缺少证书，无法生成 http 前置面板配置：" + reason)
			}
			if err := setCert(spec, certDom.CertPath, certDom.KeyPath, certDom.Domain); err != nil {
				return err
			}
		}
	}

	// Drop specs that ended up with nothing to serve (e.g. endpoint
	// certificate missing in non-strict sync).
	for k, spec := range specs {
		if len(spec.Inbounds) == 0 && spec.SubPath == "" && !spec.ExposeAPI && !spec.Panel && spec.SpeedtestFilePath == "" {
			delete(specs, k)
		}
	}

	domains := make([]string, 0, len(specs))
	for _, spec := range specs {
		domains = append(domains, spec.Domain)
	}
	sort.Strings(domains)
	if conflicts := nginxGen.ManualSameDomain443Conflicts(domains); len(conflicts) > 0 {
		return NewValidationError(strings.Join(conflicts, "；"))
	}

	desiredPaths := map[string]bool{}
	for _, domain := range domains {
		spec := specs[strings.ToLower(domain)]
		body, warnings, err := nginxGen.RenderHTTPFrontConfig(*spec)
		if err != nil {
			return NewValidationError(err.Error())
		}
		plan.info.Warnings = append(plan.info.Warnings, warnings...)
		path := nginxGen.DomainConfigPath(domain)
		plan.files[path] = nginx.ManagedHeader + "\n" + body
		desiredPaths[path] = true
		plan.specs[strings.ToLower(domain)] = *spec
		plan.records = append(plan.records, models.NginxConfig{Domain: domain, ConfigPath: path, ConfigType: "http-front", IsManaged: true})
	}

	// Stale managed conf.d files (removed domains, stream-mode
	// endpoint/panel/speedtest files folded into specs) are deleted;
	// manual locations inside them are warned about, not kept, when
	// their domain no longer has a server.
	for _, path := range nginxGen.ManagedConfDFiles() {
		if desiredPaths[path] {
			continue
		}
		plan.warnManualLocationLoss(path, warn)
		plan.deletes = append(plan.deletes, path)
	}
	sort.Strings(plan.deletes)

	// Stream file: managed routes and the 443 server removed, manual
	// map entries preserved for switching back.
	if nginxGen.StreamDir() == "" {
		warn("nginx stream_dir 未配置，无法清理 stream 受管文件；若旧 stream 443 server 仍在加载，会与 http 443 冲突")
		plan.info.StreamConfigPath = ""
	} else {
		body, warnings, err := nginxGen.RenderStreamManualOnlyConfig()
		if err != nil {
			return NewSystemCommandError("生成 Nginx stream 配置失败: "+err.Error(), err)
		}
		plan.info.Warnings = append(plan.info.Warnings, warnings...)
		plan.files[nginxGen.StreamConfigPath()] = nginx.ManagedHeader + "\n" + body
		plan.records = append(plan.records, models.NginxConfig{ConfigPath: nginxGen.StreamConfigPath(), ConfigType: "stream", IsManaged: true})
	}
	return nil
}

// warnManualLocationLoss warns when replacing/deleting path would
// drop manual locations outside the managed markers.
func (plan *managedNginxPlan) warnManualLocationLoss(path string, warn func(string)) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if nginx.HasManualLocations(string(data)) {
		warn("文件 " + path + " 中的手动 location（标记外）在本次生成后将丢失，如需保留请先导出")
	}
}

// resolveSpeedtestCert preserves the legacy speedtest certificate
// lookup: exact domain record, then one-level wildcard record, cert
// and key files present (enabled flag not consulted, as before).
func resolveSpeedtestCert(db *gorm.DB, domain string) (string, string) {
	var dom models.Domain
	if err := db.Where("domain = ?", domain).First(&dom).Error; err == nil &&
		dom.CertPath != "" && dom.KeyPath != "" && fileExists(dom.CertPath) && fileExists(dom.KeyPath) {
		return dom.CertPath, dom.KeyPath
	}
	parts := strings.Split(domain, ".")
	if len(parts) > 2 {
		wildcard := "*." + strings.Join(parts[1:], ".")
		if err := db.Where("domain = ?", wildcard).First(&dom).Error; err == nil &&
			dom.CertPath != "" && dom.KeyPath != "" && fileExists(dom.CertPath) && fileExists(dom.KeyPath) {
			return dom.CertPath, dom.KeyPath
		}
	}
	return "", ""
}

// applyManagedNginxPlan writes the plan's files, deletes stale
// managed files, and reconciles NginxConfig rows. It refuses to
// overwrite a manual file that appeared after the plan was built.
func applyManagedNginxPlan(db *gorm.DB, nginxGen *nginx.ConfigGenerator, plan *managedNginxPlan) error {
	paths := make([]string, 0, len(plan.files))
	for path := range plan.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		content := plan.files[path]
		if existing, err := os.ReadFile(path); err == nil {
			if string(existing) == content {
				continue
			}
			if !nginxGen.IsManagedFile(path) {
				return NewSystemCommandError(fmt.Sprintf("文件 %s 已存在且不是面板受管文件，拒绝覆盖", path), nil)
			}
		}
		if dir := filepath.Dir(path); dir != "" {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return NewSystemCommandError("创建 Nginx 配置目录失败: "+err.Error(), err)
			}
		}
		if err := writeFileAtomically(path, []byte(content), 0644); err != nil {
			return NewSystemCommandError("写入 Nginx 配置失败 "+path+": "+err.Error(), err)
		}
	}
	for _, path := range plan.deletes {
		if _, desired := plan.files[path]; desired {
			continue
		}
		if !nginxGen.IsManagedFile(path) {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return NewSystemCommandError("删除旧 Nginx 配置失败 "+path+": "+err.Error(), err)
		}
	}
	return reconcileNginxRecords(db, plan)
}

// reconcileNginxRecords makes NginxConfig rows match the plan:
// desired rows upserted by path (clearing legacy inbound ties on
// aggregated files), stale managed-type rows and rows for deleted
// files removed.
func reconcileNginxRecords(db *gorm.DB, plan *managedNginxPlan) error {
	if db == nil {
		return nil
	}
	desiredPaths := map[string]bool{}
	for _, rec := range plan.records {
		desiredPaths[rec.ConfigPath] = true
	}
	var existing []models.NginxConfig
	if err := db.Find(&existing).Error; err != nil {
		return NewInternalError("Failed to load nginx config records", err)
	}
	deleteSet := map[string]bool{}
	for _, p := range plan.deletes {
		deleteSet[p] = true
	}
	managedTypes := map[string]bool{"subscription": true, "api": true, "endpoint": true, "http-front": true, "stream": true}
	byPath := map[string]*models.NginxConfig{}
	for i := range existing {
		row := &existing[i]
		if deleteSet[row.ConfigPath] || (managedTypes[row.ConfigType] && !desiredPaths[row.ConfigPath]) {
			if err := db.Delete(row).Error; err != nil {
				return NewInternalError("Failed to delete stale nginx config record", err)
			}
			continue
		}
		if desiredPaths[row.ConfigPath] {
			if _, dup := byPath[row.ConfigPath]; dup {
				if err := db.Delete(row).Error; err != nil {
					return NewInternalError("Failed to delete duplicate nginx config record", err)
				}
				continue
			}
			byPath[row.ConfigPath] = row
		}
	}
	for _, rec := range plan.records {
		if row, ok := byPath[rec.ConfigPath]; ok {
			row.InboundID = rec.InboundID
			row.Domain = rec.Domain
			row.ConfigType = rec.ConfigType
			row.IsManaged = true
			if err := db.Save(row).Error; err != nil {
				return NewInternalError("Failed to update nginx config record", err)
			}
			continue
		}
		row := rec
		if err := db.Create(&row).Error; err != nil {
			return NewInternalError("Failed to record nginx config", err)
		}
	}
	return nil
}
