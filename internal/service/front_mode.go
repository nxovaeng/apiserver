package service

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"gorm.io/gorm"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/nginx"
	"xray-panel-server/internal/xray"
)

// restartXrayService restarts the xray unit; a var so switch
// transaction tests can inject success/failure.
var restartXrayService = func() error {
	if out, err := exec.Command("systemctl", "restart", "xray").CombinedOutput(); err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%s: %w", msg, err)
		}
		return err
	}
	return nil
}

// frontModeMu serializes precheck/switch so a switch never races a
// second switch or a precheck reading a half-swapped file set.
var frontModeMu sync.Mutex

// GetFrontModeStatus reports configured/applied mode and the
// precheck for switching to the other mode.
func (s *SystemService) GetFrontModeStatus() (*dto.FrontModeStatusResponse, error) {
	current := models.GetFrontMode(s.db)
	applied := GetAppliedFrontMode(s.db)
	other := models.FrontModeHTTP
	if current == models.FrontModeHTTP {
		other = models.FrontModeStream
	}
	precheck, err := s.PrecheckFrontMode(string(other))
	if err != nil {
		return nil, err
	}
	return &dto.FrontModeStatusResponse{
		FrontMode:        string(current),
		AppliedFrontMode: string(applied),
		Dirty:            current != applied,
		Precheck:         precheck,
		// Judged against the current mode: a non-root xray that
		// cannot read the keys is broken right now in stream mode,
		// even though the bundled precheck targets the other mode.
		XrayServiceUser: s.xrayServiceUserStatus(current),
	}, nil
}

// PrecheckFrontMode builds the structured migration report for
// switching to target, without changing anything.
func (s *SystemService) PrecheckFrontMode(targetRaw string) (*dto.FrontModePrecheckReport, error) {
	target, ok := models.NormalizeFrontMode(targetRaw)
	if !ok {
		return nil, NewValidationError("无效的 front_mode，允许值: stream, http")
	}
	frontModeMu.Lock()
	defer frontModeMu.Unlock()
	return s.precheckFrontModeLocked(target), nil
}

func (s *SystemService) precheckFrontModeLocked(target models.FrontMode) *dto.FrontModePrecheckReport {
	current := models.GetFrontMode(s.db)
	applied := GetAppliedFrontMode(s.db)
	report := &dto.FrontModePrecheckReport{
		CurrentMode:   string(current),
		AppliedMode:   string(applied),
		TargetMode:    string(target),
		AlreadyInMode: target == current && target == applied,
		Checks:        []dto.FrontModeCheck{},
		Warnings:      []string{},
		Errors:        []string{},
		Domains:       []dto.FrontModeDomainPreview{},
		Files: dto.FrontModeFileChanges{
			Create: []string{}, Update: []string{}, Delete: []string{},
		},
	}
	add := func(key, status, message string, details ...string) {
		if details == nil {
			details = []string{}
		}
		report.Checks = append(report.Checks, dto.FrontModeCheck{
			Key: key, Status: status, Message: message, Details: details,
		})
		switch status {
		case "warning":
			report.Warnings = append(report.Warnings, message)
			report.Warnings = append(report.Warnings, details...)
		case "error":
			report.Errors = append(report.Errors, message)
			report.Errors = append(report.Errors, details...)
		}
	}

	if report.AlreadyInMode {
		add("target_mode", "ok", "已处于 "+string(target)+" 模式，无需切换")
	} else {
		add("target_mode", "ok", fmt.Sprintf("将从 %s 切换到 %s 模式（已应用模式 %s）", current, target, applied))
	}
	if s.nginxGen == nil {
		add("nginx", "error", "nginx 生成器未配置，无法切换前置模式")
		report.OK = false
		return report
	}
	nginxGen := s.nginxGen

	var inbounds []models.Inbound
	_ = s.db.Preload("Domain").Order("id ASC").Find(&inbounds).Error
	var enabled []models.Inbound
	for _, inb := range inbounds {
		if inb.Enabled {
			enabled = append(enabled, inb)
		}
	}
	subDomain := models.GetSubDomain(s.db)
	subPath := models.GetSubPath(s.db)
	subEnabled := models.GetSubNginxEnabled(s.db) && subDomain != ""
	apiDomain := models.GetAPIDomain(s.db)
	apiEnabled := models.GetAPINginxEnabled(s.db) && apiDomain != ""
	speedEnabled := models.GetSettingValue(s.db, "speedtest_enabled", "false") == "true"
	speedDomain := strings.TrimSpace(models.GetSettingValue(s.db, "speedtest_domain", ""))
	panelDomains := nginxGen.DiscoverPanelDomains()

	nodeDomains := map[string]bool{}
	for _, inb := range enabled {
		if d := inboundEffectiveDomain(inb); d != "" && inb.DomainID != "" {
			nodeDomains[strings.ToLower(d)] = true
		}
	}

	// --- certificates -------------------------------------------------
	{
		var errs, warns, oks []string
		certWord := "nginx 在 443 终结 TLS 需要域名证书"
		if target == models.FrontModeStream {
			certWord = "xray 自终结 TLS 需要域名证书"
		}
		for _, inb := range inbounds {
			if inb.DomainID == "" {
				continue
			}
			domain := inboundEffectiveDomain(inb)
			label := fmt.Sprintf("入站 %s（%s）", inb.Tag, domain)
			if inb.Domain == nil {
				if inb.Enabled {
					errs = append(errs, label+"绑定的域名记录不存在")
				} else {
					warns = append(warns, label+"绑定的域名记录不存在（已停用）")
				}
				continue
			}
			if inboundCertUsable(s.db, inb) {
				if inb.Enabled {
					oks = append(oks, label+"证书齐全")
				}
				continue
			}
			if inb.Enabled {
				errs = append(errs, label+"无可用证书："+certWord)
			} else {
				warns = append(warns, label+"无可用证书（已停用，启用前需补证书）")
			}
		}
		endpointCert := func(targetKey, domain, label string) {
			certDom, _ := endpointCertDomain(s.db, targetKey, domain)
			if certDom != nil {
				oks = append(oks, label+" "+domain+" 证书齐全（"+certDom.Domain+"）")
				return
			}
			if target == models.FrontModeHTTP && nodeDomains[strings.ToLower(domain)] {
				oks = append(oks, label+" "+domain+" 与节点同域名，复用同 server 证书")
				return
			}
			warns = append(warns, label+" "+domain+" 未找到可用证书，该 location 将被跳过")
		}
		if subEnabled {
			endpointCert("sub", subDomain, "订阅域名")
		}
		if apiEnabled {
			endpointCert("api", apiDomain, "API 域名")
		}
		if speedEnabled && speedDomain != "" {
			if certPath, _ := resolveSpeedtestCert(s.db, speedDomain); certPath != "" {
				oks = append(oks, "测速域名 "+speedDomain+" 证书齐全")
			} else if target == models.FrontModeHTTP && nodeDomains[strings.ToLower(speedDomain)] {
				oks = append(oks, "测速域名 "+speedDomain+" 与节点同域名，复用同 server 证书")
			} else {
				warns = append(warns, "测速域名 "+speedDomain+" 未找到可用证书，测速 location 将被跳过")
			}
		}
		for domain, panel := range panelDomains {
			if panel.CertPath == "" || !fileExists(panel.CertPath) {
				warns = append(warns, "面板域名 "+domain+" 证书缺失")
			}
		}
		switch {
		case len(errs) > 0:
			add("certificates", "error", "绑域名入站证书不齐全", append(errs, warns...)...)
		case len(warns) > 0:
			add("certificates", "warning", "证书有缺口（不阻断切换）", warns...)
		default:
			add("certificates", "ok", "绑域名入站与端点证书齐全", oks...)
		}
	}

	// --- location prefix conflicts ------------------------------------
	{
		byDomain := map[string][]nginx.LocationEntry{}
		var errs []string
		for _, inb := range enabled {
			if inb.DomainID == "" {
				continue
			}
			entry, err := nginx.InboundLocationEntry(inb)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			domain := strings.ToLower(inboundEffectiveDomain(inb))
			byDomain[domain] = append(byDomain[domain], entry)
		}
		if subEnabled {
			domain := strings.ToLower(subDomain)
			byDomain[domain] = append(byDomain[domain], nginx.LocationEntry{
				Prefix: subPath + "/", Label: "订阅 location",
			})
		}
		if apiEnabled {
			domain := strings.ToLower(apiDomain)
			byDomain[domain] = append(byDomain[domain], nginx.LocationEntry{
				Prefix: "/api/v1/", Label: "API location",
			})
		}
		if speedEnabled && speedDomain != "" {
			sub, err := normalizeSpeedtestSubpath(models.GetSettingValue(s.db, "speedtest_subpath", "/speedtest"))
			if err == nil {
				domain := strings.ToLower(speedDomain)
				byDomain[domain] = append(byDomain[domain], nginx.LocationEntry{
					Prefix: sub + "/50mb.bin", Label: "测速 location", Exact: true,
				})
			}
		}
		domains := make([]string, 0, len(byDomain))
		for d := range byDomain {
			domains = append(domains, d)
		}
		sort.Strings(domains)
		for _, d := range domains {
			if err := nginx.CheckLocationPrefixConflicts(byDomain[d]); err != nil {
				errs = append(errs, d+": "+err.Error())
			}
		}
		if target == models.FrontModeStream {
			// Prefix conflicts only bite in http mode; report as
			// warning so a later switch back is not a surprise.
			if len(errs) > 0 {
				add("location_prefix_conflicts", "warning", "存在 path/serviceName 前缀冲突（stream 模式不影响，http 模式会被拒绝）", errs...)
			} else {
				add("location_prefix_conflicts", "ok", "path/serviceName 无前缀冲突")
			}
		} else if len(errs) > 0 {
			add("location_prefix_conflicts", "error", "path/serviceName 前缀冲突，http 模式拒绝生成", errs...)
		} else {
			add("location_prefix_conflicts", "ok", "path/serviceName 无前缀冲突")
		}
	}

	// --- same-domain sharing ------------------------------------------
	{
		var shared []string
		if subEnabled && nodeDomains[strings.ToLower(subDomain)] {
			shared = append(shared, "订阅域名 "+subDomain)
		}
		if apiEnabled && nodeDomains[strings.ToLower(apiDomain)] {
			shared = append(shared, "API 域名 "+apiDomain)
		}
		if speedEnabled && speedDomain != "" && nodeDomains[strings.ToLower(speedDomain)] {
			shared = append(shared, "测速域名 "+speedDomain)
		}
		for domain := range panelDomains {
			if nodeDomains[strings.ToLower(domain)] {
				shared = append(shared, "面板域名 "+domain)
			}
		}
		sort.Strings(shared)
		switch {
		case len(shared) == 0:
			add("same_domain", "ok", "订阅/API/面板/测速域名与节点域名不重叠")
		case target == models.FrontModeHTTP:
			add("same_domain", "ok", "同域名共存（http 模式合并为同一 server 的 location）", shared...)
		default:
			add("same_domain", "error", "stream SNI 模式下订阅/API/面板/测速域名不能与节点同名", shared...)
		}
	}

	// --- manual config --------------------------------------------------
	allDomains := []string{}
	for d := range nodeDomains {
		allDomains = append(allDomains, d)
	}
	if subEnabled {
		allDomains = append(allDomains, subDomain)
	}
	if apiEnabled {
		allDomains = append(allDomains, apiDomain)
	}
	if speedEnabled && speedDomain != "" {
		allDomains = append(allDomains, speedDomain)
	}
	for d := range panelDomains {
		allDomains = append(allDomains, d)
	}
	if target == models.FrontModeHTTP {
		if conflicts := nginxGen.ManualSameDomain443Conflicts(allDomains); len(conflicts) > 0 {
			add("manual_http_443", "error", "手动同域名 443 server 冲突，拒绝接管", conflicts...)
		} else {
			add("manual_http_443", "ok", "无手动同域名 443 server 冲突")
		}
		if entries := nginxGen.ManualStreamEntries(); len(entries) > 0 {
			add("stream_manual_entries", "warning",
				"stream 手动 map 条目将保留在文件中，但 http 模式下无 stream server 引用、不会生效", entries...)
		} else {
			add("stream_manual_entries", "ok", "无手动 stream map 条目")
		}
	} else {
		manual := nginxGen.ManualLocationPrefixes()
		if len(manual) > 0 {
			var details []string
			paths := make([]string, 0, len(manual))
			for p := range manual {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				details = append(details, p+": "+strings.Join(manual[p], ", "))
			}
			add("manual_location_loss", "warning",
				"切回 stream 后标记外手动 location 将丢失，如需保留请先导出", details...)
		} else {
			add("manual_location_loss", "ok", "无标记外手动 location")
		}
	}

	// --- 443 listener conflicts (mode-inverted) -------------------------
	// Config scan expands includes recursively (sites-enabled/*
	// included) and reports file:line; the live socket query then
	// confirms who actually holds 443 right now. Current-mode nginx
	// occupancy is expected and never reported as a conflict.
	{
		conflicts, scanWarnings := nginxGen.Listen443Scan(target)
		if len(conflicts) > 0 {
			add("listen_443_conflicts", "error",
				"443 监听冲突（按 "+string(target)+" 模式口径，含 include 递归扫描）", append(conflicts, scanWarnings...)...)
		} else if len(scanWarnings) > 0 {
			add("listen_443_conflicts", "warning",
				"443 配置扫描未发现确定冲突，但有未确定项（应用时以 nginx -t 兜底校验）", scanWarnings...)
		} else if target == models.FrontModeHTTP {
			add("listen_443_conflicts", "ok", "443 口径：http server 持有 443，无 stream/mail 443 冲突（手动 http 443 站点可共存，include 已递归扫描）")
		} else {
			add("listen_443_conflicts", "ok", "443 口径：stream server 独占 443，无手动 http 443 冲突（include 已递归扫描）")
		}
		probe := nginxGen.Probe443Listeners()
		status, message, details := nginx.Assess443Listeners(probe, applied, target, !report.AlreadyInMode, conflicts, scanWarnings)
		add("listen_443_live", status, message, details...)
		if target == models.FrontModeStream {
			if problem := nginxGen.StreamDirProblem(); problem != "" {
				add("stream_dir", "error", problem)
			} else {
				add("stream_dir", "ok", "stream_dir 可用: "+nginxGen.StreamDir())
			}
		}
	}

	// --- nginx modules ----------------------------------------------------
	// Capability-based, not substring-based: grpc is built in by
	// default with http_v2 and never listed separately in configure
	// arguments, and a dynamic stream module needs load_module.
	// See nginx.CheckFrontModeModules.
	{
		version, err := nginxGen.NginxVersion()
		firstLine := strings.TrimSpace(strings.SplitN(version, "\n", 2)[0])
		if err != nil && strings.TrimSpace(version) == "" {
			add("nginx_module", "error", "无法运行 nginx -V 检测模块: "+err.Error())
		} else {
			check := nginxGen.CheckFrontModeModules(target, version)
			add("nginx_module", check.Status, check.Message, append(check.Details, firstLine)...)
		}
	}

	// --- staged nginx -t availability --------------------------------------
	if skipped, reason := nginxGen.FileSetValidationSkipped(); skipped {
		add("nginx_config_test", "warning", "切换前暂存 nginx -t 将被跳过: "+reason)
	} else {
		add("nginx_config_test", "ok", "切换前将暂存组装候选文件集并运行 nginx -t，失败不改动现网文件")
	}

	// --- target plan + file/domain preview ----------------------------------
	plan, planErr := buildManagedNginxPlan(s.db, nginxGen, "", target)
	if planErr != nil {
		add("nginx_plan", "error", "目标模式 nginx 文件集生成失败: "+planErr.Error())
	} else {
		if len(plan.info.Warnings) > 0 {
			add("nginx_plan", "warning", "目标模式 nginx 文件集可生成（有警告）", plan.info.Warnings...)
		} else {
			add("nginx_plan", "ok", "目标模式 nginx 文件集可生成")
		}
		for path, content := range plan.files {
			existing, err := os.ReadFile(path)
			switch {
			case err != nil:
				report.Files.Create = append(report.Files.Create, path)
			case string(existing) != content:
				report.Files.Update = append(report.Files.Update, path)
			}
		}
		for _, path := range plan.deletes {
			if _, err := os.Stat(path); err == nil {
				if _, desired := plan.files[path]; !desired {
					report.Files.Delete = append(report.Files.Delete, path)
				}
			}
		}
		sort.Strings(report.Files.Create)
		sort.Strings(report.Files.Update)
		sort.Strings(report.Files.Delete)
		report.Domains = frontModeDomainPreview(target, plan, enabled, subEnabled, subDomain, subPath,
			apiEnabled, apiDomain, speedEnabled, speedDomain, panelDomains, nginxGen)
	}

	// --- xray service user / certificate key readability -------------------
	// Stream mode: xray terminates TLS and must read the private
	// keys; a non-root unit (hand-installed xray-core) dies with
	// permission denied. Block up front with the one-click fix.
	{
		status, message, details := s.xrayServiceUserCheck(target)
		add("xray_service_user", status, message, details...)
	}

	// --- xray config generation ----------------------------------------------
	if _, _, err := s.generateXrayConfigForMode(target); err != nil {
		add("xray_config", "error", "目标模式 Xray 配置生成失败: "+err.Error())
	} else {
		add("xray_config", "ok", "目标模式 Xray 配置可生成（切换时还会跑 xray -test 校验）")
	}

	report.OK = len(report.Errors) == 0
	return report
}

// inboundCertUsable mirrors the generators' certificate resolution
// for a domain-bound inbound: the bound record's files, else a
// matching (exact/wildcard) record for the effective domain.
func inboundCertUsable(db *gorm.DB, inb models.Inbound) bool {
	if inb.Domain != nil && inb.Domain.CertPath != "" && inb.Domain.KeyPath != "" &&
		fileExists(inb.Domain.CertPath) && fileExists(inb.Domain.KeyPath) {
		return true
	}
	certDom, _, err := findMatchingDomainCert(db, inboundEffectiveDomain(inb))
	return err == nil && certDom != nil
}

// endpointCertDomain resolves a subscription/API certificate the
// same way the managed sync does (picked cert_domain_id first).
func endpointCertDomain(db *gorm.DB, targetKey, domain string) (*models.Domain, string) {
	if pickedID := strings.TrimSpace(models.GetSettingValue(db, targetKey+"_cert_domain_id", "")); pickedID != "" {
		certDom, reason, err := resolveCertDomainByID(db, pickedID, domain)
		if err != nil {
			return nil, err.Error()
		}
		return certDom, reason
	}
	certDom, reason, err := findMatchingDomainCert(db, domain)
	if err != nil {
		return nil, err.Error()
	}
	return certDom, reason
}

func frontModeDomainPreview(target models.FrontMode, plan *managedNginxPlan, enabled []models.Inbound,
	subEnabled bool, subDomain, subPath string, apiEnabled bool, apiDomain string,
	speedEnabled bool, speedDomain string, panelDomains map[string]nginx.PanelDiscovery,
	nginxGen *nginx.ConfigGenerator) []dto.FrontModeDomainPreview {
	manual := nginxGen.ManualLocationPrefixes()
	manualDomains := map[string]bool{}
	for path := range manual {
		base := strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".conf")
		manualDomains[strings.ToLower(base)] = true
	}
	out := []dto.FrontModeDomainPreview{}
	if target == models.FrontModeHTTP {
		keys := make([]string, 0, len(plan.specs))
		for k := range plan.specs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			spec := plan.specs[k]
			preview := dto.FrontModeDomainPreview{
				Domain:          spec.Domain,
				CertPath:        spec.CertPath,
				Locations:       []dto.FrontModeLocationPreview{},
				ManualLocations: manualDomains[k],
			}
			for _, inb := range spec.Inbounds {
				entry, err := nginx.InboundLocationEntry(inb)
				if err != nil {
					continue
				}
				preview.Locations = append(preview.Locations, dto.FrontModeLocationPreview{
					Prefix: entry.Prefix, Kind: strings.ToLower(string(inb.Transport)), Label: entry.Label,
				})
			}
			if spec.SubPath != "" {
				preview.Locations = append(preview.Locations, dto.FrontModeLocationPreview{
					Prefix: spec.SubPath + "/", Kind: "subscription", Label: "订阅",
				})
			}
			if spec.ExposeAPI {
				preview.Locations = append(preview.Locations, dto.FrontModeLocationPreview{
					Prefix: "/api/v1/", Kind: "api", Label: "API",
				})
			}
			if spec.SpeedtestSubPath != "" {
				preview.Locations = append(preview.Locations, dto.FrontModeLocationPreview{
					Prefix: spec.SpeedtestSubPath + "/50mb.bin", Kind: "speedtest", Label: "测速",
				})
			}
			if spec.Panel {
				preview.Locations = append(preview.Locations, dto.FrontModeLocationPreview{
					Prefix: "/", Kind: "panel", Label: "面板",
				})
			}
			out = append(out, preview)
		}
		return out
	}
	// Stream preview: SNI routes.
	byDomain := map[string]*dto.FrontModeDomainPreview{}
	get := func(domain string) *dto.FrontModeDomainPreview {
		k := strings.ToLower(domain)
		if p, ok := byDomain[k]; ok {
			return p
		}
		p := &dto.FrontModeDomainPreview{
			Domain: domain, Locations: []dto.FrontModeLocationPreview{},
			ManualLocations: manualDomains[k],
		}
		byDomain[k] = p
		return p
	}
	for _, inb := range enabled {
		if inb.DomainID == "" {
			continue
		}
		p := get(inboundEffectiveDomain(inb))
		if inb.Domain != nil {
			p.CertDomain = inb.Domain.Domain
			p.CertPath = inb.Domain.CertPath
		}
		entry, err := nginx.InboundLocationEntry(inb)
		prefix := ""
		if err == nil {
			prefix = entry.Prefix
		}
		p.Locations = append(p.Locations, dto.FrontModeLocationPreview{
			Prefix: prefix, Kind: strings.ToLower(string(inb.Transport)),
			Label: entry.Label + "（stream SNI 直通 xray）",
		})
	}
	if subEnabled {
		p := get(subDomain)
		p.Locations = append(p.Locations, dto.FrontModeLocationPreview{
			Prefix: subPath + "/", Kind: "subscription", Label: "订阅（stream 转内网 8443）",
		})
	}
	if apiEnabled {
		p := get(apiDomain)
		p.Locations = append(p.Locations, dto.FrontModeLocationPreview{
			Prefix: "/api/v1/", Kind: "api", Label: "API（stream 转内网 8443）",
		})
	}
	if speedEnabled && speedDomain != "" {
		p := get(speedDomain)
		p.Locations = append(p.Locations, dto.FrontModeLocationPreview{
			Prefix: "/speedtest/50mb.bin", Kind: "speedtest", Label: "测速（stream 转内网 8443）",
		})
	}
	for domain, panel := range panelDomains {
		p := get(domain)
		p.CertPath = panel.CertPath
		p.Locations = append(p.Locations, dto.FrontModeLocationPreview{
			Prefix: "/", Kind: "panel", Label: "面板（stream 转内网 8443）",
		})
	}
	keys := make([]string, 0, len(byDomain))
	for k := range byDomain {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, *byDomain[k])
	}
	return out
}

// verifyXrayConfigForMode self-checks a generated (or read-back)
// xray config against the target front mode: every enabled
// domain-bound proxy inbound must carry security=tls with
// certificates in stream mode (xray terminates TLS) and
// security=none without tlsSettings in http mode (nginx terminates
// TLS, grpc_pass/proxy_pass to plaintext loopback). A mismatch
// means generation and the live nginx front would disagree, so the
// switch must not record the mode as applied.
func (s *SystemService) verifyXrayConfigForMode(cfg *xray.Config, mode models.FrontMode) error {
	if cfg == nil {
		return fmt.Errorf("xray 配置为空")
	}
	var inbounds []models.Inbound
	if err := s.db.Where("enabled = ? AND domain_id <> ''", true).Find(&inbounds).Error; err != nil {
		return err
	}
	byTag := map[string]*xray.InboundConfig{}
	for i := range cfg.Inbounds {
		byTag[cfg.Inbounds[i].Tag] = &cfg.Inbounds[i]
	}
	for _, inb := range inbounds {
		if inb.Protocol == models.ProtocolWireGuard {
			continue
		}
		gen, ok := byTag[inb.Tag]
		if !ok {
			return fmt.Errorf("入站 %s 未出现在生成的 xray 配置中", inb.Tag)
		}
		security := ""
		hasTLS := false
		if gen.StreamSettings != nil {
			security = gen.StreamSettings.Security
			hasTLS = gen.StreamSettings.TLSSettings != nil &&
				len(gen.StreamSettings.TLSSettings.Certificates) > 0
		}
		if mode == models.FrontModeStream {
			if security != "tls" || !hasTLS {
				return fmt.Errorf("入站 %s 在 stream 模式应为 security=tls 且带证书，实际 security=%q tlsSettings=%v", inb.Tag, security, hasTLS)
			}
		} else if security != "none" || gen.StreamSettings == nil || gen.StreamSettings.TLSSettings != nil {
			return fmt.Errorf("入站 %s 在 http 模式应为 security=none 明文回环，实际 security=%q", inb.Tag, security)
		}
	}
	return nil
}

// SwitchFrontMode runs the transactional front-mode switch:
// precheck -> build target file set + xray config -> staged
// nginx -t -> atomic file-set replace -> restart nginx -> restart
// xray. Any failure after the replace rolls back the file set,
// front_mode and the old xray config, and restarts whatever was
// already restarted. A precheck or validation failure changes
// nothing live.
func (s *SystemService) SwitchFrontMode(targetRaw string) (*dto.FrontModeSwitchResponse, error) {
	target, ok := models.NormalizeFrontMode(targetRaw)
	if !ok {
		return nil, NewValidationError("无效的 front_mode，允许值: stream, http")
	}
	frontModeMu.Lock()
	defer frontModeMu.Unlock()

	current := models.GetFrontMode(s.db)
	preview := s.precheckFrontModeLocked(target)
	resp := &dto.FrontModeSwitchResponse{
		CurrentMode: string(current),
		TargetMode:  string(target),
		FrontMode:   string(current),
		Warnings:    append([]string{}, preview.Warnings...),
		Preview:     preview,
	}
	if s.nginxGen == nil {
		return nil, NewSystemCommandError("nginx 生成器未配置，无法切换前置模式", nil)
	}
	nginxGen := s.nginxGen
	configPath, binaryPath := s.xrayPaths()

	// Generate the target-mode xray config up front and self-check
	// its TLS shape, so a generation asymmetry can never leave the
	// old mode's config running under the new nginx front.
	cfgObj, configJSON, err := s.generateXrayConfigForMode(target)
	if err != nil {
		resp.Message = "生成目标模式 Xray 配置失败，未做任何改动: " + err.Error()
		return resp, nil
	}
	if err := s.verifyXrayConfigForMode(cfgObj, target); err != nil {
		resp.Message = "目标模式 Xray 配置自检失败，未做任何改动: " + err.Error()
		return resp, nil
	}

	driftRepair := false
	if preview.AlreadyInMode {
		// Configured and applied mode already equal the target, but
		// the on-disk xray config may have drifted (e.g. still the
		// http plaintext shape after an interrupted switch or a
		// manual edit). Only no-op when the disk content really is
		// the target-mode config; otherwise fall through to the
		// transaction and repair it.
		if disk, readErr := os.ReadFile(configPath); readErr == nil && sha256Hex(disk) == sha256Hex(configJSON) {
			resp.Message = "已处于 " + string(target) + " 模式，磁盘 Xray 配置与目标模式一致，未做任何改动"
			return resp, nil
		}
		driftRepair = true
		resp.Warnings = append(resp.Warnings,
			"配置/已应用模式已是 "+string(target)+"，但磁盘 Xray 配置与目标模式不一致，将重新生成写盘并重启修复")
	}
	if !preview.OK {
		resp.Message = "预检未通过，未做任何改动：" + strings.Join(preview.Errors, "；")
		return resp, nil
	}

	plan, err := buildManagedNginxPlan(s.db, nginxGen, "", target)
	if err != nil {
		resp.Message = "生成目标模式 nginx 文件集失败，未做任何改动: " + err.Error()
		return resp, nil
	}
	if err := s.validateXrayConfigJSON(binaryPath, configJSON); err != nil {
		resp.Message = "目标模式 Xray 配置校验失败，未做任何改动: " + err.Error()
		return resp, nil
	}
	if err := nginxGen.ValidateFileSet(plan.files, plan.deletes); err != nil {
		resp.Message = "候选 nginx 配置 nginx -t 校验失败，未做任何改动: " + err.Error()
		return resp, nil
	}
	if target == models.FrontModeStream {
		if err := nginxGen.ValidateStreamDir(); err != nil {
			resp.Message = "stream_dir 不可用，未做任何改动: " + err.Error()
			return resp, nil
		}
	}

	// Snapshot everything the transaction may touch.
	nginxPaths := []string{nginxGen.StreamConfigPath()}
	for path := range plan.files {
		nginxPaths = append(nginxPaths, path)
	}
	nginxPaths = append(nginxPaths, plan.deletes...)
	nginxPaths = append(nginxPaths, nginxGen.ManagedConfDFiles()...)
	nginxSnap, err := nginx.SnapshotFiles(nginxPaths...)
	if err != nil {
		return nil, NewSystemCommandError("快照 nginx 文件集失败: "+err.Error(), err)
	}
	xraySnap, err := nginx.SnapshotFiles(configPath, configPath+".bak")
	if err != nil {
		return nil, NewSystemCommandError("快照 Xray 配置失败: "+err.Error(), err)
	}
	settingKeys := []string{"front_mode", appliedFrontModeKey, appliedConfigHashKey}
	settingSnap := snapshotSettings(s.db, settingKeys)
	var recordSnap []models.NginxConfig
	_ = s.db.Find(&recordSnap).Error

	nginxRestartAttempted := false
	xrayRestartAttempted := false
	rollback := func(reason string) (*dto.FrontModeSwitchResponse, error) {
		var issues []string
		if err := nginxSnap.Restore(); err != nil {
			issues = append(issues, "恢复 nginx 文件集失败: "+err.Error())
		}
		if err := restoreNginxRecords(s.db, recordSnap); err != nil {
			issues = append(issues, "恢复 NginxConfig 记录失败: "+err.Error())
		}
		if err := restoreSettings(s.db, settingSnap); err != nil {
			issues = append(issues, "恢复设置失败: "+err.Error())
		}
		if err := xraySnap.Restore(); err != nil {
			issues = append(issues, "恢复 Xray 配置失败: "+err.Error())
		}
		if nginxRestartAttempted {
			if err := nginxGen.Restart(); err != nil {
				issues = append(issues, "回滚后重启 nginx 失败: "+err.Error())
			}
		}
		if xrayRestartAttempted {
			if err := restartXrayService(); err != nil {
				issues = append(issues, "回滚后重启 Xray 失败: "+err.Error())
			}
		}
		resp.Applied = false
		resp.RolledBack = true
		resp.FrontMode = string(current)
		resp.Warnings = append(resp.Warnings, issues...)
		resp.Message = certPermissionHint(reason + "；已回滚到 " + string(current) + " 模式（文件集、front_mode、Xray 旧配置）")
		if len(issues) > 0 {
			resp.Message += "；回滚警告: " + strings.Join(issues, "；")
		}
		return resp, nil
	}

	if err := applyManagedNginxPlan(s.db, nginxGen, plan); err != nil {
		return rollback("替换 nginx 文件集失败: " + err.Error())
	}
	if err := upsertSettingKV(s.db, "front_mode", string(target)); err != nil {
		return rollback("写入 front_mode 失败: " + err.Error())
	}
	if oldData, readErr := os.ReadFile(configPath); readErr == nil {
		if err := writeFileAtomically(configPath+".bak", oldData, 0644); err != nil {
			return rollback("备份旧 Xray 配置失败: " + err.Error())
		}
	}
	if err := writeFileAtomically(configPath, configJSON, 0644); err != nil {
		return rollback("写入 Xray 配置失败: " + err.Error())
	}
	// Read back what actually landed on disk: the switch is only
	// real if the file xray will load is byte-identical to the
	// target-mode config that passed the self-check.
	if disk, readErr := os.ReadFile(configPath); readErr != nil || sha256Hex(disk) != sha256Hex(configJSON) {
		return rollback(fmt.Sprintf("Xray 配置写后读回不一致（read err=%v），未确认落盘", readErr))
	}
	// Restart (not reload): the 443 listener changes type between
	// stream and http ssl, which a reload cannot swap.
	nginxRestartAttempted = true
	if err := nginxGen.Restart(); err != nil {
		return rollback("重启 nginx 失败: " + err.Error())
	}
	resp.NginxRestarted = true
	xrayRestartAttempted = true
	if err := restartXrayService(); err != nil {
		return rollback("重启 Xray 失败: " + err.Error())
	}
	resp.XrayRestarted = true
	// Final self-check on the exact bytes now on disk before
	// recording the mode as applied.
	if disk, readErr := os.ReadFile(configPath); readErr != nil {
		return rollback("重启后读回 Xray 配置失败: " + readErr.Error())
	} else {
		var diskCfg xray.Config
		if err := json.Unmarshal(disk, &diskCfg); err != nil {
			return rollback("重启后 Xray 配置解析失败: " + err.Error())
		}
		if err := s.verifyXrayConfigForMode(&diskCfg, target); err != nil {
			return rollback("重启后 Xray 配置与目标模式不一致: " + err.Error())
		}
	}
	if err := upsertSettingKV(s.db, appliedConfigHashKey, sha256Hex(configJSON)); err != nil {
		return rollback("记录已应用配置哈希失败: " + err.Error())
	}
	if err := SetAppliedFrontMode(s.db, target); err != nil {
		return rollback("记录已应用前置模式失败: " + err.Error())
	}

	for _, w := range plan.info.Warnings {
		found := false
		for _, existing := range resp.Warnings {
			if existing == w {
				found = true
				break
			}
		}
		if !found {
			resp.Warnings = append(resp.Warnings, w)
		}
	}
	resp.Applied = true
	resp.FrontMode = string(target)
	resp.Message = fmt.Sprintf("已切换到 %s 模式：nginx 文件集已替换并重启，Xray 配置已按目标模式写盘并重启，订阅链接不变", target)
	if driftRepair {
		resp.Message = fmt.Sprintf("已修复 %s 模式漂移：Xray 配置已按目标模式重新生成写盘并重启 nginx/xray", target)
	}
	return resp, nil
}

type settingSnapshotEntry struct {
	value  string
	exists bool
}

func snapshotSettings(db *gorm.DB, keys []string) map[string]settingSnapshotEntry {
	out := map[string]settingSnapshotEntry{}
	for _, key := range keys {
		var setting models.Setting
		if err := db.Where("key = ?", key).First(&setting).Error; err == nil {
			out[key] = settingSnapshotEntry{value: setting.Value, exists: true}
		} else {
			out[key] = settingSnapshotEntry{exists: false}
		}
	}
	return out
}

func restoreSettings(db *gorm.DB, snap map[string]settingSnapshotEntry) error {
	for key, entry := range snap {
		if entry.exists {
			if err := upsertSettingKV(db, key, entry.value); err != nil {
				return err
			}
		} else if err := db.Where("key = ?", key).Delete(&models.Setting{}).Error; err != nil {
			return err
		}
	}
	return nil
}

func restoreNginxRecords(db *gorm.DB, snap []models.NginxConfig) error {
	if err := db.Where("1 = 1").Delete(&models.NginxConfig{}).Error; err != nil {
		return err
	}
	for i := range snap {
		row := snap[i]
		if err := db.Create(&row).Error; err != nil {
			return err
		}
	}
	return nil
}
