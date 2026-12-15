package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"xray-panel-server/internal/config"
	"xray-panel-server/internal/dto"
	applogger "xray-panel-server/internal/logger"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/nginx"
	"xray-panel-server/internal/system"
	"xray-panel-server/internal/xray"
)

// SystemService manages Server-mode settings, Xray lifecycle, panel restart, and service logs.
type SystemService struct {
	db       *gorm.DB
	cfg      *config.Config
	nginxGen *nginx.ConfigGenerator
}

func NewSystemService(db *gorm.DB, cfg *config.Config, nginxGen *nginx.ConfigGenerator) *SystemService {
	wireNginxGen(db, cfg, nginxGen)
	return &SystemService{db: db, cfg: cfg, nginxGen: nginxGen}
}

// wireNginxGen attaches the DB (front_mode, settings, records) and
// the configured speedtest file directory to the shared generator.
func wireNginxGen(db *gorm.DB, cfg *config.Config, nginxGen *nginx.ConfigGenerator) {
	if nginxGen == nil {
		return
	}
	if db != nil {
		nginxGen.SetDB(db)
	}
	if cfg != nil && cfg.Speedtest.FileDir != "" {
		nginxGen.SetSpeedtestFileDir(cfg.Speedtest.FileDir)
	}
}

func (s *SystemService) GetSettings() (*dto.SettingsDTO, error) {
	var settings []models.Setting
	if err := s.db.Find(&settings).Error; err != nil {
		return nil, NewInternalError("Failed to fetch settings", err)
	}

	m := make(map[string]string, len(settings))
	for _, item := range settings {
		m[item.Key] = item.Value
	}

	get := func(key, def string) string {
		if v, ok := m[key]; ok {
			return v
		}
		return def
	}

	trafficLimit, _ := strconv.ParseInt(get("default_traffic_limit", "0"), 10, 64)
	expireDays, _ := strconv.Atoi(get("default_expire_days", "30"))

	return &dto.SettingsDTO{
		PanelTitle:              get("panel_title", "Xray Panel"),
		SubDomain:               get("sub_domain", ""),
		SubPath:                 models.NormalizeSubPath(get("sub_path", "/d")),
		SubNginxEnabled:         get("sub_nginx_enabled", "false") == "true",
		APIDomain:               get("api_domain", ""),
		APINginxEnabled:         get("api_nginx_enabled", "false") == "true",
		ServerPublicHost:        get("server_public_host", ""),
		XrayLogLevel:            get("xray_log_level", "warning"),
		EnableTrafficStats:      get("enable_traffic_stats", "true") != "false",
		EnableSniffing:          get("enable_sniffing", "true") != "false",
		DefaultTrafficLimit:     trafficLimit,
		DefaultExpireDays:       expireDays,
		DirectDomainStrategy:    get("direct_domain_strategy", "UseIPv4"),
		CNIPFallback:            get("cn_ip_fallback", "proton"),
		FrontMode:               string(models.GetFrontMode(s.db)),
		MonthlyNetBaselineSent:  get("monthly_net_baseline_sent", ""),
		MonthlyNetBaselineRecv:  get("monthly_net_baseline_recv", ""),
		MonthlyNetBaselineMonth: get("monthly_net_baseline_month", ""),
	}, nil
}

// validateProxyDomain rejects wildcard templates as concrete proxy domains:
// *.example.com is a certificate name, not a host nginx can terminate TLS
// for. Empty is allowed (clears the setting); Apply* checks emptiness.
func validateProxyDomain(label, domain string) error {
	if strings.Contains(domain, "*") {
		return NewValidationError(label + "不能含 *：" + domain + " 是通配符证书名，请把 * 换成具体子域名前缀（如 sub." + strings.TrimPrefix(domain, "*.") + "）")
	}
	return nil
}

func (s *SystemService) UpdateSettings(req dto.UpdateSettingsRequest) (*dto.SettingsDTO, error) {
	updates := make(map[string]string)

	if req.PanelTitle != nil {
		updates["panel_title"] = strings.TrimSpace(*req.PanelTitle)
	}
	if req.SubDomain != nil {
		updates["sub_domain"] = cleanHost(*req.SubDomain)
		if err := validateProxyDomain("订阅域名", updates["sub_domain"]); err != nil {
			return nil, err
		}
	}
	if req.SubPath != nil {
		normalized := models.NormalizeSubPath(*req.SubPath)
		if normalized == "/api" || strings.HasPrefix(normalized, "/api/") {
			return nil, NewValidationError("订阅路径前缀不能与 /api 冲突")
		}
		updates["sub_path"] = normalized
	}
	if req.SubNginxEnabled != nil {
		updates["sub_nginx_enabled"] = strconv.FormatBool(*req.SubNginxEnabled)
	}
	if req.APIDomain != nil {
		updates["api_domain"] = cleanHost(*req.APIDomain)
		if err := validateProxyDomain("API 域名", updates["api_domain"]); err != nil {
			return nil, err
		}
	}
	if req.APINginxEnabled != nil {
		updates["api_nginx_enabled"] = strconv.FormatBool(*req.APINginxEnabled)
	}
	if req.ServerPublicHost != nil {
		updates["server_public_host"] = cleanHost(*req.ServerPublicHost)
	}
	if req.XrayLogLevel != nil {
		lvl := strings.ToLower(strings.TrimSpace(*req.XrayLogLevel))
		switch lvl {
		case "debug", "info", "warning", "error", "none":
			updates["xray_log_level"] = lvl
		default:
			return nil, NewValidationError("无效的 xray_log_level，允许值: debug, info, warning, error, none")
		}
	}
	if req.EnableTrafficStats != nil {
		updates["enable_traffic_stats"] = strconv.FormatBool(*req.EnableTrafficStats)
	}
	if req.EnableSniffing != nil {
		updates["enable_sniffing"] = strconv.FormatBool(*req.EnableSniffing)
	}
	if req.DefaultTrafficLimit != nil {
		if *req.DefaultTrafficLimit < 0 {
			return nil, NewValidationError("default_traffic_limit 不能为负数")
		}
		updates["default_traffic_limit"] = strconv.FormatInt(*req.DefaultTrafficLimit, 10)
	}
	if req.DefaultExpireDays != nil {
		if *req.DefaultExpireDays < 0 {
			return nil, NewValidationError("default_expire_days 不能为负数")
		}
		updates["default_expire_days"] = strconv.Itoa(*req.DefaultExpireDays)
	}
	if req.DirectDomainStrategy != nil {
		strategy := strings.TrimSpace(*req.DirectDomainStrategy)
		switch strategy {
		case "AsIs", "UseIP", "UseIPv4", "UseIPv6":
			updates["direct_domain_strategy"] = strategy
		default:
			return nil, NewValidationError("无效的 direct_domain_strategy，允许值: AsIs, UseIP, UseIPv4, UseIPv6")
		}
	}
	if req.CNIPFallback != nil {
		// Empty disables the built-in geoip:cn → Proton catch-all rule.
		updates["cn_ip_fallback"] = strings.TrimSpace(*req.CNIPFallback)
	}
	frontModeTarget := models.GetFrontMode(s.db)
	frontModeChanged := false
	if req.FrontMode != nil {
		mode, ok := models.NormalizeFrontMode(*req.FrontMode)
		if !ok {
			return nil, NewValidationError("无效的 front_mode，允许值: stream, http")
		}
		frontModeTarget = mode
		// A mode differing from either the configured or the applied
		// mode runs the transactional switch; front_mode itself is
		// written by the switch, never ahead of nginx/xray.
		frontModeChanged = mode != models.GetFrontMode(s.db) || mode != GetAppliedFrontMode(s.db)
	}

	// Other updates land first so the switch plan reflects the
	// prospective settings in the same request; they roll back if
	// the switch does not apply.
	var updatesSnap map[string]settingSnapshotEntry
	if frontModeChanged {
		keys := make([]string, 0, len(updates))
		for key := range updates {
			keys = append(keys, key)
		}
		updatesSnap = snapshotSettings(s.db, keys)
	}
	for key, val := range updates {
		if err := upsertSettingKV(s.db, key, val); err != nil {
			return nil, NewInternalError("Failed to update setting "+key, err)
		}
	}

	if frontModeChanged {
		switchResp, err := s.SwitchFrontMode(string(frontModeTarget))
		if err != nil {
			_ = restoreSettings(s.db, updatesSnap)
			return nil, err
		}
		if !switchResp.Applied {
			_ = restoreSettings(s.db, updatesSnap)
			return nil, &AppError{
				HTTPStatus: 400,
				Code:       dto.ErrValidation,
				Message:    "front_mode 切换未生效: " + switchResp.Message,
				Details:    map[string]interface{}{"front_mode_switch": switchResp},
			}
		}
		return s.GetSettings()
	}

	nginxNeedsSync := req.SubNginxEnabled != nil || req.APINginxEnabled != nil ||
		((req.SubDomain != nil || req.SubPath != nil) && models.GetSubNginxEnabled(s.db)) ||
		(req.APIDomain != nil && models.GetAPINginxEnabled(s.db))
	if s.nginxGen != nil && nginxNeedsSync {
		if _, err := syncManagedNginx(s.db, s.nginxGen, true, ""); err != nil {
			applogger.Warn("Failed to sync endpoint Nginx after settings update: %v", err)
		}
	}

	return s.GetSettings()
}

// ApplySubscriptionNginx enables and writes Nginx HTTPS reverse proxy config for sub_domain/sub_path.
// certDomainID, when non-empty, is the certificate record picked in the UI;
// it is persisted and used verbatim for config generation instead of
// re-matching by domain name on every sync.
func (s *SystemService) ApplySubscriptionNginx(certDomainID string) (*dto.SubscriptionNginxResponse, error) {
	subDomain := models.GetSubDomain(s.db)
	if subDomain == "" {
		return nil, NewValidationError("请先填写并保存订阅域名 (sub_domain)")
	}
	if err := validateProxyDomain("订阅域名", subDomain); err != nil {
		return nil, err
	}
	subPath := models.GetSubPath(s.db)
	if s.nginxGen == nil {
		return nil, NewInternalError("Nginx generator not configured", nil)
	}

	prevCertID := models.GetSettingValue(s.db, "sub_cert_domain_id", "")
	if certDomainID != "" {
		if err := upsertSettingKV(s.db, "sub_cert_domain_id", certDomainID); err != nil {
			return nil, err
		}
	}
	if err := upsertSettingKV(s.db, "sub_nginx_enabled", "true"); err != nil {
		return nil, err
	}

	info, err := syncManagedNginx(s.db, s.nginxGen, true, "sub")
	if err != nil {
		_ = upsertSettingKV(s.db, "sub_nginx_enabled", "false")
		_ = upsertSettingKV(s.db, "sub_cert_domain_id", prevCertID)
		return nil, err
	}

	route := subDomain + " -> " + nginx.InternalHTTPAddr
	message := "订阅域名 Nginx 反代配置已生成并生效（仅放行 " + subPath + "/ 路径）"
	if info.FrontMode == string(models.FrontModeHTTP) {
		route = subDomain + subPath + "/ -> nginx http 443 location"
		message = "订阅域名 Nginx 反代已合并进 http 前置 443 server（仅放行 " + subPath + "/ 路径，可与节点同域名）"
	}
	return &dto.SubscriptionNginxResponse{
		Enabled:           true,
		Domain:            subDomain,
		SubPath:           subPath,
		ConfigPath:        info.SubConfigPath,
		MatchedCertDomain: info.SubMatchedCert,
		StreamConfigPath:  info.StreamConfigPath,
		StreamRoute:       route,
		Warnings:          info.Warnings,
		Reloaded:          true,
		Message:           message,
	}, nil
}

// DisableSubscriptionNginx removes standalone subscription Nginx config and re-syncs remaining configs.
func (s *SystemService) DisableSubscriptionNginx() (*dto.SubscriptionNginxResponse, error) {
	if err := upsertSettingKV(s.db, "sub_nginx_enabled", "false"); err != nil {
		return nil, err
	}
	if s.nginxGen != nil {
		if _, err := syncManagedNginx(s.db, s.nginxGen, true, ""); err != nil {
			return nil, NewSystemCommandError("清理订阅 Nginx 配置失败: "+err.Error(), err)
		}
	}
	return &dto.SubscriptionNginxResponse{
		Enabled:  false,
		Domain:   models.GetSubDomain(s.db),
		SubPath:  models.GetSubPath(s.db),
		Reloaded: true,
		Message:  "已停用订阅 Nginx 反代",
	}, nil
}

// ApplyAPINginx enables and writes Nginx HTTPS reverse proxy config for api_domain -> /api/v1/ (HTTPS/CDN ready).
// certDomainID semantics match ApplySubscriptionNginx.
func (s *SystemService) ApplyAPINginx(certDomainID string) (*dto.APINginxResponse, error) {
	apiDomain := models.GetAPIDomain(s.db)
	if apiDomain == "" {
		return nil, NewValidationError("请先填写并保存 API 域名 (api_domain)")
	}
	if err := validateProxyDomain("API 域名", apiDomain); err != nil {
		return nil, err
	}
	if s.nginxGen == nil {
		return nil, NewInternalError("Nginx generator not configured", nil)
	}

	prevCertID := models.GetSettingValue(s.db, "api_cert_domain_id", "")
	if certDomainID != "" {
		if err := upsertSettingKV(s.db, "api_cert_domain_id", certDomainID); err != nil {
			return nil, err
		}
	}
	if err := upsertSettingKV(s.db, "api_nginx_enabled", "true"); err != nil {
		return nil, err
	}

	info, err := syncManagedNginx(s.db, s.nginxGen, true, "api")
	if err != nil {
		_ = upsertSettingKV(s.db, "api_nginx_enabled", "false")
		_ = upsertSettingKV(s.db, "api_cert_domain_id", prevCertID)
		return nil, err
	}

	route := apiDomain + " -> " + nginx.InternalHTTPAddr
	message := "API 域名 Nginx HTTPS 反代已生效（支持直连 HTTPS 与 Cloudflare CDN，SSE 缓冲已关闭）"
	if info.FrontMode == string(models.FrontModeHTTP) {
		route = apiDomain + "/api/v1/ -> nginx http 443 location"
		message = "API 域名 Nginx 反代已合并进 http 前置 443 server（/api/v1/ location，可与节点同域名，SSE 缓冲已关闭）"
	}
	return &dto.APINginxResponse{
		Enabled:           true,
		Domain:            apiDomain,
		DirectURL:         "https://" + apiDomain,
		ConfigPath:        info.APIConfigPath,
		MatchedCertDomain: info.APIMatchedCert,
		StreamConfigPath:  info.StreamConfigPath,
		StreamRoute:       route,
		Warnings:          info.Warnings,
		Reloaded:          true,
		Message:           message,
	}, nil
}

// DisableAPINginx disables API Nginx reverse proxy and re-syncs remaining managed configs.
func (s *SystemService) DisableAPINginx() (*dto.APINginxResponse, error) {
	if err := upsertSettingKV(s.db, "api_nginx_enabled", "false"); err != nil {
		return nil, err
	}
	if s.nginxGen != nil {
		if _, err := syncManagedNginx(s.db, s.nginxGen, true, ""); err != nil {
			return nil, NewSystemCommandError("清理 API Nginx 配置失败: "+err.Error(), err)
		}
	}
	apiDomain := models.GetAPIDomain(s.db)
	directURL := ""
	if apiDomain != "" {
		directURL = "https://" + apiDomain
	}
	return &dto.APINginxResponse{
		Enabled:   false,
		Domain:    apiDomain,
		DirectURL: directURL,
		Reloaded:  true,
		Message:   "已停用 API Nginx 反代",
	}, nil
}

func upsertSettingKV(db *gorm.DB, key, val string) error {
	var setting models.Setting
	if err := db.Where("key = ?", key).First(&setting).Error; err == nil {
		setting.Value = val
		if err := db.Save(&setting).Error; err != nil {
			return NewInternalError("Failed to update setting "+key, err)
		}
		return nil
	}
	if err := db.Create(&models.Setting{Key: key, Value: val}).Error; err != nil {
		return NewInternalError("Failed to create setting "+key, err)
	}
	return nil
}

// SyncManagedNginx regenerates the whole managed nginx file set for
// the current front mode and reloads nginx (CLI `nginx sync` in http
// mode, where there is no stream file to sync alone).
func (s *SystemService) SyncManagedNginx() error {
	if s.nginxGen == nil {
		return NewInternalError("Nginx generator not configured", nil)
	}
	_, err := syncManagedNginx(s.db, s.nginxGen, true, "")
	return err
}

func (s *SystemService) GetXrayStatus() *dto.XrayStatusResponse {
	out, err := exec.Command("systemctl", "is-active", "xray").Output()
	status := strings.TrimSpace(string(out))
	if err != nil && status == "" {
		status = "unknown"
	}
	return &dto.XrayStatusResponse{
		Status: status,
		Active: status == "active",
	}
}

func (s *SystemService) RestartXray() (*dto.XrayRestartResponse, error) {
	if out, err := exec.Command("systemctl", "restart", "xray").CombinedOutput(); err != nil {
		return nil, NewSystemCommandError(certPermissionHint("Failed to restart Xray: "+strings.TrimSpace(string(out))), err)
	}
	st := s.GetXrayStatus()
	return &dto.XrayRestartResponse{
		Restarted: true,
		Status:    st.Status,
		Active:    st.Active,
	}, nil
}

// GenerateXrayConfig generates pure Server-mode Xray JSON configuration
// from DB state, for the configured front mode.
func (s *SystemService) GenerateXrayConfig() (*xray.Config, []byte, error) {
	return s.generateXrayConfigForMode(models.GetFrontMode(s.db))
}

// generateXrayConfigForMode generates the Xray config as it would look
// under the given front mode, without changing the stored setting
// (front-mode switch transaction / precheck).
func (s *SystemService) generateXrayConfigForMode(mode models.FrontMode) (*xray.Config, []byte, error) {
	var users []models.User
	var inbounds []models.Inbound
	var outbounds []models.Outbound
	var rules []models.RoutingRule

	if err := s.db.Where("enabled = ?", true).Order("id ASC").Find(&users).Error; err != nil {
		return nil, nil, NewInternalError("Failed to load users for Xray config", err)
	}
	if err := s.db.Preload("Domain").Where("enabled = ?", true).Order("id ASC").Find(&inbounds).Error; err != nil {
		return nil, nil, NewInternalError("Failed to load inbounds for Xray config", err)
	}
	if err := s.db.Where("enabled = ?", true).Order("id ASC").Find(&outbounds).Error; err != nil {
		return nil, nil, NewInternalError("Failed to load outbounds for Xray config", err)
	}
	if err := s.db.Where("enabled = ?", true).Order("priority ASC, id ASC").Find(&rules).Error; err != nil {
		return nil, nil, NewInternalError("Failed to load routing rules for Xray config", err)
	}

	// A bound inbound whose domain record carries no certificate
	// paths may still be covered by a matching (wildcard) record.
	// Enrich the copy in BOTH modes: http mode needs the paths for
	// the nginx 443 server, stream mode needs them for the xray
	// tlsSettings it terminates TLS with. Enriching only http made
	// http -> stream generation fail (or, pre-transaction, leave the
	// plaintext http config in place) for inbounds created under
	// http mode against a certificate-less bound record. No match
	// leaves the paths empty and the generator errors with the
	// mode-appropriate certificate wording.
	for i := range inbounds {
		d := inbounds[i].Domain
		if d == nil || (strings.TrimSpace(d.CertPath) != "" && strings.TrimSpace(d.KeyPath) != "") {
			continue
		}
		if certDom, _, err := findMatchingDomainCert(s.db, inboundEffectiveDomain(inbounds[i])); err == nil && certDom != nil {
			copied := *d
			copied.CertPath = certDom.CertPath
			copied.KeyPath = certDom.KeyPath
			inbounds[i].Domain = &copied
		}
	}

	apiPort := config.DefaultAPIPort
	if s.cfg != nil && s.cfg.Xray.APIPort > 0 {
		apiPort = s.cfg.Xray.APIPort
	}

	gen := xray.NewGenerator().
		SetUsers(users).
		SetInbounds(inbounds).
		SetOutbounds(outbounds).
		SetRoutingRules(rules).
		SetAPIPort(apiPort).
		SetLogLevel(models.GetXrayLogLevel(s.db)).
		SetEnableTrafficStats(models.GetEnableTrafficStats(s.db)).
		SetEnableSniffing(models.GetEnableSniffing(s.db)).
		SetDirectDomainStrategy(models.GetDirectDomainStrategy(s.db)).
		SetCNIPFallback(models.GetCNIPFallback(s.db)).
		SetFrontMode(mode)

	cfgObj, err := gen.Generate()
	if err != nil {
		return nil, nil, NewInternalError("Failed to generate Xray config", err)
	}
	rawJSON, err := json.MarshalIndent(cfgObj, "", "  ")
	if err != nil {
		return nil, nil, NewInternalError("Failed to serialize Xray config", err)
	}

	return cfgObj, rawJSON, nil
}

func (s *SystemService) GetXrayConfigPreview() (*dto.XrayConfigResponse, error) {
	_, raw, err := s.GenerateXrayConfig()
	if err != nil {
		return nil, err
	}
	var asMap map[string]interface{}
	if err := json.Unmarshal(raw, &asMap); err != nil {
		return nil, NewInternalError("Failed to decode Xray config JSON", err)
	}
	// 预览先脱敏再返回：config 与 raw 均来自脱敏后的 JSON，见
	// redactXrayConfigForPreview 的规则注释。
	redacted := redactXrayConfigForPreview(asMap)
	redactedRaw, err := json.MarshalIndent(redacted, "", "  ")
	if err != nil {
		return nil, NewInternalError("Failed to serialize redacted Xray config", err)
	}
	currentHash := sha256Hex(raw)
	appliedHash := GetAppliedConfigHash(s.db)
	// Disk drift counts as dirty too: mode/applied-hash records can
	// agree with the generated config while the file xray actually
	// loads is the other front mode's shape (stream + plaintext
	// none, or http + tls). Comparing only recorded hashes would
	// report "consistent" and hide exactly that breakage.
	configPath, _ := s.xrayPaths()
	disk, diskErr := os.ReadFile(configPath)
	diskDrift := diskErr != nil || sha256Hex(disk) != currentHash
	return &dto.XrayConfigResponse{
		Config:      redacted,
		Raw:         string(redactedRaw),
		CurrentHash: currentHash,
		AppliedHash: appliedHash,
		// applied 为空且 current 非空时也算 dirty（从未成功应用过）。
		// front_mode 与已应用模式不一致也算 dirty：即使没有绑域名
		// 入站、xray 配置哈希不变，nginx 文件集也必须切换。
		Dirty: diskDrift || currentHash != appliedHash || GetAppliedFrontMode(s.db) != models.GetFrontMode(s.db),
	}, nil
}

// appliedConfigHashKey 是记录上次成功应用的 Xray 配置哈希的 Setting key。
// 与 models/setting.go 的 GetXrayLogLevel 等 helper 同模式：用 Setting 表存。
const appliedConfigHashKey = "xray_applied_config_hash"

// GetAppliedConfigHash returns the SHA256 of the last successfully applied
// Xray config, or "" if nothing has been applied yet.
func GetAppliedConfigHash(db *gorm.DB) string {
	return models.GetSettingValue(db, appliedConfigHashKey, "")
}

// SetAppliedConfigHash records hash as the last successfully applied config.
// Only call after a full successful apply; failed applies must not update it.
func SetAppliedConfigHash(db *gorm.DB, hash string) error {
	var setting models.Setting
	if err := db.Where("key = ?", appliedConfigHashKey).First(&setting).Error; err == nil {
		setting.Value = hash
		if err := db.Save(&setting).Error; err != nil {
			return NewInternalError("Failed to update setting "+appliedConfigHashKey, err)
		}
		return nil
	}
	if err := db.Create(&models.Setting{
		Key:    appliedConfigHashKey,
		Value:  hash,
		Type:   "string",
		Remark: "SHA256 of last successfully applied Xray config",
	}).Error; err != nil {
		return NewInternalError("Failed to create setting "+appliedConfigHashKey, err)
	}
	return nil
}

// appliedFrontModeKey records the front mode of the last successful
// apply/switch. Absent means stream (the pre-front_mode behaviour).
const appliedFrontModeKey = "xray_applied_front_mode"

// GetAppliedFrontMode returns the front mode last successfully
// applied to nginx + xray.
func GetAppliedFrontMode(db *gorm.DB) models.FrontMode {
	mode, ok := models.NormalizeFrontMode(models.GetSettingValue(db, appliedFrontModeKey, ""))
	if !ok {
		return models.FrontModeStream
	}
	return mode
}

// SetAppliedFrontMode records mode as the last successfully applied
// front mode. Only call after nginx and xray both run the new mode.
func SetAppliedFrontMode(db *gorm.DB, mode models.FrontMode) error {
	return upsertSettingKV(db, appliedFrontModeKey, string(mode))
}

// sha256Hex returns the lowercase hex SHA256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// redactXrayConfigForPreview 对生成的 Xray 配置做脱敏，供 GET /xray/config
// 预览返回。脱敏规则：
//
//  1. 递归遍历：key 不区分大小写包含 secret / private / password / passwd /
//     token 时，值一律替换为 "***"（无论值是字符串还是其它类型）。这覆盖
//     WireGuard 的 secretKey、私钥等字段。
//  2. VLESS/Trojan 客户端列表（inbounds[].settings.clients 中的对象）：
//     "id" 字段只保留前 8 个字符，其余用 "****" 代替（如
//     "550e8400****"）；长度不超过 8 个字符的 id 整体替换为 "****"。
//     其余位置的 "id" 不动。
//  3. 其余字段原样返回。
//
// 注意：函数不修改入参，返回一份新的 map；Raw 字段同步用脱敏后的 JSON
// 重新序列化，调用方拿到的 config 与 raw 均不含明文密钥与完整用户 UUID。
func redactXrayConfigForPreview(cfg map[string]interface{}) map[string]interface{} {
	var walk func(v interface{}, inClients bool) interface{}
	walk = func(v interface{}, inClients bool) interface{} {
		switch t := v.(type) {
		case map[string]interface{}:
			out := make(map[string]interface{}, len(t))
			for k, val := range t {
				if isSensitiveConfigKey(k) {
					out[k] = "***"
					continue
				}
				if inClients && strings.EqualFold(k, "id") {
					out[k] = maskClientID(val)
					continue
				}
				// 入站 clients 与出站 vnext[].users[] 里的 id 都是账号凭证，同样掩码。
				childInClients := inClients || strings.EqualFold(k, "clients") || strings.EqualFold(k, "users")
				out[k] = walk(val, childInClients)
			}
			return out
		case []interface{}:
			out := make([]interface{}, len(t))
			for i, e := range t {
				out[i] = walk(e, inClients)
			}
			return out
		default:
			return v
		}
	}
	return walk(cfg, false).(map[string]interface{})
}

// isSensitiveConfigKey reports whether a config key holds a secret value.
func isSensitiveConfigKey(key string) bool {
	lower := strings.ToLower(key)
	for _, sub := range []string{"secret", "private", "password", "passwd", "token"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// maskClientID keeps only the first 8 characters of a client id, replacing
// the rest with "****". Non-string or short values become "****".
func maskClientID(v interface{}) interface{} {
	s, ok := v.(string)
	if !ok {
		return "****"
	}
	r := []rune(s)
	if len(r) <= 8 {
		return "****"
	}
	return string(r[:8]) + "****"
}

// xrayPaths returns the configured xray config and binary paths.
func (s *SystemService) xrayPaths() (configPath, binaryPath string) {
	configPath = "/usr/local/etc/xray/config.json"
	binaryPath = "/usr/local/bin/xray"
	if s.cfg != nil {
		if s.cfg.Xray.ConfigPath != "" {
			configPath = s.cfg.Xray.ConfigPath
		}
		if s.cfg.Xray.BinaryPath != "" {
			binaryPath = s.cfg.Xray.BinaryPath
		}
	}
	return configPath, binaryPath
}

// validateXrayConfigJSON runs `xray run -test` against a temp copy in
// the dedicated test_config_dir (never the live config dir).
func (s *SystemService) validateXrayConfigJSON(binaryPath string, configJSON []byte) error {
	testConfigDir := resolveXrayTestConfigDir(s.cfg)
	tmpPath, err := writeTempXrayFile(testConfigDir, "validate-*.json", configJSON, 0644)
	if err != nil {
		return NewSystemCommandError("Failed to prepare temp Xray test config: "+err.Error(), err)
	}
	defer os.Remove(tmpPath)

	cmd := exec.Command(binaryPath, "run", "-test", "-format", "json", "-c", tmpPath)
	if s.cfg != nil && strings.TrimSpace(s.cfg.Xray.AssetsPath) != "" {
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+strings.TrimSpace(s.cfg.Xray.AssetsPath))
	}
	if output, err := cmd.CombinedOutput(); err != nil {
		errMsg := strings.TrimSpace(string(output))
		if len(errMsg) > 500 {
			errMsg = errMsg[:500] + "..."
		}
		return NewXrayValidationError("配置校验失败，服务未重启: "+errMsg, map[string]interface{}{
			"xray_output": errMsg,
		})
	}
	return nil
}

// ApplyXrayConfig generates the Xray config from DB state and applies it on
// demand: if the generated config is identical to both the on-disk file and
// the last successfully applied config (and force is false), nothing is written
// or restarted. If force is true, hash checks are bypassed and config is
// unconditionally written, validated, and both Xray and managed Nginx reloaded.
// There is no hot reload: every real change restarts Xray.
func (s *SystemService) ApplyXrayConfig(req ...dto.XrayApplyRequest) (*dto.XrayApplyResponse, error) {
	force := len(req) > 0 && req[0].Force
	// Configured mode ahead of the applied mode (e.g. front_mode
	// edited directly in the DB): Apply performs the transactional
	// switch instead of writing an xray config whose TLS shape
	// disagrees with the live nginx front.
	if configured := models.GetFrontMode(s.db); configured != GetAppliedFrontMode(s.db) {
		switchResp, err := s.SwitchFrontMode(string(configured))
		if err != nil {
			return nil, err
		}
		if !switchResp.Applied {
			return nil, &AppError{
				HTTPStatus: 400,
				Code:       dto.ErrValidation,
				Message:    "front_mode 切换未生效: " + switchResp.Message,
				Details:    map[string]interface{}{"front_mode_switch": switchResp},
			}
		}
		_, configJSON, err := s.GenerateXrayConfig()
		configLen := 0
		if err == nil {
			configLen = len(configJSON)
		}
		return &dto.XrayApplyResponse{
			Applied:   true,
			Method:    "front_mode_switch",
			ConfigLen: configLen,
			Changed:   true,
			Warnings:  switchResp.Warnings,
			Message:   switchResp.Message,
		}, nil
	}
	// Same generation + self-check as the front-mode switch
	// transaction: the config Apply writes (or declares unchanged)
	// must match the configured front mode's TLS shape. Without
	// the self-check, a generation asymmetry could make the
	// generated bytes equal the drifted on-disk bytes and Apply
	// would report unchanged while xray keeps the wrong shape.
	mode := models.GetFrontMode(s.db)
	cfgObj, configJSON, err := s.generateXrayConfigForMode(mode)
	if err != nil {
		return nil, err
	}
	if err := s.verifyXrayConfigForMode(cfgObj, mode); err != nil {
		return nil, &AppError{
			HTTPStatus: 400,
			Code:       dto.ErrValidation,
			Message:    "生成的 Xray 配置与当前 front_mode 不一致，未做任何改动: " + err.Error(),
		}
	}

	configPath, binaryPath := s.xrayPaths()

	currentHash := sha256Hex(configJSON)
	appliedHash := GetAppliedConfigHash(s.db)

	// 脏检查：未开启 force 时，磁盘内容与上次成功应用的哈希都与当前一致时直接返回，不写盘、
	// 不校验、不重启、不碰 nginx。appliedHash 也要比对：上次应用若在重启
	// 环节失败，磁盘已是新配置但 xray 仍跑着旧配置，此时必须重试重启，
	// 不能直接返回 unchanged。开启 force 时跳过脏检查，强制写盘、重启 xray 并全量同步 nginx。
	if !force {
		if disk, err := os.ReadFile(configPath); err == nil && sha256Hex(disk) == currentHash && appliedHash == currentHash &&
			GetAppliedFrontMode(s.db) == models.GetFrontMode(s.db) {
			return &dto.XrayApplyResponse{
				Applied:   false,
				Method:    "unchanged",
				ConfigLen: len(configJSON),
				Changed:   false,
				Message:   "配置无变化，未重启",
			}, nil
		}
	}

	if err := s.validateXrayConfigJSON(binaryPath, configJSON); err != nil {
		return nil, err
	}

	// 校验通过：保留一份 config.json.bak，并在目标目录内通过非 .json 暂存文件原子替换正式 config.json，
	// 避免跨文件系统 rename 失败 (EXDEV) 且不在生产目录留任何多余 .json 文件。
	bakPath := configPath + ".bak"
	if oldData, readErr := os.ReadFile(configPath); readErr == nil {
		if err := writeFileAtomically(bakPath, oldData, 0644); err != nil {
			return nil, NewSystemCommandError("Failed to back up old Xray config: "+err.Error(), err)
		}
	}
	if err := writeFileAtomically(configPath, configJSON, 0644); err != nil {
		return nil, NewSystemCommandError("Failed to write Xray config: "+err.Error(), err)
	}
	// Read back the exact bytes xray will load and re-run the mode
	// self-check before restarting anything: a write that did not
	// land (or landed as the other mode's shape) must surface as an
	// error, never as a successful apply with an unchanged config.
	disk, readErr := os.ReadFile(configPath)
	if readErr != nil || sha256Hex(disk) != currentHash {
		return nil, NewSystemCommandError(fmt.Sprintf("Xray 配置写后读回不一致（read err=%v），未确认落盘，未重启", readErr), readErr)
	}
	var diskCfg xray.Config
	if err := json.Unmarshal(disk, &diskCfg); err != nil {
		return nil, NewSystemCommandError("Xray 配置写后解析失败，未重启: "+err.Error(), err)
	}
	if err := s.verifyXrayConfigForMode(&diskCfg, mode); err != nil {
		return nil, NewSystemCommandError("Xray 配置写后与当前 front_mode 不一致，未重启: "+err.Error(), err)
	}

	if s.nginxGen != nil {
		if _, syncErr := syncManagedNginx(s.db, s.nginxGen, false, ""); syncErr != nil {
			return nil, syncErr
		}
	}

	if err := restartXrayService(); err != nil {
		return nil, NewSystemCommandError(certPermissionHint("重启 Xray 服务失败，配置已写入但服务仍在运行旧配置: "+err.Error()), err)
	}
	applogger.Info("Xray service restarted successfully")

	var warnings []string
	if s.nginxGen != nil {
		if err := s.nginxGen.Reload(); err != nil {
			warnings = append(warnings, "Nginx reload 失败: "+err.Error())
			applogger.Warn("Failed to reload Nginx: %v", err)
		} else {
			applogger.Info("Nginx reloaded successfully")
		}
	}

	// 只有整条链路成功才记录已应用哈希与已应用 front_mode；失败的
	// 应用不更新，脏检查会保持 dirty 以便重试。
	if err := SetAppliedConfigHash(s.db, currentHash); err != nil {
		warnings = append(warnings, "已应用哈希记录失败: "+err.Error())
		applogger.Warn("Failed to record applied Xray config hash: %v", err)
	}
	if err := SetAppliedFrontMode(s.db, models.GetFrontMode(s.db)); err != nil {
		warnings = append(warnings, "已应用 front_mode 记录失败: "+err.Error())
		applogger.Warn("Failed to record applied front mode: %v", err)
	}

	method := "restart"
	msg := "配置已写入文件并重启服务"
	if force {
		method = "force_restart"
		msg = "配置已强制写入并重启 Xray 与 Nginx 服务"
	}

	return &dto.XrayApplyResponse{
		Applied:   true,
		Method:    method,
		ConfigLen: len(configJSON),
		Changed:   true,
		Warnings:  warnings,
		Message:   msg,
	}, nil
}

func (s *SystemService) RestartPanel() *dto.PanelRestartResponse {
	go func() {
		time.Sleep(500 * time.Millisecond)
		_ = exec.Command("systemctl", "restart", "xray-panel-server").Start()
	}()
	return &dto.PanelRestartResponse{
		Restarting: true,
		Message:    "Panel restart scheduled",
	}
}

func (s *SystemService) GetLogs(serviceName string, lines int) (*dto.LogsResponse, error) {
	if serviceName == "" {
		serviceName = system.LogSourceXray
	}
	if !system.IsValidLogSource(serviceName) {
		return nil, NewValidationError("不支持的日志服务名，允许值: xray, panel, wireguard, nginx")
	}
	if lines <= 0 {
		lines = 100
	}
	if lines > 1000 {
		lines = 1000
	}

	content, err := system.GetServiceLogs(serviceName, lines)
	if err != nil {
		return nil, NewSystemCommandError("读取日志失败", err)
	}

	return &dto.LogsResponse{
		Service: serviceName,
		Lines:   lines,
		Content: content,
	}, nil
}

// ClearLogs 清理某服务日志：文件日志 truncate + journal 全局清理
// （journald 无法只清单个服务，响应分项报告）。审计记录不在清理范围。
func (s *SystemService) ClearLogs(serviceName string) (*dto.ClearLogsResponse, error) {
	if serviceName == "" {
		serviceName = system.LogSourceXray
	}
	if !system.IsValidLogSource(serviceName) {
		return nil, NewValidationError("不支持的日志服务名，允许值: xray, panel, wireguard, nginx")
	}
	res, err := system.ClearServiceLogs(serviceName)
	if err != nil {
		return nil, NewSystemCommandError("清理日志失败", err)
	}
	return &dto.ClearLogsResponse{
		Service:        res.Service,
		TruncatedFiles: res.TruncatedFiles,
		JournalCleared: res.JournalCleared,
		Warnings:       res.Warnings,
	}, nil
}

func resolveXrayTestConfigDir(cfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Xray.TestConfigDir) != "" {
		return strings.TrimSpace(cfg.Xray.TestConfigDir)
	}
	return filepath.Join(os.TempDir(), "xray-panel-test")
}

func writeTempXrayFile(dir, pattern string, data []byte, perm os.FileMode) (string, error) {
	if dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return "", err
		}
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	if err := os.Chmod(path, perm); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func writeFileAtomically(targetPath string, data []byte, perm os.FileMode) error {
	stagePath, err := writeTempXrayFile(filepath.Dir(targetPath), ".stage-*.tmp", data, perm)
	if err != nil {
		return err
	}
	if err := os.Rename(stagePath, targetPath); err != nil {
		_ = os.Remove(stagePath)
		return err
	}
	return nil
}
