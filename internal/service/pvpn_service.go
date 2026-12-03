package service

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"xray-panel-server/internal/config"
	"xray-panel-server/internal/dto"
	applogger "xray-panel-server/internal/logger"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/proton"
)

// PVPNRunner abstracts system command execution for testability.
type PVPNRunner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	LookPath(file string) (string, error)
	FileExists(path string) bool
}

type defaultPVPNRunner struct{}

func (defaultPVPNRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (defaultPVPNRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (defaultPVPNRunner) FileExists(path string) bool {
	return fileExists(path)
}

// PVPNService coordinates Proton VPN guest credentials, wireproxy runtime, and Xray outbound integration.
type PVPNService struct {
	db      *gorm.DB
	cfg     *config.Config
	runner  PVPNRunner
	manager *proton.Manager
}

// NewPVPNService creates a new PVPNService.
func NewPVPNService(db *gorm.DB, cfg *config.Config) *PVPNService {
	dataDir := "/opt/xray-panel/proton"
	binPath := "/usr/local/bin/wireproxy"
	socksHost := "127.0.0.1"
	socksPort := 1080
	ipCheckURL := ""
	healthCheckURL := ""

	if db != nil {
		val := models.GetSettingValue(db, "pvpn_socks_port", "")
		if p, err := strconv.Atoi(val); err == nil && p > 0 {
			socksPort = p
		}
	}

	if cfg != nil {
		if strings.TrimSpace(cfg.PVPN.DataDir) != "" {
			dataDir = strings.TrimSpace(cfg.PVPN.DataDir)
		} else if strings.TrimSpace(cfg.PVPN.InstallDir) != "" {
			dataDir = strings.TrimSpace(cfg.PVPN.InstallDir)
		}
		if strings.TrimSpace(cfg.PVPN.BinaryPath) != "" {
			binPath = strings.TrimSpace(cfg.PVPN.BinaryPath)
		}
		if strings.TrimSpace(cfg.PVPN.SocksHost) != "" {
			socksHost = strings.TrimSpace(cfg.PVPN.SocksHost)
		}
		if socksPort == 1080 && cfg.PVPN.SocksPort > 0 {
			socksPort = cfg.PVPN.SocksPort
		}
		ipCheckURL = strings.TrimSpace(cfg.PVPN.IPCheckURL)
		healthCheckURL = strings.TrimSpace(cfg.PVPN.HealthCheckURL)
	}

	mgrCfg := proton.ManagerConfig{
		DataDir:        dataDir,
		BinaryPath:     binPath,
		SocksHost:      socksHost,
		SocksPort:      socksPort,
		IPCheckURL:     ipCheckURL,
		HealthCheckURL: healthCheckURL,
	}
	mgr := proton.NewManager(mgrCfg, nil)

	return &PVPNService{
		db:      db,
		cfg:     cfg,
		runner:  defaultPVPNRunner{},
		manager: mgr,
	}
}

// SetRunner overrides the command runner for unit tests.
func (s *PVPNService) SetRunner(r PVPNRunner) {
	if r != nil {
		s.runner = r
	}
}

// SetManager overrides the proton manager for unit tests.
func (s *PVPNService) SetManager(m *proton.Manager) {
	if m != nil {
		s.manager = m
	}
}

func (s *PVPNService) getSocksPort() int {
	if s.db != nil {
		val := models.GetSettingValue(s.db, "pvpn_socks_port", "")
		if p, err := strconv.Atoi(val); err == nil && p > 0 {
			return p
		}
	}
	if s.manager != nil {
		return s.manager.GetSocksPort()
	}
	if s.cfg != nil && s.cfg.PVPN.SocksPort > 0 {
		return s.cfg.PVPN.SocksPort
	}
	return 1080
}

// GetStatus queries the wireproxy status and checks Xray outbound availability.
func (s *PVPNService) GetStatus(ctx context.Context) (*dto.PVPNStatusResponse, error) {
	_, err := s.manager.LocateWireproxy()
	installed := err == nil

	running, activeSrv, activeCC, exitIP, certExp := s.manager.Status(ctx)
	svcStatus := "not_installed"
	if installed {
		if running {
			svcStatus = "active"
		} else {
			svcStatus = "inactive"
		}
	}

	srvName := activeSrv
	if srvName == "" {
		srvName = "None"
	}

	loggedIn := false
	authMode := "guest"
	tier := 0
	sessionPath := ""
	if s.manager != nil {
		loggedIn = s.manager.HasValidSession()
		sessionPath = s.manager.GetSessionPath()
		// Report the session's real AuthMode ("imported" after
		// ImportSession) instead of a hardcoded "guest".
		if sess, err := s.manager.LoadSession(); err == nil && sess != nil {
			if strings.TrimSpace(sess.AuthMode) != "" {
				authMode = sess.AuthMode
			}
			tier = sess.MaxTier
		}
	}

	res := &dto.PVPNStatusResponse{
		Installed:      installed,
		ServiceStatus:  svcStatus,
		Running:        running,
		Server:         srvName,
		Country:        activeCC,
		IP:             exitIP,
		Port:           s.getSocksPort(),
		LoggedIn:       loggedIn,
		AuthMode:       authMode,
		CertExpiresAt:  certExp,
		TotalServers:   s.manager.CachedTotalServers(),
		Tier:           tier,
		OutboundExists: false,
		OutboundTag:    "proton",
		APIEndpoint:    "internal://proton-engine",
		SessionPath:    sessionPath,
	}

	// Check if proton outbound exists in DB. Only tag = "proton" counts:
	// a user-built SOCKS5 outbound that merely shares the port must not
	// be claimed as the proton outbound.
	var outbound models.Outbound
	if err := s.db.WithContext(ctx).Where("tag = ?", "proton").First(&outbound).Error; err == nil && outbound.ID != "" {
		res.OutboundExists = true
	}

	return res, nil
}

// GetCountries returns available Proton VPN exit countries.
func (s *PVPNService) GetCountries(ctx context.Context) (*dto.PVPNCountriesResponse, error) {
	countries, err := s.manager.GetCountries(ctx)
	if err != nil {
		return nil, NewSystemCommandError("获取 Proton 出口国家列表失败: "+err.Error(), err)
	}

	resp := &dto.PVPNCountriesResponse{
		Countries: make([]dto.PVPNCountryDTO, 0, len(countries)),
	}

	for _, c := range countries {
		code := strings.ToUpper(strings.TrimSpace(c.Code))
		resp.Countries = append(resp.Countries, dto.PVPNCountryDTO{
			Code:    code,
			Name:    formatCountryName(code),
			Count:   c.Count,
			AvgLoad: c.AvgLoad,
		})
	}

	return resp, nil
}

// GetServers returns available servers for a specific country.
func (s *PVPNService) GetServers(ctx context.Context, country string) (*dto.PVPNServersResponse, error) {
	country = strings.TrimSpace(country)
	srvs, err := s.manager.GetServers(ctx, country)
	if err != nil {
		return nil, NewSystemCommandError("获取节点列表失败: "+err.Error(), err)
	}

	resp := &dto.PVPNServersResponse{
		Servers: make([]dto.PVPNServerDTO, 0, len(srvs)),
	}

	for _, srv := range srvs {
		// No ExitIP: proton.Server has no exit-IP field, and the
		// entry (WireGuard endpoint) IP is not the exit IP. The real
		// exit IP is the measured value in GetStatus (via GetRealIP).
		resp.Servers = append(resp.Servers, dto.PVPNServerDTO{
			Name:    srv.Name,
			EntryIP: srv.EntryIP,
			Country: srv.Country,
			Tier:    srv.Tier,
			Load:    srv.Load,
			Score:   srv.Score,
			Status:  1,
		})
	}

	return resp, nil
}

// Connect selects and connects to the requested country or server, and ensures the Xray outbound exists.
func (s *PVPNService) Connect(ctx context.Context, req dto.PVPNConnectRequest) (*dto.PVPNConnectResponse, error) {
	country := strings.ToUpper(strings.TrimSpace(req.Country))
	server := strings.TrimSpace(req.Server)
	if country == "" && server == "" {
		country = "US"
	}

	targetServer, err := s.manager.Connect(ctx, country, server)
	if err != nil {
		return nil, NewSystemCommandError("连接 Proton 出口节点失败: "+err.Error(), err)
	}

	// Auto ensure proton outbound in Xray if requested or not yet existing
	outboundTag := "proton"
	if req.EnsureOutbound {
		if _, err := s.EnsureOutbound(ctx); err != nil {
			applogger.Warn("Failed to auto-ensure proton outbound: %v", err)
		}
	}

	return &dto.PVPNConnectResponse{
		Success:     true,
		Server:      targetServer.Name,
		Country:     targetServer.Country,
		OutboundTag: outboundTag,
		Message:     fmt.Sprintf("已成功连接至 %s (出口地区: %s)", targetServer.Name, targetServer.Country),
	}, nil
}

// Disconnect stops the wireproxy process.
func (s *PVPNService) Disconnect(ctx context.Context) (*dto.PVPNActionResponse, error) {
	if err := s.manager.Disconnect(ctx); err != nil {
		return nil, NewSystemCommandError("断开连接失败: "+err.Error(), err)
	}

	return &dto.PVPNActionResponse{
		Success: true,
		Message: "Proton Wireproxy 代理已断开",
	}, nil
}

// ServiceAction controls the wireproxy service (start/stop/restart).
func (s *PVPNService) ServiceAction(ctx context.Context, action string) (*dto.PVPNActionResponse, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	allowed := map[string]bool{"start": true, "stop": true, "restart": true, "status": true}
	if !allowed[action] {
		return nil, NewValidationError("不支持的服务操作: " + action)
	}

	switch action {
	case "start":
		if _, err := s.manager.Connect(ctx, "", ""); err != nil {
			return nil, NewSystemCommandError("启动 Wireproxy 失败: "+err.Error(), err)
		}
	case "stop":
		_ = s.manager.Disconnect(ctx)
	case "restart":
		_ = s.manager.Disconnect(ctx)
		if _, err := s.manager.Connect(ctx, "", ""); err != nil {
			return nil, NewSystemCommandError("重启 Wireproxy 失败: "+err.Error(), err)
		}
	}

	return &dto.PVPNActionResponse{
		Success: true,
		Message: fmt.Sprintf("Wireproxy 服务已执行 %s 操作", action),
	}, nil
}

// EnsureOutbound ensures that Xray has a SOCKS5 outbound pointing to local wireproxy (127.0.0.1:1080).
func (s *PVPNService) EnsureOutbound(ctx context.Context) (*dto.OutboundDTO, error) {
	var existing models.Outbound
	socksPort := s.getSocksPort()

	if err := s.db.WithContext(ctx).Where("tag = ?", "proton").First(&existing).Error; err == nil && existing.ID != "" {
		if existing.Type != models.OutboundSOCKS5 || existing.Port != socksPort || existing.Server != "127.0.0.1" {
			existing.Type = models.OutboundSOCKS5
			existing.Server = "127.0.0.1"
			existing.Port = socksPort
			existing.Enabled = true
			if err := s.db.WithContext(ctx).Save(&existing).Error; err != nil {
				return nil, NewInternalError("更新 proton 出站失败", err)
			}
		}
		dtoObj := toOutboundDTO(existing)
		return &dtoObj, nil
	}

	// Create new proton outbound
	newOutbound := models.Outbound{
		Tag:     "proton",
		Type:    models.OutboundSOCKS5,
		Server:  "127.0.0.1",
		Port:    socksPort,
		Enabled: true,
	}

	if err := s.db.WithContext(ctx).Create(&newOutbound).Error; err != nil {
		return nil, NewInternalError("创建 proton 出站配置失败", err)
	}

	dtoObj := toOutboundDTO(newOutbound)
	return &dtoObj, nil
}

// Install ensures wireproxy executable is downloaded and available on the host.
func (s *PVPNService) Install(ctx context.Context) (*dto.PVPNActionResponse, error) {
	binPath, err := s.manager.EnsureWireproxy(ctx)
	if err != nil {
		return nil, NewSystemCommandError("安装 wireproxy 失败: "+err.Error(), err)
	}

	return &dto.PVPNActionResponse{
		Success: true,
		Message: fmt.Sprintf("wireproxy 二进制已成功部署就绪: %s", binPath),
	}, nil
}

// GetConfig returns current Proton Wireproxy configuration.
func (s *PVPNService) GetConfig(ctx context.Context) (*dto.PVPNConfigResponse, error) {
	port := s.getSocksPort()
	host := "127.0.0.1"
	dataDir := "/opt/xray-panel/proton"
	sessionPath := ""
	if s.manager != nil {
		host = s.manager.GetSocksHost()
		dataDir = s.manager.GetDataDir()
		sessionPath = s.manager.GetSessionPath()
	}

	proxyURL := ""
	if s.db != nil {
		var setting models.Setting
		if err := s.db.WithContext(ctx).Where("key = ?", "pvpn_api_proxy_url").First(&setting).Error; err == nil {
			proxyURL = strings.TrimSpace(setting.Value)
		}
	}
	if proxyURL == "" && s.manager != nil {
		u := s.manager.GetClientBaseURL()
		if u != proton.ProtonAPIBaseURL {
			proxyURL = u
		}
	}

	return &dto.PVPNConfigResponse{
		SocksPort:   port,
		SocksHost:   host,
		DataDir:     dataDir,
		SessionPath: sessionPath,
		APIProxyURL: proxyURL,
	}, nil
}

// UpdateConfig updates the Proton WireProxy configuration (such as SOCKS5 port).
//
// Order matters: the manager (and a running wireproxy restart) is
// applied first, and the DB is written only after that succeeds, so a
// failed port change can no longer leave the DB committed while the
// manager still runs the old port. Proxy-URL and outbound persistence
// errors are returned, not swallowed.
func (s *PVPNService) UpdateConfig(ctx context.Context, req dto.PVPNConfigRequest) (*dto.PVPNConfigResponse, error) {
	if req.SocksPort <= 0 || req.SocksPort > 65535 {
		return nil, NewValidationError("端口号必须在 1 到 65535 之间")
	}

	// 0. Fail early when the new port is already taken by something
	//    else, before touching the manager or the DB.
	if req.SocksPort != s.getSocksPort() {
		if err := checkTCPPortFree(s.managerSocksHost(), req.SocksPort); err != nil {
			return nil, NewValidationError(err.Error())
		}
	}

	// 1. Update manager first (restarts wireproxy if running). On
	//    failure the DB is untouched.
	if s.manager != nil {
		if err := s.manager.SetSocksPort(ctx, req.SocksPort); err != nil {
			return nil, NewSystemCommandError("更新 WireProxy 端口失败: "+err.Error(), err)
		}
	}

	// 2. Persist the port setting in the database.
	if s.db != nil {
		var setting models.Setting
		if err := s.db.WithContext(ctx).Where("key = ?", "pvpn_socks_port").First(&setting).Error; err != nil {
			setting = models.Setting{
				Key:    "pvpn_socks_port",
				Value:  strconv.Itoa(req.SocksPort),
				Type:   "int",
				Remark: "Proton Wireproxy SOCKS5 listen port",
			}
			if err := s.db.WithContext(ctx).Create(&setting).Error; err != nil {
				return nil, NewInternalError("保存端口配置失败", err)
			}
		} else {
			setting.Value = strconv.Itoa(req.SocksPort)
			if err := s.db.WithContext(ctx).Save(&setting).Error; err != nil {
				return nil, NewInternalError("更新端口配置失败", err)
			}
		}

		// Update proxy URL if provided or modified.
		proxyVal := strings.TrimSpace(req.APIProxyURL)
		var proxySetting models.Setting
		if err := s.db.WithContext(ctx).Where("key = ?", "pvpn_api_proxy_url").First(&proxySetting).Error; err != nil {
			proxySetting = models.Setting{
				Key:    "pvpn_api_proxy_url",
				Value:  proxyVal,
				Type:   "string",
				Remark: "Proton API Proxy URL (e.g. Deno proxy)",
			}
			if err := s.db.WithContext(ctx).Create(&proxySetting).Error; err != nil {
				return nil, NewInternalError("保存代理 URL 配置失败", err)
			}
		} else {
			proxySetting.Value = proxyVal
			if err := s.db.WithContext(ctx).Save(&proxySetting).Error; err != nil {
				return nil, NewInternalError("更新代理 URL 配置失败", err)
			}
		}
	}

	// 3. Update outbound in DB if tag=proton exists.
	if s.db != nil {
		var outbound models.Outbound
		if err := s.db.WithContext(ctx).Where("tag = ?", "proton").First(&outbound).Error; err == nil && outbound.ID != "" {
			outbound.Port = req.SocksPort
			if err := s.db.WithContext(ctx).Save(&outbound).Error; err != nil {
				return nil, NewInternalError("更新 proton 出站端口失败", err)
			}
		}
	}

	res, err := s.GetConfig(ctx)
	if err != nil {
		return nil, err
	}
	res.Message = fmt.Sprintf("已成功更新 Proton 配置 (SOCKS5 端口: %d)", req.SocksPort)
	return res, nil
}

// managerSocksHost returns the SOCKS listen host of the proton manager.
func (s *PVPNService) managerSocksHost() string {
	if s.manager != nil {
		if host := s.manager.GetSocksHost(); host != "" {
			return host
		}
	}
	return "127.0.0.1"
}

// checkTCPPortFree dials host:port and reports an error when something
// is already listening there.
func checkTCPPortFree(host string, port int) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 200*time.Millisecond)
	if err != nil {
		return nil
	}
	_ = conn.Close()
	return fmt.Errorf("端口 %d 已被占用", port)
}

// Login triggers an explicit fresh guest login, fetches a 24h certificate, and refreshes nodes.
// If req.APIProxyURL is provided, it uses the API proxy to bypass datacenter IP CAPTCHA.
func (s *PVPNService) Login(ctx context.Context, req dto.PVPNLoginRequest) (*dto.PVPNLoginResponse, error) {
	if s.manager == nil {
		return nil, NewInternalError("Proton 引擎未就绪", nil)
	}

	proxyURL := strings.TrimSpace(req.APIProxyURL)
	if proxyURL == "" && s.db != nil {
		var setting models.Setting
		if err := s.db.WithContext(ctx).Where("key = ?", "pvpn_api_proxy_url").First(&setting).Error; err == nil {
			proxyURL = strings.TrimSpace(setting.Value)
		}
	}

	sess, challenge, err := s.manager.ForceLoginGuestWithProxy(ctx, proxyURL, strings.TrimSpace(req.CaptchaToken))
	if err != nil {
		return nil, NewSystemCommandError("Proton 访客登录失败: "+err.Error(), err)
	}

	if challenge != nil {
		return &dto.PVPNLoginResponse{
			Success:                 false,
			Message:                 fmt.Sprintf("Proton 要求人机验证 (Code %d): %s", challenge.Code, challenge.Error),
			HumanVerificationNeeded: true,
			CaptchaWebURL:           challenge.WebURL,
			CaptchaToken:            challenge.Token,
			CaptchaMethods:          challenge.Methods,
			SessionPath:             s.manager.GetSessionPath(),
		}, nil
	}

	return &dto.PVPNLoginResponse{
		Success:       true,
		Message:       "已成功获取最新 Proton 访客凭据与 24 小时 WireGuard 证书",
		CertExpiresAt: sess.CertExpiresAt,
		AuthMode:      sess.AuthMode,
		SessionPath:   s.manager.GetSessionPath(),
	}, nil
}

// ImportSession imports a session directly and synchronizes the WireGuard certificate.
func (s *PVPNService) ImportSession(ctx context.Context, req dto.PVPNImportSessionRequest) (*dto.PVPNLoginResponse, error) {
	if s.manager == nil {
		return nil, NewInternalError("Proton 引擎未就绪", nil)
	}

	token := strings.TrimSpace(req.AccessToken)
	if token == "" {
		return nil, NewValidationError("access_token 不能为空")
	}

	refreshToken := strings.TrimSpace(req.RefreshToken)
	if refreshToken == "" {
		return nil, NewValidationError("refresh_token 不能为空（Proton 会话需要 refresh_token 用于静默自动刷新，保证长期稳定有效）")
	}

	uid := strings.TrimSpace(req.UID)
	if uid == "" {
		uid = token
	}

	sess := &proton.Session{
		AccessToken:   token,
		RefreshToken:  refreshToken,
		UID:           uid,
		UserID:        strings.TrimSpace(req.UserID),
		WGPrivateKey:  strings.TrimSpace(req.WGPrivateKey),
		WGCertificate: strings.TrimSpace(req.WGCertificate),
		CertExpiresAt: req.CertExpiresAt,
		AuthMode:      "imported",
		UpdatedAt:     time.Now().Unix(),
	}

	if err := s.manager.ImportSession(ctx, sess); err != nil {
		return nil, NewValidationError("导入 Session 失败: " + err.Error())
	}

	loaded, _ := s.manager.LoadSession()
	exp := int64(0)
	if loaded != nil {
		exp = loaded.CertExpiresAt
	}

	return &dto.PVPNLoginResponse{
		Success:       true,
		Message:       "已成功导入 Proton Session 凭据并同步 WireGuard 证书",
		CertExpiresAt: exp,
		AuthMode:      "imported",
		SessionPath:   s.manager.GetSessionPath(),
	}, nil
}

func formatCountryName(code string) string {
	names := map[string]string{
		"US": "美国 (United States)",
		"NL": "荷兰 (Netherlands)",
		"JP": "日本 (Japan)",
		"CH": "瑞士 (Switzerland)",
		"DE": "德国 (Germany)",
		"GB": "英国 (United Kingdom)",
		"SG": "新加坡 (Singapore)",
		"CA": "加拿大 (Canada)",
		"FR": "法国 (France)",
		"AU": "澳大利亚 (Australia)",
		"HK": "中国香港 (Hong Kong)",
		"TW": "中国台湾 (Taiwan)",
		"KR": "韩国 (South Korea)",
		"SE": "瑞典 (Sweden)",
		"NO": "挪威 (Norway)",
		"IS": "冰岛 (Iceland)",
		"RO": "罗马尼亚 (Romania)",
		"ES": "西班牙 (Spain)",
		"IT": "意大利 (Italy)",
		"PL": "波兰 (Poland)",
		"BR": "巴西 (Brazil)",
		"IN": "印度 (India)",
	}
	if name, ok := names[code]; ok {
		return name
	}
	return code
}
