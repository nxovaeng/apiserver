package service

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"gorm.io/gorm"

	"xray-panel-server/internal/config"
	"xray-panel-server/internal/dto"
	applogger "xray-panel-server/internal/logger"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/nginx"
)

// InboundService manages Xray inbounds and Nginx reverse proxy sync.
type InboundService struct {
	db       *gorm.DB
	cfg      *config.Config
	nginxGen *nginx.ConfigGenerator
}

func NewInboundService(db *gorm.DB, cfg *config.Config, nginxGen *nginx.ConfigGenerator) *InboundService {
	wireNginxGen(db, cfg, nginxGen)
	return &InboundService{db: db, cfg: cfg, nginxGen: nginxGen}
}

func (s *InboundService) List(p dto.Pagination) (*dto.InboundListResponse, error) {
	tx := s.db.Model(&models.Inbound{}).Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).Order("created_at DESC")
	total, err := countTotal(tx)
	if err != nil {
		return nil, NewInternalError("Failed to fetch inbounds", err)
	}
	var inbounds []models.Inbound
	if err := applyPagination(tx, p).Find(&inbounds).Error; err != nil {
		return nil, NewInternalError("Failed to fetch inbounds", err)
	}

	dtos := make([]dto.InboundDTO, len(inbounds))
	for i, inb := range inbounds {
		dtos[i] = toInboundDTO(inb)
	}
	page, pageSize := pagedResponse(p, total)
	return &dto.InboundListResponse{Inbounds: dtos, Total: int(total), Page: page, PageSize: pageSize}, nil
}

func (s *InboundService) Get(id string) (*dto.InboundDTO, error) {
	var inb models.Inbound
	if err := s.db.Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&inb, "id = ?", id).Error; err != nil {
		return nil, NewNotFoundError("Inbound not found")
	}
	dto := toInboundDTO(inb)
	return &dto, nil
}

func (s *InboundService) Create(req dto.UpsertInboundRequest) (*dto.InboundDTO, error) {
	proto := models.Protocol(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = models.ProtocolVLESS
	}
	if !isValidInboundProtocol(proto) {
		return nil, NewValidationError("不支持的入站协议，允许值: vless, trojan, wireguard")
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	inb := models.Inbound{
		Tag:            strings.TrimSpace(req.Tag),
		Protocol:       proto,
		Path:           strings.TrimSpace(req.Path),
		ServiceName:    strings.TrimSpace(req.ServiceName),
		Host:           strings.TrimSpace(req.Host),
		CustomSNI:      strings.TrimSpace(req.CustomSNI),
		WGSecretKey:    strings.TrimSpace(req.WGSecretKey),
		WGPublicKey:    strings.TrimSpace(req.WGPublicKey),
		WGPeerPubKey:   strings.TrimSpace(req.WGPeerPubKey),
		WGMTU:          req.WGMTU,
		WGLocalIP:      strings.TrimSpace(req.WGLocalIP),
		ExcludeFromSub: req.ExcludeFromSub,
		Enabled:        enabled,
		Remark:         strings.TrimSpace(req.Remark),
	}

	if proto == models.ProtocolWireGuard {
		if inb.WGSecretKey == "" {
			return nil, NewValidationError("WireGuard 入站需要填写私钥")
		}
		if inb.WGPublicKey == "" {
			pub, err := models.DeriveWGPublicKey(inb.WGSecretKey)
			if err != nil {
				return nil, NewValidationError("WireGuard 私钥格式无效: " + err.Error())
			}
			inb.WGPublicKey = pub
		}
		inb.Transport = models.TransportRAW
		inb.ExcludeFromSub = true
		inb.DomainID = ""
		inb.ActualDomain = ""
		if inb.WGMTU <= 0 {
			inb.WGMTU = 1420
		}
		if inb.WGLocalIP == "" {
			inb.WGLocalIP = "10.0.0.1/32"
		}
		port, err := s.resolveInboundPort(req, 51820, 61820, "")
		if err != nil {
			return nil, err
		}
		inb.Port = port
	} else {
		transport := models.Transport(strings.TrimSpace(req.Transport))
		if transport == "" {
			transport = models.TransportXHTTP
		}
		if !isValidProxyTransport(transport) {
			return nil, NewValidationError("不支持的传输协议，允许值: xhttp, grpc, ws")
		}
		inb.Transport = transport

		// Proxy inbounds always listen on TCP 127.0.0.1:<port>:
		// domain-bound ones terminate TLS in xray behind the nginx
		// stream SNI map; domain-less ones (security none) are reached
		// through a tunnel / local reverse proxy.
		port, err := s.resolveInboundPort(req, 10000, 60000, "")
		if err != nil {
			return nil, err
		}
		inb.Port = port

		inb.Path = resolveInboundPath(transport, inb.Path, req.RandomPath)
		if transport == models.TransportGRPC && inb.ServiceName == "" {
			inb.ServiceName = "grpc-" + randomHex(4)
		}

		if domainID := strings.TrimSpace(req.DomainID); domainID != "" {
			actualDomain, err := s.resolveActualDomain(domainID)
			if err != nil {
				return nil, err
			}
			inb.DomainID = domainID
			inb.ActualDomain = actualDomain
		}
	}

	endpoints, err := validateEndpoints(inb.Protocol, inb.Transport, req.Endpoints)
	if err != nil {
		return nil, err
	}
	if err := s.validateLocationConflicts(inb, ""); err != nil {
		return nil, err
	}

	err = s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&inb).Error; err != nil {
			return err
		}
		for i := range endpoints {
			endpoints[i].InboundID = inb.ID
		}
		if len(endpoints) > 0 {
			if err := tx.Create(&endpoints).Error; err != nil {
				return err
			}
		}
		inb.Endpoints = endpoints
		return nil
	})
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, NewConflictError("入站标签已存在")
		}
		return nil, NewInternalError("创建入站失败", err)
	}

	if inb.DomainID != "" && s.nginxGen != nil {
		var loaded models.Inbound
		if err := s.db.Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&loaded, "id = ?", inb.ID).Error; err == nil {
			inb = loaded
			s.syncInboundNginx(&loaded)
		}
	}

	dto := toInboundDTO(inb)
	return &dto, nil
}

func (s *InboundService) Update(id string, req dto.UpsertInboundRequest) (*dto.InboundDTO, error) {
	var existing models.Inbound
	if err := s.db.First(&existing, "id = ?", id).Error; err != nil {
		return nil, NewNotFoundError("Inbound not found")
	}

	if tag := strings.TrimSpace(req.Tag); tag != "" {
		existing.Tag = tag
	}
	if proto := strings.TrimSpace(req.Protocol); proto != "" {
		p := models.Protocol(proto)
		if !isValidInboundProtocol(p) {
			return nil, NewValidationError("不支持的入站协议，允许值: vless, trojan, wireguard")
		}
		existing.Protocol = p
	}

	existing.Path = strings.TrimSpace(req.Path)
	existing.ServiceName = strings.TrimSpace(req.ServiceName)
	existing.Host = strings.TrimSpace(req.Host)
	existing.Remark = strings.TrimSpace(req.Remark)
	existing.CustomSNI = strings.TrimSpace(req.CustomSNI)
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}

	if existing.Protocol == models.ProtocolWireGuard {
		existing.Transport = models.TransportRAW
		existing.ExcludeFromSub = true
		existing.DomainID = ""
		existing.ActualDomain = ""

		if sk := strings.TrimSpace(req.WGSecretKey); sk != "" {
			existing.WGSecretKey = sk
			if strings.TrimSpace(req.WGPublicKey) == "" {
				pub, err := models.DeriveWGPublicKey(sk)
				if err != nil {
					return nil, NewValidationError("WireGuard 私钥格式无效: " + err.Error())
				}
				existing.WGPublicKey = pub
			}
		}
		if pk := strings.TrimSpace(req.WGPublicKey); pk != "" {
			existing.WGPublicKey = pk
		}
		existing.WGPeerPubKey = strings.TrimSpace(req.WGPeerPubKey)
		if lip := strings.TrimSpace(req.WGLocalIP); lip != "" {
			existing.WGLocalIP = lip
		}
		if req.WGMTU > 0 {
			existing.WGMTU = req.WGMTU
		}
		port, err := s.resolveUpdatePort(req, 51820, 61820, &existing)
		if err != nil {
			return nil, err
		}
		existing.Port = port
	} else {
		if t := strings.TrimSpace(req.Transport); t != "" {
			tr := models.Transport(t)
			if !isValidProxyTransport(tr) {
				return nil, NewValidationError("不支持的传输协议，允许值: xhttp, grpc, ws")
			}
			existing.Transport = tr
		}
		port, err := s.resolveUpdatePort(req, 10000, 60000, &existing)
		if err != nil {
			return nil, err
		}
		existing.Port = port
		existing.ExcludeFromSub = req.ExcludeFromSub

		existing.Path = resolveInboundPath(existing.Transport, existing.Path, req.RandomPath)
		if existing.Transport == models.TransportGRPC && existing.ServiceName == "" {
			existing.ServiceName = "grpc-" + randomHex(4)
		}

		domainID := strings.TrimSpace(req.DomainID)
		if domainID != "" {
			if domainID != existing.DomainID || existing.ActualDomain == "" {
				actualDomain, err := s.resolveActualDomain(domainID)
				if err != nil {
					return nil, err
				}
				existing.ActualDomain = actualDomain
			}
			existing.DomainID = domainID
		} else {
			existing.DomainID = ""
			existing.ActualDomain = ""
		}
	}

	// Endpoint validation runs against the final protocol x
	// transport. Endpoints: nil (field omitted) keeps the existing
	// set; a present array (empty included) replaces it wholesale.
	// Kept endpoints (field omitted) must still satisfy the final
	// transport, e.g. switching xhttp -> ws with a mode endpoint.
	effectiveEndpoints := req.Endpoints
	if effectiveEndpoints == nil {
		var kept []models.InboundEndpoint
		if err := s.db.Where("inbound_id = ?", existing.ID).Find(&kept).Error; err == nil {
			for _, e := range kept {
				enabled := e.Enabled
				effectiveEndpoints = append(effectiveEndpoints, dto.UpsertInboundEndpointRequest{
					Remark: e.Remark, Address: e.Address, Port: e.Port,
					Mode:    e.Mode,
					Enabled: &enabled, SortOrder: e.SortOrder,
				})
			}
		}
	}
	endpoints, err := validateEndpoints(existing.Protocol, existing.Transport, effectiveEndpoints)
	if err != nil {
		return nil, err
	}
	if err := s.validateLocationConflicts(existing, existing.ID); err != nil {
		return nil, err
	}

	err = s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(&existing).Error; err != nil {
			return err
		}
		if req.Endpoints != nil {
			if err := tx.Where("inbound_id = ?", existing.ID).Delete(&models.InboundEndpoint{}).Error; err != nil {
				return err
			}
			for i := range endpoints {
				endpoints[i].InboundID = existing.ID
			}
			if len(endpoints) > 0 {
				if err := tx.Create(&endpoints).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, NewConflictError("入站标签已存在")
		}
		return nil, NewInternalError("更新入站失败", err)
	}
	if req.Endpoints != nil {
		existing.Endpoints = endpoints
	} else if s.nginxGen == nil || existing.DomainID == "" {
		// DTO must carry the kept endpoints even when the nginx reload
		// below does not run.
		_ = s.db.Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&existing, "id = ?", id).Error
	}

	if s.nginxGen != nil {
		// Http mode: the aggregated domain file is regenerated by the
		// sync below; per-inbound cleanup could delete it (and its
		// manual locations) via a stale record tie.
		if models.GetFrontMode(s.db) != models.FrontModeHTTP {
			if err := s.nginxGen.CleanupInboundConfigs(id); err != nil {
				applogger.Warn("Failed to cleanup old Nginx configs for inbound %s: %v", id, err)
			}
		}
		if existing.DomainID != "" || models.GetFrontMode(s.db) == models.FrontModeHTTP {
			var reloaded models.Inbound
			if err := s.db.Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&reloaded, "id = ?", id).Error; err == nil {
				existing = reloaded
				s.syncInboundNginx(&reloaded)
			}
		}
	} else if existing.DomainID != "" {
		_ = s.db.Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&existing, "id = ?", id).Error
	}

	dto := toInboundDTO(existing)
	return &dto, nil
}

func (s *InboundService) Delete(id string) (*dto.DeleteResponse, error) {
	var existing models.Inbound
	if err := s.db.First(&existing, "id = ?", id).Error; err != nil {
		return nil, NewNotFoundError("Inbound not found")
	}

	if s.nginxGen != nil && models.GetFrontMode(s.db) != models.FrontModeHTTP {
		if err := s.nginxGen.CleanupInboundConfigs(id); err != nil {
			applogger.Warn("Failed to cleanup Nginx configs for inbound %s: %v", id, err)
		}
	}

	err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("inbound_id = ?", id).Delete(&models.InboundEndpoint{}).Error; err != nil {
			return err
		}
		return tx.Delete(&models.Inbound{}, "id = ?", id).Error
	})
	if err != nil {
		return nil, NewInternalError("Failed to delete inbound", err)
	}

	if s.nginxGen != nil {
		if _, syncErr := syncManagedNginx(s.db, s.nginxGen, true, ""); syncErr != nil {
			applogger.Warn("Failed to re-sync Nginx after deleting inbound %s: %v", id, syncErr)
		}
	}

	return &dto.DeleteResponse{ID: id, Deleted: true}, nil
}

func (s *InboundService) Toggle(id string) (*dto.InboundDTO, error) {
	var inb models.Inbound
	if err := s.db.Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&inb, "id = ?", id).Error; err != nil {
		return nil, NewNotFoundError("Inbound not found")
	}
	inb.Enabled = !inb.Enabled
	if inb.Enabled {
		if err := s.validateLocationConflicts(inb, inb.ID); err != nil {
			return nil, err
		}
	}
	if err := s.db.Save(&inb).Error; err != nil {
		return nil, NewInternalError("Failed to toggle inbound", err)
	}
	if s.nginxGen != nil && models.GetFrontMode(s.db) == models.FrontModeHTTP {
		if _, syncErr := syncManagedNginx(s.db, s.nginxGen, true, ""); syncErr != nil {
			applogger.Warn("Failed to sync Nginx after toggling inbound %s: %v", inb.Tag, syncErr)
		}
	}
	dto := toInboundDTO(inb)
	return &dto, nil
}

func (s *InboundService) GetWGClientConfig(id string) (*dto.InboundWGClientConfigResponse, error) {
	var inb models.Inbound
	if err := s.db.First(&inb, "id = ?", id).Error; err != nil {
		return nil, NewNotFoundError("Inbound not found")
	}
	if inb.Protocol != models.ProtocolWireGuard {
		return nil, NewValidationError("Not a WireGuard inbound")
	}

	peerIP := "10.0.0.2/32"
	if inb.WGLocalIP != "" {
		ipPart := inb.WGLocalIP
		if idx := strings.Index(ipPart, "/"); idx != -1 {
			ipPart = ipPart[:idx]
		}
		if ip := net.ParseIP(ipPart).To4(); ip != nil {
			ip[3]++
			peerIP = ip.String() + "/32"
		}
	}

	serverHost := resolvePublicHost(s.db)
	if serverHost == "" {
		serverHost = "<SERVER_IP>"
	}
	endpoint := fmt.Sprintf("%s:%d", serverHost, inb.Port)

	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	sb.WriteString("PrivateKey = <客户端私钥>\n")
	sb.WriteString(fmt.Sprintf("Address = %s\n", peerIP))
	sb.WriteString("DNS = 1.1.1.1\n\n")
	sb.WriteString("[Peer]\n")
	sb.WriteString(fmt.Sprintf("PublicKey = %s\n", inb.WGPublicKey))
	sb.WriteString(fmt.Sprintf("Endpoint = %s\n", endpoint))
	sb.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	sb.WriteString("PersistentKeepalive = 25\n")
	if inb.WGMTU > 0 {
		sb.WriteString(fmt.Sprintf("MTU = %d\n", inb.WGMTU))
	}

	return &dto.InboundWGClientConfigResponse{
		InboundID:       inb.ID,
		InboundTag:      inb.Tag,
		ServerPublicKey: inb.WGPublicKey,
		ServerHost:      serverHost,
		Port:            inb.Port,
		Endpoint:        endpoint,
		PeerIP:          peerIP,
		MTU:             inb.WGMTU,
		WGConf:          sb.String(),
	}, nil
}

func (s *InboundService) resolveActualDomain(domainID string) (string, error) {
	var domain models.Domain
	if err := s.db.First(&domain, "id = ?", domainID).Error; err != nil {
		return "", NewValidationError("关联域名不存在")
	}
	isWildcard := domain.IsWildcard || strings.HasPrefix(domain.Domain, "*.")
	if isWildcard {
		baseDomain := strings.TrimPrefix(domain.Domain, "*.")
		return generateRandomSubdomain() + "." + baseDomain, nil
	}
	return domain.Domain, nil
}

// validateLocationConflicts rejects, in http front mode, an enabled
// domain-bound inbound whose location prefix collides with another
// enabled inbound on the same domain or with the subscription / API /
// speedtest locations sharing that domain. Stream mode does not
// route by location, so paths there keep their existing freedom;
// switching to http re-checks everything in the precheck.
func (s *InboundService) validateLocationConflicts(candidate models.Inbound, excludeID string) error {
	if models.GetFrontMode(s.db) != models.FrontModeHTTP {
		return nil
	}
	if !candidate.Enabled || candidate.Protocol == models.ProtocolWireGuard || candidate.DomainID == "" {
		return nil
	}
	domain := inboundEffectiveDomain(candidate)
	if domain == "" {
		var dom models.Domain
		if err := s.db.First(&dom, "id = ?", candidate.DomainID).Error; err == nil {
			domain = strings.TrimSpace(dom.Domain)
		}
	}
	if domain == "" {
		return nil
	}
	entry, err := nginx.InboundLocationEntry(candidate)
	if err != nil {
		return NewValidationError(err.Error())
	}
	entries := []nginx.LocationEntry{entry}

	var others []models.Inbound
	if err := s.db.Preload("Domain").Where("enabled = ?", true).Find(&others).Error; err != nil {
		return NewInternalError("Failed to load inbounds for location conflict check", err)
	}
	for _, other := range others {
		if other.ID == excludeID || other.Domain == nil {
			continue
		}
		if !strings.EqualFold(inboundEffectiveDomain(other), domain) {
			continue
		}
		e, err := nginx.InboundLocationEntry(other)
		if err != nil {
			return NewValidationError(err.Error())
		}
		entries = append(entries, e)
	}
	if models.GetSubNginxEnabled(s.db) && strings.EqualFold(models.GetSubDomain(s.db), domain) {
		entries = append(entries, nginx.LocationEntry{Prefix: models.GetSubPath(s.db) + "/", Label: "订阅反代"})
	}
	if models.GetAPINginxEnabled(s.db) && strings.EqualFold(models.GetAPIDomain(s.db), domain) {
		entries = append(entries, nginx.LocationEntry{Prefix: "/api/v1/", Label: "API 反代"})
	}
	if models.GetSettingValue(s.db, "speedtest_enabled", "false") == "true" &&
		strings.EqualFold(strings.TrimSpace(models.GetSettingValue(s.db, "speedtest_domain", "")), domain) {
		sub, err := normalizeSpeedtestSubpath(models.GetSettingValue(s.db, "speedtest_subpath", "/speedtest"))
		if err == nil {
			entries = append(entries, nginx.LocationEntry{Prefix: sub + "/50mb.bin", Label: "测速文件", Exact: true})
		}
	}
	if err := nginx.CheckLocationPrefixConflicts(entries); err != nil {
		return NewValidationError("域名 " + domain + ": " + err.Error())
	}
	return nil
}

func (s *InboundService) syncInboundNginx(inb *models.Inbound) {
	if s.nginxGen == nil {
		return
	}
	if inb.Domain == nil && models.GetFrontMode(s.db) != models.FrontModeHTTP {
		return
	}
	if _, err := syncManagedNginx(s.db, s.nginxGen, true, ""); err != nil {
		applogger.Warn("Failed to sync Nginx after inbound %s update: %v", inb.Tag, err)
	}
}

func isValidInboundProtocol(p models.Protocol) bool {
	return p == models.ProtocolVLESS || p == models.ProtocolTrojan || p == models.ProtocolWireGuard
}

func isValidProxyTransport(t models.Transport) bool {
	return t == models.TransportXHTTP || t == models.TransportGRPC || t == models.TransportWS
}

// apiPort is the configured xray API port, or the default when the
// service was built without config.
func (s *InboundService) apiPort() int {
	if s.cfg != nil && s.cfg.Xray.APIPort > 0 {
		return s.cfg.Xray.APIPort
	}
	return config.DefaultAPIPort
}

// resolveInboundPort picks the listen port for a new inbound:
// RandomPort or Port==0 auto-allocates inside [min,max]; a manual
// port must be 1024-65535. Either way the result never collides with
// the xray API port or any existing inbound port (all inbounds share
// one port namespace, WireGuard included, for simplicity).
func (s *InboundService) resolveInboundPort(req dto.UpsertInboundRequest, min, max int, excludeID string) (int, error) {
	if req.RandomPort || req.Port == 0 {
		return s.allocateInboundPort(min, max, excludeID)
	}
	if req.Port < 1024 || req.Port > 65535 {
		return 0, NewValidationError("端口范围必须在 1024 - 65535 之间")
	}
	if err := s.validatePortAvailable(req.Port, excludeID); err != nil {
		return 0, err
	}
	return req.Port, nil
}

// resolveUpdatePort is resolveInboundPort for updates: RandomPort
// re-allocates, a manual Port>0 is validated, Port==0 keeps the
// existing port (allocating only if it is somehow unusable).
func (s *InboundService) resolveUpdatePort(req dto.UpsertInboundRequest, min, max int, existing *models.Inbound) (int, error) {
	if req.RandomPort {
		return s.allocateInboundPort(min, max, existing.ID)
	}
	if req.Port > 0 {
		if req.Port < 1024 || req.Port > 65535 {
			return 0, NewValidationError("端口范围必须在 1024 - 65535 之间")
		}
		if err := s.validatePortAvailable(req.Port, existing.ID); err != nil {
			return 0, err
		}
		return req.Port, nil
	}
	if existing.Port < 1024 || existing.Port > 65535 {
		return s.allocateInboundPort(min, max, existing.ID)
	}
	return existing.Port, nil
}

// validatePortAvailable rejects a manual port that collides with the
// xray API inbound or another inbound (named by tag in the error).
func (s *InboundService) validatePortAvailable(port int, excludeID string) error {
	if port == s.apiPort() {
		return NewValidationError(fmt.Sprintf("端口 %d 与 Xray API 端口 (api_port) 冲突，请换一个端口", port))
	}
	var clash models.Inbound
	q := s.db.Where("port = ?", port)
	if excludeID != "" {
		q = q.Where("id != ?", excludeID)
	}
	if err := q.First(&clash).Error; err == nil {
		return NewValidationError(fmt.Sprintf("端口 %d 已被入站 [%s] 使用，请换一个端口", port, clash.Tag))
	}
	return nil
}

// allocateInboundPort returns a free port in [min,max], excluding the
// API port and every existing inbound port (except excludeID, the
// inbound being updated). Random tries first, then a deterministic
// scan; a fully occupied range is a clear error, not a silent clash.
func (s *InboundService) allocateInboundPort(min, max int, excludeID string) (int, error) {
	used := map[int]bool{s.apiPort(): true}
	var ports []int
	q := s.db.Model(&models.Inbound{})
	if excludeID != "" {
		q = q.Where("id != ?", excludeID)
	}
	if err := q.Pluck("port", &ports).Error; err != nil {
		return 0, NewInternalError("查询已用端口失败", err)
	}
	for _, p := range ports {
		used[p] = true
	}
	for i := 0; i < 128; i++ {
		if p := randomPort(min, max); !used[p] {
			return p, nil
		}
	}
	for p := min; p <= max; p++ {
		if !used[p] {
			return p, nil
		}
	}
	return 0, NewValidationError(fmt.Sprintf("端口范围 %d-%d 内无可用端口（已被其他入站或 api_port 占满）", min, max))
}

// resolveInboundPath finalises an inbound path on create/update.
// xhttp paths are forced under the fixed /x/ prefix (unset or
// RandomPath generates /x/<8 hex>); ws keeps its path as-is with a
// random one when unset; grpc has no path.
func resolveInboundPath(transport models.Transport, path string, randomPath bool) string {
	switch transport {
	case models.TransportXHTTP:
		if randomPath {
			return models.XHTTPPathPrefix + randomHex(4)
		}
		if normalized := models.NormalizeXHTTPPath(path); normalized != "" {
			return normalized
		}
		return models.XHTTPPathPrefix + randomHex(4)
	case models.TransportWS:
		if randomPath || path == "" {
			return "/" + randomHex(8)
		}
		return path
	default:
		return path
	}
}

// validateEndpoints enforces the endpoint field rules against the
// final protocol x transport, returning the rows to persist
// (InboundID unset). WireGuard inbounds take no endpoints; endpoint
// mode is xhttp-only (see validateEndpoint).
func validateEndpoints(proto models.Protocol, transport models.Transport, reqEndpoints []dto.UpsertInboundEndpointRequest) ([]models.InboundEndpoint, error) {
	if proto == models.ProtocolWireGuard {
		if len(reqEndpoints) > 0 {
			return nil, NewValidationError("WireGuard 入站不支持优选域名 endpoints（不进订阅）")
		}
		return nil, nil
	}
	endpoints := make([]models.InboundEndpoint, 0, len(reqEndpoints))
	for i, e := range reqEndpoints {
		ep, err := validateEndpoint(transport, e)
		if err != nil {
			return nil, NewValidationError(fmt.Sprintf("endpoints[%d]: %s", i, err.Error()))
		}
		endpoints = append(endpoints, ep)
	}
	return endpoints, nil
}

func validateEndpoint(transport models.Transport, e dto.UpsertInboundEndpointRequest) (models.InboundEndpoint, error) {
	address := strings.TrimSpace(e.Address)
	address = strings.TrimPrefix(address, "[")
	address = strings.TrimSuffix(address, "]")
	if address == "" {
		return models.InboundEndpoint{}, fmt.Errorf("address 必填")
	}
	if ip := net.ParseIP(address); ip != nil {
		address = ip.String()
	} else if isValidDomainName(address, false) {
		address = strings.ToLower(strings.TrimSuffix(address, "."))
	} else {
		return models.InboundEndpoint{}, fmt.Errorf("address 必须是域名或 IP: %q", e.Address)
	}

	port := e.Port
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return models.InboundEndpoint{}, fmt.Errorf("port 必须在 1 - 65535 之间")
	}

	// Mode is the client-side XHTTP mode for this connect target.
	// Only xhttp endpoints may carry it; empty normalises to
	// packet-up. The server inbound always accepts all three
	// (mode=auto), so endpoints of one inbound may differ.
	mode := strings.ToLower(strings.TrimSpace(e.Mode))
	if transport != models.TransportXHTTP {
		if mode != "" {
			return models.InboundEndpoint{}, fmt.Errorf("%s 传输的 endpoint 不支持 mode（仅 xhttp 可填）", transport)
		}
	} else {
		m, ok := models.NormalizeXHTTPMode(mode)
		if !ok {
			return models.InboundEndpoint{}, fmt.Errorf("mode 只允许 packet-up / stream-up / stream-one: %q", e.Mode)
		}
		mode = m
	}

	enabled := true
	if e.Enabled != nil {
		enabled = *e.Enabled
	}
	return models.InboundEndpoint{
		Remark:    strings.TrimSpace(e.Remark),
		Address:   address,
		Port:      port,
		Mode:      mode,
		Enabled:   enabled,
		SortOrder: e.SortOrder,
	}, nil
}

// isValidDomainName checks DNS label rules. requireDot demands at
// least one dot; addresses may be single-label hostnames.
func isValidDomainName(s string, requireDot bool) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	if requireDot && !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func toEndpointDTOs(eps []models.InboundEndpoint) []dto.InboundEndpointDTO {
	sorted := make([]models.InboundEndpoint, len(eps))
	copy(sorted, eps)
	sort.SliceStable(sorted, func(a, b int) bool { return sorted[a].SortOrder < sorted[b].SortOrder })
	out := make([]dto.InboundEndpointDTO, len(sorted))
	for i, e := range sorted {
		port := e.Port
		if port == 0 {
			port = 443
		}
		out[i] = dto.InboundEndpointDTO{
			ID: e.ID, Remark: e.Remark, Address: e.Address, Port: port,
			Mode:    e.Mode,
			Enabled: e.Enabled, SortOrder: e.SortOrder,
		}
	}
	return out
}

func toInboundDTO(i models.Inbound) dto.InboundDTO {
	var domainSummary *dto.DomainSummaryDTO
	if i.Domain != nil {
		domainSummary = &dto.DomainSummaryDTO{
			ID:         i.Domain.ID,
			Domain:     i.Domain.Domain,
			Type:       string(i.Domain.Type),
			IsWildcard: i.Domain.IsWildcard,
			Enabled:    i.Domain.Enabled,
		}
	}

	return dto.InboundDTO{
		ID:             i.ID,
		Tag:            i.Tag,
		Protocol:       string(i.Protocol),
		Transport:      string(i.Transport),
		Port:           i.Port,
		DomainID:       i.DomainID,
		Domain:         domainSummary,
		Path:           i.Path,
		ServiceName:    i.ServiceName,
		Host:           i.Host,
		ActualDomain:   i.ActualDomain,
		CustomSNI:      i.CustomSNI,
		Endpoints:      toEndpointDTOs(i.Endpoints),
		HasWGSecretKey: i.WGSecretKey != "",
		WGPublicKey:    i.WGPublicKey,
		WGPeerPubKey:   i.WGPeerPubKey,
		WGMTU:          i.WGMTU,
		WGLocalIP:      i.WGLocalIP,
		ExcludeFromSub: i.ExcludeFromSub,
		Enabled:        i.Enabled,
		Remark:         i.Remark,
		CreatedAt:      i.CreatedAt,
		UpdatedAt:      i.UpdatedAt,
	}
}
