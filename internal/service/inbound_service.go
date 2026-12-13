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

	socketDir := s.socketDir()
	dtos := make([]dto.InboundDTO, len(inbounds))
	for i, inb := range inbounds {
		dtos[i] = toInboundDTO(inb, socketDir)
	}
	page, pageSize := pagedResponse(p, total)
	return &dto.InboundListResponse{Inbounds: dtos, Total: int(total), Page: page, PageSize: pageSize}, nil
}

func (s *InboundService) Get(id string) (*dto.InboundDTO, error) {
	var inb models.Inbound
	if err := s.db.Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&inb, "id = ?", id).Error; err != nil {
		return nil, NewNotFoundError("Inbound not found")
	}
	dto := toInboundDTO(inb, s.socketDir())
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
		Listen:         strings.TrimSpace(req.Listen),
		Path:           strings.TrimSpace(req.Path),
		ServiceName:    strings.TrimSpace(req.ServiceName),
		Host:           strings.TrimSpace(req.Host),
		Mode:           strings.TrimSpace(req.Mode),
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
		inb.UseUDS = false
		inb.ExcludeFromSub = true
		inb.DomainID = ""
		inb.ActualDomain = ""
		if inb.Listen == "" || inb.Listen == "127.0.0.1" {
			inb.Listen = "0.0.0.0"
		}
		if inb.WGMTU <= 0 {
			inb.WGMTU = 1420
		}
		if inb.WGLocalIP == "" {
			inb.WGLocalIP = "10.0.0.1/32"
		}
		if req.RandomPort || req.Port == 0 {
			inb.Port = s.randomInboundPort(51820, 61820)
		} else {
			if req.Port < 1024 || req.Port > 65535 {
				return nil, NewValidationError("端口范围必须在 1024 - 65535 之间")
			}
			inb.Port = req.Port
		}
	} else {
		transport := models.Transport(strings.TrimSpace(req.Transport))
		if transport == "" {
			transport = models.TransportXHTTP
		}
		if !isValidProxyTransport(transport) {
			return nil, NewValidationError("不支持的传输协议，允许值: xhttp, grpc, ws")
		}
		inb.Transport = transport

		useUDS := true
		if req.UseUDS != nil {
			useUDS = *req.UseUDS
		}
		inb.UseUDS = useUDS
		if inb.Listen == "" {
			inb.Listen = "127.0.0.1"
		}

		if !useUDS {
			if req.RandomPort || req.Port == 0 {
				inb.Port = s.randomInboundPort(10000, 60000)
			} else if req.Port < 1024 || req.Port > 65535 {
				return nil, NewValidationError("端口范围必须在 1024 - 65535 之间")
			} else {
				inb.Port = req.Port
			}
		} else {
			inb.Port = req.Port
		}

		if (transport == models.TransportWS || transport == models.TransportXHTTP) && (req.RandomPath || inb.Path == "") {
			inb.Path = "/" + randomHex(8)
		}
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
			// Stream SNI mode: a domain-bound inbound terminates TLS in
			// xray, so it needs a real TCP loopback port. UDS cannot be
			// the target of the nginx SNI map.
			if inb.UseUDS || inb.Port <= 0 || inb.Port < 1024 || inb.Port > 65535 {
				inb.UseUDS = false
				if inb.Port <= 0 || inb.Port < 1024 || inb.Port > 65535 {
					inb.Port = s.randomInboundPort(10000, 60000)
				}
			}
		}
	}

	mode, endpoints, err := validateModeAndEndpoints(inb.Protocol, inb.Transport, req.Mode, req.Endpoints)
	if err != nil {
		return nil, err
	}
	inb.Mode = mode
	if err := s.validatePortNotAPI(inb.Port, inb.UseUDS); err != nil {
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

	dto := toInboundDTO(inb, s.socketDir())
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
	existing.Mode = strings.TrimSpace(req.Mode)
	existing.Remark = strings.TrimSpace(req.Remark)
	existing.CustomSNI = strings.TrimSpace(req.CustomSNI)
	if listen := strings.TrimSpace(req.Listen); listen != "" {
		existing.Listen = listen
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}

	if existing.Protocol == models.ProtocolWireGuard {
		existing.Transport = models.TransportRAW
		existing.UseUDS = false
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
		if req.Port > 0 {
			if req.Port < 1024 || req.Port > 65535 {
				return nil, NewValidationError("端口范围必须在 1024 - 65535 之间")
			}
			existing.Port = req.Port
		}
		if existing.Listen == "" || existing.Listen == "127.0.0.1" {
			existing.Listen = "0.0.0.0"
		}
	} else {
		if t := strings.TrimSpace(req.Transport); t != "" {
			tr := models.Transport(t)
			if !isValidProxyTransport(tr) {
				return nil, NewValidationError("不支持的传输协议，允许值: xhttp, grpc, ws")
			}
			existing.Transport = tr
		}
		if req.UseUDS != nil {
			existing.UseUDS = *req.UseUDS
		}
		if req.Port > 0 {
			if !existing.UseUDS && (req.Port < 1024 || req.Port > 65535) {
				return nil, NewValidationError("端口范围必须在 1024 - 65535 之间")
			}
			existing.Port = req.Port
		}
		existing.ExcludeFromSub = req.ExcludeFromSub
		if existing.Listen == "" {
			existing.Listen = "127.0.0.1"
		}

		if (existing.Transport == models.TransportWS || existing.Transport == models.TransportXHTTP) && (req.RandomPath || existing.Path == "") {
			existing.Path = "/" + randomHex(8)
		}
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
			// Stream SNI mode: a domain-bound inbound terminates TLS in
			// xray, so it needs a real TCP loopback port (see Create).
			if existing.UseUDS || existing.Port <= 0 || existing.Port < 1024 || existing.Port > 65535 {
				existing.UseUDS = false
				if existing.Port <= 0 || existing.Port < 1024 || existing.Port > 65535 {
					existing.Port = s.randomInboundPort(10000, 60000)
				}
			}
		} else {
			existing.DomainID = ""
			existing.ActualDomain = ""
		}
	}

	// Mode/endpoints validation runs against the final protocol x
	// transport. Endpoints: nil (field omitted) keeps the existing
	// set; a present array (empty included) replaces it wholesale.
	// Kept endpoints (field omitted) must still satisfy the final
	// transport, e.g. switching xhttp -> grpc with a path endpoint.
	effectiveEndpoints := req.Endpoints
	if effectiveEndpoints == nil {
		var kept []models.InboundEndpoint
		if err := s.db.Where("inbound_id = ?", existing.ID).Find(&kept).Error; err == nil {
			for _, e := range kept {
				enabled := e.Enabled
				effectiveEndpoints = append(effectiveEndpoints, dto.UpsertInboundEndpointRequest{
					Remark: e.Remark, Address: e.Address, Port: e.Port,
					SNI: e.SNI, Host: e.Host, Path: e.Path,
					Enabled: &enabled, SortOrder: e.SortOrder,
				})
			}
		}
	}
	mode, endpoints, err := validateModeAndEndpoints(existing.Protocol, existing.Transport, req.Mode, effectiveEndpoints)
	if err != nil {
		return nil, err
	}
	existing.Mode = mode
	if err := s.validatePortNotAPI(existing.Port, existing.UseUDS); err != nil {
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
		if err := s.nginxGen.CleanupInboundConfigs(id); err != nil {
			applogger.Warn("Failed to cleanup old Nginx configs for inbound %s: %v", id, err)
		}
		if existing.DomainID != "" {
			var reloaded models.Inbound
			if err := s.db.Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&reloaded, "id = ?", id).Error; err == nil {
				existing = reloaded
				s.syncInboundNginx(&reloaded)
			}
		}
	} else if existing.DomainID != "" {
		_ = s.db.Preload("Domain").Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).First(&existing, "id = ?", id).Error
	}

	dto := toInboundDTO(existing, s.socketDir())
	return &dto, nil
}

func (s *InboundService) Delete(id string) (*dto.DeleteResponse, error) {
	var existing models.Inbound
	if err := s.db.First(&existing, "id = ?", id).Error; err != nil {
		return nil, NewNotFoundError("Inbound not found")
	}

	if s.nginxGen != nil {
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
	if err := s.db.Save(&inb).Error; err != nil {
		return nil, NewInternalError("Failed to toggle inbound", err)
	}
	dto := toInboundDTO(inb, s.socketDir())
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

func (s *InboundService) syncInboundNginx(inb *models.Inbound) {
	if s.nginxGen == nil || inb.Domain == nil {
		return
	}
	if _, err := syncManagedNginx(s.db, s.nginxGen, true, ""); err != nil {
		applogger.Warn("Failed to sync Nginx after inbound %s update: %v", inb.Tag, err)
	}
}

func (s *InboundService) socketDir() string {
	if s.cfg != nil && s.cfg.Xray.SocketDir != "" {
		return s.cfg.Xray.SocketDir
	}
	return "/dev/shm"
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

// validatePortNotAPI rejects a manually chosen inbound port that
// collides with the xray API inbound. UDS inbounds do not bind the
// port, so a placeholder value there is harmless.
func (s *InboundService) validatePortNotAPI(port int, useUDS bool) error {
	if !useUDS && port > 0 && port == s.apiPort() {
		return NewValidationError(fmt.Sprintf("端口 %d 与 Xray API 端口 (api_port) 冲突，请换一个端口", port))
	}
	return nil
}

func (s *InboundService) randomInboundPort(min, max int) int {
	return randomPortExcluding(min, max, s.apiPort())
}

// validateModeAndEndpoints enforces the protocol x transport matrix
// for mode and the endpoint field rules, returning the normalised
// mode to store ("" for non-xhttp) and the endpoint rows to persist
// (InboundID unset). Matrix:
//   - vless/trojan x xhttp: mode packet-up (default; ""/auto fold to
//     it) or stream-up; anything else rejected.
//   - vless/trojan x grpc/ws: mode must be empty.
//   - wireguard (raw placeholder): mode and endpoints must be empty.
func validateModeAndEndpoints(proto models.Protocol, transport models.Transport, rawMode string, reqEndpoints []dto.UpsertInboundEndpointRequest) (string, []models.InboundEndpoint, error) {
	mode := strings.TrimSpace(rawMode)
	if proto == models.ProtocolWireGuard {
		if mode != "" {
			return "", nil, NewValidationError("WireGuard 入站不支持 mode")
		}
		if len(reqEndpoints) > 0 {
			return "", nil, NewValidationError("WireGuard 入站不支持优选域名 endpoints（不进订阅）")
		}
		return "", nil, nil
	}
	storedMode := ""
	if transport == models.TransportXHTTP {
		m, ok := models.NormalizeXHTTPMode(mode)
		if !ok {
			return "", nil, NewValidationError("xhttp mode 只允许 packet-up 或 stream-up")
		}
		storedMode = m
	} else if mode != "" {
		return "", nil, NewValidationError(fmt.Sprintf("%s 传输不支持 mode（仅 xhttp 可填）", transport))
	}

	endpoints := make([]models.InboundEndpoint, 0, len(reqEndpoints))
	for i, e := range reqEndpoints {
		ep, err := validateEndpoint(transport, e)
		if err != nil {
			return "", nil, NewValidationError(fmt.Sprintf("endpoints[%d]: %s", i, err.Error()))
		}
		endpoints = append(endpoints, ep)
	}
	return storedMode, endpoints, nil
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

	sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.SNI), "."))
	if sni != "" && !isValidDomainName(sni, true) {
		return models.InboundEndpoint{}, fmt.Errorf("sni 必须是域名: %q", e.SNI)
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Host), "."))
	if host != "" && !isValidDomainName(host, true) {
		return models.InboundEndpoint{}, fmt.Errorf("host 必须是域名: %q", e.Host)
	}

	path := strings.TrimSpace(e.Path)
	if path != "" {
		if transport == models.TransportGRPC {
			return models.InboundEndpoint{}, fmt.Errorf("grpc 入站的 endpoint 不能填 path（serviceName 是入站级配置，不能按优选域名覆盖）")
		}
		if !strings.HasPrefix(path, "/") {
			return models.InboundEndpoint{}, fmt.Errorf("path 必须以 / 开头: %q", e.Path)
		}
		if strings.ContainsAny(path, " \t\r\n#\\") {
			return models.InboundEndpoint{}, fmt.Errorf("path 含非法字符: %q", e.Path)
		}
	}

	enabled := true
	if e.Enabled != nil {
		enabled = *e.Enabled
	}
	return models.InboundEndpoint{
		Remark:    strings.TrimSpace(e.Remark),
		Address:   address,
		Port:      port,
		SNI:       sni,
		Host:      host,
		Path:      path,
		Enabled:   enabled,
		SortOrder: e.SortOrder,
	}, nil
}

// isValidDomainName checks DNS label rules. requireDot demands at
// least one dot (SNI/Host); addresses may be single-label hostnames.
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
			SNI: e.SNI, Host: e.Host, Path: e.Path,
			Enabled: e.Enabled, SortOrder: e.SortOrder,
		}
	}
	return out
}

func toInboundDTO(i models.Inbound, socketDir string) dto.InboundDTO {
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

	sockPath := ""
	if i.UseUDS {
		sockPath = i.SocketPath(socketDir)
	}

	return dto.InboundDTO{
		ID:             i.ID,
		Tag:            i.Tag,
		Protocol:       string(i.Protocol),
		Transport:      string(i.Transport),
		Port:           i.Port,
		Listen:         i.Listen,
		DomainID:       i.DomainID,
		Domain:         domainSummary,
		Path:           i.Path,
		ServiceName:    i.ServiceName,
		Host:           i.Host,
		Mode:           i.Mode,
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
		UseUDS:         i.UseUDS,
		SocketPath:     sockPath,
		Remark:         i.Remark,
		CreatedAt:      i.CreatedAt,
		UpdatedAt:      i.UpdatedAt,
	}
}
