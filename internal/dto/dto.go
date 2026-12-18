package dto

import "time"

// Pagination carries list paging parameters (?page=&page_size=).
//
// Normalized defaults: page=1, page_size=50, page_size capped at 200.
// Invalid values (0, negative, unparsable) fall back to the defaults.
const (
	DefaultPageSize = 50
	MaxPageSize     = 200
)

type Pagination struct {
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
	// All disables paging and returns every row. Internal (non-HTTP)
	// callers only; HTTP handlers always go through Normalized.
	All bool `json:"-"`
}

// PaginationAll returns every row without paging (internal use only, e.g.
// CLI token listing that must not truncate).
// Do not mutate the returned value.
var PaginationAll = Pagination{Page: 1, All: true}

func (p Pagination) Normalized() Pagination {
	if p.All {
		return Pagination{Page: 1, All: true}
	}
	if p.Page < 1 {
		p.Page = 1
	}
	if p.PageSize <= 0 {
		p.PageSize = DefaultPageSize
	}
	if p.PageSize > MaxPageSize {
		p.PageSize = MaxPageSize
	}
	return p
}

// Offset returns the row offset for the normalized page.
func (p Pagination) Offset() int {
	if p.All {
		return 0
	}
	return (p.Page - 1) * p.PageSize
}

// DeleteResponse represents the standard deletion result.
type DeleteResponse struct {
	ID      string `json:"id"`
	Deleted bool   `json:"deleted"`
}

// ===== Health & Auth & Tokens =====

type HealthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type AuthVerifyResponse struct {
	Valid            bool   `json:"valid"`
	TokenID          string `json:"token_id"`
	TokenName        string `json:"token_name"`
	TokenPrefix      string `json:"token_prefix"`
	TokenRole        string `json:"token_role"`
	Version          string `json:"version"`
	ServerPublicHost string `json:"server_public_host"`
	SubDomain        string `json:"sub_domain"`
	SubPath          string `json:"sub_path"`
	PanelTitle       string `json:"panel_title"`
}

type APITokenDTO struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Role        string     `json:"role"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Revoked     bool       `json:"revoked"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	LastIP      string     `json:"last_ip"`
	CreatedAt   time.Time  `json:"created_at"`
}

type TokenListResponse struct {
	Tokens   []APITokenDTO `json:"tokens"`
	Total    int           `json:"total"`
	Page     int           `json:"page"`
	PageSize int           `json:"page_size"`
}

type CreateTokenRequest struct {
	Name        string `json:"name" binding:"required,min=1,max=64"`
	ExpiresDays *int   `json:"expires_days"`
	// Role is "admin" (default) or "read-only". Read-only tokens may only
	// perform safe reads and cannot manage tokens or change anything.
	Role string `json:"role,omitempty"`
}

type CreateTokenResponse struct {
	Token          APITokenDTO `json:"token"`
	PlaintextToken string      `json:"plaintext_token"`
}

type TokenDeleteResponse struct {
	ID      string `json:"id"`
	Revoked bool   `json:"revoked"`
	Deleted bool   `json:"deleted"`
}

// ===== Audit log =====

type AuditLogDTO struct {
	ID          string    `json:"id"`
	CreatedAt   time.Time `json:"created_at"`
	TokenID     string    `json:"token_id"`
	TokenName   string    `json:"token_name"`
	TokenPrefix string    `json:"token_prefix"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Params      string    `json:"params"`
	StatusCode  int       `json:"status_code"`
	Success     bool      `json:"success"`
	ClientIP    string    `json:"client_ip"`
}

type AuditLogListResponse struct {
	Logs  []AuditLogDTO `json:"logs"`
	Total int64         `json:"total"`
}

// ===== Dashboard =====

type DashboardCounts struct {
	Total  int64 `json:"total"`
	Active int64 `json:"active"`
}

type DashboardTraffic struct {
	UsersTrafficUsedBytes int64  `json:"users_traffic_used_bytes"`
	MonthlyNetSentBytes   uint64 `json:"monthly_net_sent_bytes"`
	MonthlyNetRecvBytes   uint64 `json:"monthly_net_recv_bytes"`
	MonthlyNetTotalBytes  uint64 `json:"monthly_net_total_bytes"`
	BaselineMonth         string `json:"baseline_month"`
}

type DashboardSystemMetrics struct {
	Hostname        string  `json:"hostname"`
	OS              string  `json:"os"`
	Platform        string  `json:"platform"`
	UptimeSeconds   uint64  `json:"uptime_seconds"`
	GoVersion       string  `json:"go_version"`
	CPUModel        string  `json:"cpu_model"`
	CPUCores        int     `json:"cpu_cores"`
	CPUUsagePercent float64 `json:"cpu_usage_percent"`
	MemTotalBytes   uint64  `json:"mem_total_bytes"`
	MemUsedBytes    uint64  `json:"mem_used_bytes"`
	MemFreeBytes    uint64  `json:"mem_free_bytes"`
	MemPercent      float64 `json:"mem_percent"`
	DiskTotalBytes  uint64  `json:"disk_total_bytes"`
	DiskUsedBytes   uint64  `json:"disk_used_bytes"`
	DiskFreeBytes   uint64  `json:"disk_free_bytes"`
	DiskPercent     float64 `json:"disk_percent"`
}

type DashboardServices struct {
	XrayActive           bool   `json:"xray_active"`
	XrayStatus           string `json:"xray_status"`
	WireguardInstalled   bool   `json:"wireguard_installed"`
	WireguardActive      bool   `json:"wireguard_active"`
	WireguardInterface   string `json:"wireguard_interface"`
	WireguardOnlinePeers int    `json:"wireguard_online_peers"`
	WireguardTotalPeers  int    `json:"wireguard_total_peers"`
}

type DashboardResponse struct {
	Users        DashboardCounts        `json:"users"`
	Inbounds     DashboardCounts        `json:"inbounds"`
	Outbounds    DashboardCounts        `json:"outbounds"`
	Domains      DashboardCounts        `json:"domains"`
	RoutingRules DashboardCounts        `json:"routing_rules"`
	Traffic      DashboardTraffic       `json:"traffic"`
	System       DashboardSystemMetrics `json:"system"`
	Services     DashboardServices      `json:"services"`
}

// ===== Users =====

type UserSubURLs struct {
	Base64       string `json:"base64"`
	Plain        string `json:"plain"`
	JSON         string `json:"json"`
	YAML         string `json:"yaml"`
	RelativePath string `json:"relative_path"`
}

type UserDTO struct {
	ID                    string      `json:"id"`
	UUID                  string      `json:"uuid"`
	Name                  string      `json:"name"`
	Email                 string      `json:"email"`
	TrafficLimitBytes     int64       `json:"traffic_limit_bytes"`
	TrafficUsedBytes      int64       `json:"traffic_used_bytes"`
	RemainingTrafficBytes int64       `json:"remaining_traffic_bytes"`
	TrafficResetAt        *time.Time  `json:"traffic_reset_at"`
	ExpiryDate            *time.Time  `json:"expiry_date"`
	RemainingDays         int         `json:"remaining_days"`
	Enabled               bool        `json:"enabled"`
	IsActive              bool        `json:"is_active"`
	SubPath               string      `json:"sub_path"`
	SubURLs               UserSubURLs `json:"sub_urls"`
	Note                  string      `json:"note"`
	WGPubKey              string      `json:"wg_pub_key"`
	CreatedAt             time.Time   `json:"created_at"`
	UpdatedAt             time.Time   `json:"updated_at"`
}

type UserListResponse struct {
	Users    []UserDTO `json:"users"`
	Total    int       `json:"total"`
	Page     int       `json:"page"`
	PageSize int       `json:"page_size"`
}

type CreateUserRequest struct {
	Name              string     `json:"name" binding:"required,min=1"`
	Email             string     `json:"email"`
	UUID              string     `json:"uuid"`
	TrafficLimitBytes int64      `json:"traffic_limit_bytes"`
	ExpiryDate        *time.Time `json:"expiry_date"`
	ExpireDays        *int       `json:"expire_days"`
	Enabled           *bool      `json:"enabled"`
	Note              string     `json:"note"`
	WGPubKey          string     `json:"wg_pub_key"`
}

type UpdateUserRequest struct {
	Name              string     `json:"name" binding:"required,min=1"`
	Email             string     `json:"email"`
	UUID              string     `json:"uuid"`
	TrafficLimitBytes int64      `json:"traffic_limit_bytes"`
	ExpiryDate        *time.Time `json:"expiry_date"`
	Enabled           *bool      `json:"enabled"`
	Note              string     `json:"note"`
	WGPubKey          string     `json:"wg_pub_key"`
}

// ===== Inbounds =====

type DomainSummaryDTO struct {
	ID         string `json:"id"`
	Domain     string `json:"domain"`
	Type       string `json:"type"`
	IsWildcard bool   `json:"is_wildcard"`
	Enabled    bool   `json:"enabled"`
}

// InboundEndpointDTO is one preferred connect address of an inbound.
// SNI/Host/Path are not per-endpoint fields: subscriptions always
// derive them from the inbound (SNI domain, transport Host rule,
// inbound path).
type InboundEndpointDTO struct {
	ID        string `json:"id"`
	Remark    string `json:"remark"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Mode      string `json:"mode"`
	Enabled   bool   `json:"enabled"`
	SortOrder int    `json:"sort_order"`
}

// UpsertInboundEndpointRequest is the write shape of an endpoint.
// Enabled is a pointer so an omitted value defaults to true.
// Port 0 defaults to 443.
type UpsertInboundEndpointRequest struct {
	Remark    string `json:"remark"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Mode      string `json:"mode"`
	Enabled   *bool  `json:"enabled"`
	SortOrder int    `json:"sort_order"`
}

type InboundDTO struct {
	ID             string               `json:"id"`
	Tag            string               `json:"tag"`
	Protocol       string               `json:"protocol"`
	Transport      string               `json:"transport"`
	Port           int                  `json:"port"`
	DomainID       string               `json:"domain_id"`
	Domain         *DomainSummaryDTO    `json:"domain"`
	Path           string               `json:"path"`
	ServiceName    string               `json:"service_name"`
	Host           string               `json:"host"`
	ActualDomain   string               `json:"actual_domain"`
	CustomSNI      string               `json:"custom_sni"`
	Endpoints      []InboundEndpointDTO `json:"endpoints"`
	HasWGSecretKey bool                 `json:"has_wg_secret_key"`
	WGPublicKey    string               `json:"wg_public_key"`
	WGPeerPubKey   string               `json:"wg_peer_pub_key"`
	WGMTU          int                  `json:"wg_mtu"`
	WGLocalIP      string               `json:"wg_local_ip"`
	ExcludeFromSub bool                 `json:"exclude_from_sub"`
	Enabled        bool                 `json:"enabled"`
	Remark         string               `json:"remark"`
	CreatedAt      time.Time            `json:"created_at"`
	UpdatedAt      time.Time            `json:"updated_at"`
}

type InboundListResponse struct {
	Inbounds []InboundDTO `json:"inbounds"`
	Total    int          `json:"total"`
	Page     int          `json:"page"`
	PageSize int          `json:"page_size"`
}

type UpsertInboundRequest struct {
	Tag         string `json:"tag"`
	Protocol    string `json:"protocol"`
	Transport   string `json:"transport"`
	Port        int    `json:"port"`
	DomainID    string `json:"domain_id"`
	Path        string `json:"path"`
	ServiceName string `json:"service_name"`
	Host        string `json:"host"`
	CustomSNI   string `json:"custom_sni"`
	// Endpoints replaces the whole endpoint set when present
	// (including an empty array, which clears it). Omitting the
	// field on update keeps the existing endpoints.
	Endpoints      []UpsertInboundEndpointRequest `json:"endpoints"`
	WGSecretKey    string                         `json:"wg_secret_key"`
	WGPublicKey    string                         `json:"wg_public_key"`
	WGPeerPubKey   string                         `json:"wg_peer_pub_key"`
	WGMTU          int                            `json:"wg_mtu"`
	WGLocalIP      string                         `json:"wg_local_ip"`
	ExcludeFromSub bool                           `json:"exclude_from_sub"`
	Enabled        *bool                          `json:"enabled"`
	RandomPort     bool                           `json:"random_port"`
	RandomPath     bool                           `json:"random_path"`
	Remark         string                         `json:"remark"`
}

type InboundWGClientConfigResponse struct {
	InboundID       string `json:"inbound_id"`
	InboundTag      string `json:"inbound_tag"`
	ServerPublicKey string `json:"server_public_key"`
	ServerHost      string `json:"server_host"`
	Port            int    `json:"port"`
	Endpoint        string `json:"endpoint"`
	PeerIP          string `json:"peer_ip"`
	MTU             int    `json:"mtu"`
	WGConf          string `json:"wg_conf"`
}

// ===== Outbounds =====

type OutboundDTO struct {
	ID                string    `json:"id"`
	Tag               string    `json:"tag"`
	Type              string    `json:"type"`
	Server            string    `json:"server"`
	Port              int       `json:"port"`
	Username          string    `json:"username"`
	HasPassword       bool      `json:"has_password"`
	HasWGSecretKey    bool      `json:"has_wg_secret_key"`
	WGClientPubKey    string    `json:"wg_client_pub_key"`
	WGPublicKey       string    `json:"wg_public_key"`
	WGReserved        string    `json:"wg_reserved"`
	WGLocalIPv4       string    `json:"wg_local_ipv4"`
	WGLocalIPv6       string    `json:"wg_local_ipv6"`
	WGMTU             int       `json:"wg_mtu"`
	WGDNS             string    `json:"wg_dns"`
	HasTrojanPassword bool      `json:"has_trojan_password"`
	TrojanSNI         string    `json:"trojan_sni"`
	TrojanNetwork     string    `json:"trojan_network"`
	UUID              string    `json:"uuid"`
	Flow              string    `json:"flow"`
	Security          string    `json:"security"`
	Network           string    `json:"network"`
	HeaderType        string    `json:"header_type"`
	RequestHost       string    `json:"request_host"`
	Path              string    `json:"path"`
	ServiceName       string    `json:"service_name"`
	TLS               bool      `json:"tls"`
	TLSServerName     string    `json:"tls_server_name"`
	TLSALPN           string    `json:"tls_alpn"`
	Reality           bool      `json:"reality"`
	RealityPubKey     string    `json:"reality_pubkey"`
	RealityShortID    string    `json:"reality_short_id"`
	RealitySNI        string    `json:"reality_sni"`
	Enabled           bool      `json:"enabled"`
	Priority          int       `json:"priority"`
	Remark            string    `json:"remark"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type OutboundListResponse struct {
	Outbounds []OutboundDTO `json:"outbounds"`
	Total     int           `json:"total"`
	Page      int           `json:"page"`
	PageSize  int           `json:"page_size"`
}

type UpsertOutboundRequest struct {
	Tag            string `json:"tag"`
	Type           string `json:"type" binding:"required"`
	Server         string `json:"server"`
	Port           int    `json:"port"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	WGSecretKey    string `json:"wg_secret_key"`
	WGClientPubKey string `json:"wg_client_pub_key"`
	WGPublicKey    string `json:"wg_public_key"`
	WGReserved     string `json:"wg_reserved"`
	WGLocalIPv4    string `json:"wg_local_ipv4"`
	WGLocalIPv6    string `json:"wg_local_ipv6"`
	WGMTU          int    `json:"wg_mtu"`
	WGDNS          string `json:"wg_dns"`
	TrojanPassword string `json:"trojan_password"`
	TrojanSNI      string `json:"trojan_sni"`
	TrojanNetwork  string `json:"trojan_network"`
	UUID           string `json:"uuid"`
	Flow           string `json:"flow"`
	Security       string `json:"security"`
	Network        string `json:"network"`
	HeaderType     string `json:"header_type"`
	RequestHost    string `json:"request_host"`
	Path           string `json:"path"`
	ServiceName    string `json:"service_name"`
	TLS            bool   `json:"tls"`
	TLSServerName  string `json:"tls_server_name"`
	TLSALPN        string `json:"tls_alpn"`
	Reality        bool   `json:"reality"`
	RealityPubKey  string `json:"reality_pubkey"`
	RealityShortID string `json:"reality_short_id"`
	RealitySNI     string `json:"reality_sni"`
	Enabled        *bool  `json:"enabled"`
	Priority       int    `json:"priority"`
	Remark         string `json:"remark"`
}

type ImportShareLinkRequest struct {
	Link string `json:"link" binding:"required"`
}

type ParseWireGuardConfigRequest struct {
	Config string `json:"config" binding:"required"`
}

type ParsedWireGuardConfig struct {
	PrivateKey      string `json:"private_key"`
	ClientPublicKey string `json:"client_public_key"`
	PublicKey       string `json:"public_key"`
	Endpoint        string `json:"endpoint"`
	Server          string `json:"server"`
	Port            int    `json:"port"`
	Address         string `json:"address"`
	LocalIPv4       string `json:"local_ipv4"`
	LocalIPv6       string `json:"local_ipv6"`
	DNS             string `json:"dns"`
	MTU             int    `json:"mtu"`
}

type OutboundTestResult struct {
	Success    bool   `json:"success"`
	Message    string `json:"message"`
	LatencyMs  int64  `json:"latency_ms,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	OutboundIP string `json:"outbound_ip,omitempty"`
	Location   string `json:"location,omitempty"`
}

type WGKeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// ===== Routing =====

type RoutingRuleDTO struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	InboundTag  string    `json:"inbound_tag"`
	Domains     string    `json:"domains"`
	IPs         string    `json:"ips"`
	GeoSiteTags string    `json:"geosite_tags"`
	GeoIPCodes  string    `json:"geoip_codes"`
	Protocols   string    `json:"protocols"`
	OutboundTag string    `json:"outbound_tag"`
	Priority    int       `json:"priority"`
	Enabled     bool      `json:"enabled"`
	Remark      string    `json:"remark"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type RoutingRuleListResponse struct {
	Rules    []RoutingRuleDTO `json:"rules"`
	Total    int              `json:"total"`
	Page     int              `json:"page"`
	PageSize int              `json:"page_size"`
}

type UpsertRoutingRuleRequest struct {
	Name        string `json:"name" binding:"required"`
	Type        string `json:"type" binding:"required"`
	InboundTag  string `json:"inbound_tag"`
	Domains     string `json:"domains"`
	IPs         string `json:"ips"`
	GeoSiteTags string `json:"geosite_tags"`
	GeoIPCodes  string `json:"geoip_codes"`
	Protocols   string `json:"protocols"`
	OutboundTag string `json:"outbound_tag" binding:"required"`
	Priority    int    `json:"priority"`
	Enabled     *bool  `json:"enabled"`
	Remark      string `json:"remark"`
}

type ImportPresetResponse struct {
	Preset        string           `json:"preset"`
	ImportedCount int              `json:"imported_count"`
	SkippedCount  int              `json:"skipped_count"`
	Rules         []RoutingRuleDTO `json:"rules"`
}

type GeoDataInfo struct {
	GeoSiteAvailable bool     `json:"geosite_available"`
	GeoIPAvailable   bool     `json:"geoip_available"`
	GeoSiteTags      []string `json:"geosite_tags"`
	GeoIPCodes       []string `json:"geoip_codes"`
}

// ===== Domains & Certificates =====

type DomainDTO struct {
	ID             string     `json:"id"`
	Domain         string     `json:"domain"`
	Type           string     `json:"type"`
	IsWildcard     bool       `json:"is_wildcard"`
	CertPath       string     `json:"cert_path"`
	KeyPath        string     `json:"key_path"`
	Enabled        bool       `json:"enabled"`
	HasCert        bool       `json:"has_cert"`
	CertExpiryDate *time.Time `json:"cert_expiry_date"`
	DaysToExpiry   *int       `json:"days_to_expiry"`
	CertIssuer     string     `json:"cert_issuer"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type DomainListResponse struct {
	Domains  []DomainDTO `json:"domains"`
	Total    int         `json:"total"`
	Page     int         `json:"page"`
	PageSize int         `json:"page_size"`
}

type UpsertDomainRequest struct {
	Domain     string `json:"domain" binding:"required"`
	Type       string `json:"type"`
	IsWildcard bool   `json:"is_wildcard"`
	CertPath   string `json:"cert_path"`
	KeyPath    string `json:"key_path"`
	Enabled    *bool  `json:"enabled"`
}

type ImportCertRequest struct {
	Domain   string `json:"domain" binding:"required"`
	CertPath string `json:"cert_path" binding:"required"`
	KeyPath  string `json:"key_path" binding:"required"`
}

type UploadCertRequest struct {
	Domain  string `json:"domain" binding:"required"`
	Type    string `json:"type"`
	CertPEM string `json:"cert_pem" binding:"required"`
	KeyPEM  string `json:"key_pem" binding:"required"`
	Enabled *bool  `json:"enabled"`
}

type IssueCertRequest struct {
	AccountID       string `json:"account_id"` // empty = default acme account
	ReloadCmd       string `json:"reload_cmd"` // empty = reload nginx + restart xray preset
	Domain          string `json:"domain" binding:"required"`
	IncludeWildcard bool   `json:"include_wildcard"`
	Type            string `json:"type"`
	Provider        string `json:"provider" binding:"required"` // cf | luadns
	CFToken         string `json:"cf_token"`
	CFKey           string `json:"cf_key"`
	CFEmail         string `json:"cf_email"`
	CFZoneID        string `json:"cf_zone_id"`
	LuaKey          string `json:"lua_key"`
	LuaEmail        string `json:"lua_email"`
	CAServer        string `json:"ca_server"` // letsencrypt | zerossl
	Email           string `json:"email"`
	Force           bool   `json:"force"`
}

type IssueCertResponse struct {
	Domain         DomainDTO `json:"domain"`
	AccountID      string    `json:"account_id"`
	Provider       string    `json:"provider"`
	CAServer       string    `json:"ca_server"`
	ReusedExisting bool      `json:"reused_existing"`
	Output         string    `json:"output"`
	Warnings       []string  `json:"warnings"`
}

// ===== ACME account / certificate management =====

// AcmeAccountDTO is one acme.sh account profile. No DNS credentials:
// those stay in the account's acme.sh account.conf only.
type AcmeAccountDTO struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Slug       string    `json:"slug"`
	CAServer   string    `json:"ca_server"`
	Email      string    `json:"email"`
	IsDefault  bool      `json:"is_default"`
	CertCount  int       `json:"cert_count"`
	ConfigHome string    `json:"config_home"`
	CertHome   string    `json:"cert_home"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type AcmeAccountListResponse struct {
	Accounts []AcmeAccountDTO `json:"accounts"`
}

type CreateAcmeAccountRequest struct {
	Name     string `json:"name" binding:"required"`
	Slug     string `json:"slug"` // empty = derive from name; [a-z0-9][a-z0-9-]*
	CAServer string `json:"ca_server"`
	Email    string `json:"email"`
}

// AcmeCertDTO is one row of the acme management list: an acme.sh renewal
// entry, a panel Domain record, or both merged.
type AcmeCertDTO struct {
	AccountID      string     `json:"account_id"`
	Domain         string     `json:"domain"` // main domain (no *. prefix)
	SANDomains     string     `json:"san_domains"`
	KeyLength      string     `json:"key_length"`
	IsECC          bool       `json:"is_ecc"`
	CA             string     `json:"ca"`
	CreatedAt      string     `json:"created_at"`
	NextRenewAt    *time.Time `json:"next_renew_at"`
	ReloadCmd      string     `json:"reload_cmd"`
	RealCertPath   string     `json:"real_cert_path"`
	RealKeyPath    string     `json:"real_key_path"`
	RealFullChain  string     `json:"real_fullchain_path"`
	CertDir        string     `json:"cert_dir"`
	Status         string     `json:"status"` // linked | acme_only | panel_only
	PanelDomainID  string     `json:"panel_domain_id"`
	PanelDomain    string     `json:"panel_domain"`
	CertExpiryDate *time.Time `json:"cert_expiry_date"`
	DaysToExpiry   *int       `json:"days_to_expiry"`
}

type AcmeCertListResponse struct {
	Account  AcmeAccountDTO `json:"account"`
	Certs    []AcmeCertDTO  `json:"certs"`
	Warnings []string       `json:"warnings"`
}

type RemoveAcmeCertRequest struct {
	AccountID         string `json:"account_id"`
	Domain            string `json:"domain" binding:"required"`
	DeletePanelRecord bool   `json:"delete_panel_record"`
	DeleteFiles       bool   `json:"delete_files"`
}

type RemoveAcmeCertResponse struct {
	Domain             string `json:"domain"`
	Removed            bool   `json:"removed"`
	PanelRecordDeleted bool   `json:"panel_record_deleted"`
	FilesDeleted       bool   `json:"files_deleted"`
	Output             string `json:"output"`
}

type UpdateAcmeReloadCmdRequest struct {
	AccountID string `json:"account_id"`
	Domain    string `json:"domain" binding:"required"`
	ReloadCmd string `json:"reload_cmd"`
}

type UpdateAcmeReloadCmdResponse struct {
	Domain    string `json:"domain"`
	ReloadCmd string `json:"reload_cmd"`
	Output    string `json:"output"`
}

// ===== WireGuard =====

type WGServiceStatus struct {
	IsLinux         bool   `json:"is_linux"`
	IsInstalled     bool   `json:"is_installed"`
	IsActive        bool   `json:"is_active"`
	IsEnabled       bool   `json:"is_enabled"`
	InterfaceName   string `json:"interface_name"`
	ListenPort      int    `json:"listen_port"`
	PublicKey       string `json:"public_key"`
	Address         string `json:"address"`
	TotalPeers      int    `json:"total_peers"`
	ActivePeers     int    `json:"active_peers"`
	OnlinePeers     int    `json:"online_peers"`
	PortConflict    bool   `json:"port_conflict"`
	ConflictInbound string `json:"conflict_inbound"`
	IPv4Forwarding  bool   `json:"ipv4_forwarding"`
	IPv6Forwarding  bool   `json:"ipv6_forwarding"`
	EnableNAT       bool   `json:"enable_nat"`
}

type WGSetupEnvResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

type WGServiceActionResponse struct {
	Action  string          `json:"action"`
	Success bool            `json:"success"`
	Status  WGServiceStatus `json:"status"`
}

type WGServerConfigDTO struct {
	ID            uint      `json:"id"`
	InterfaceName string    `json:"interface_name"`
	HasPrivateKey bool      `json:"has_private_key"`
	PublicKey     string    `json:"public_key"`
	ListenPort    int       `json:"listen_port"`
	Address       string    `json:"address"`
	MTU           int       `json:"mtu"`
	EnableNAT     bool      `json:"enable_nat"`
	PostUp        string    `json:"post_up"`
	PostDown      string    `json:"post_down"`
	Enabled       bool      `json:"enabled"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type UpdateWGServerRequest struct {
	InterfaceName string `json:"interface_name"`
	ListenPort    int    `json:"listen_port"`
	Address       string `json:"address"`
	MTU           int    `json:"mtu"`
	PrivateKey    string `json:"private_key"`
	EnableNAT     *bool  `json:"enable_nat"`
	PostUp        string `json:"post_up"`
	PostDown      string `json:"post_down"`
	Enabled       *bool  `json:"enabled"`
}

type WGPeerRuntimeStats struct {
	PublicKey       string     `json:"public_key"`
	Endpoint        string     `json:"endpoint"`
	AllowedIPs      string     `json:"allowed_ips"`
	LatestHandshake *time.Time `json:"latest_handshake"`
	HandshakeAgo    string     `json:"handshake_ago"`
	TransferRx      int64      `json:"transfer_rx"`
	TransferTx      int64      `json:"transfer_tx"`
	TransferRxHuman string     `json:"transfer_rx_human"`
	TransferTxHuman string     `json:"transfer_tx_human"`
	IsOnline        bool       `json:"is_online"`
}

type WGPeerDTO struct {
	ID                  uint               `json:"id"`
	Name                string             `json:"name"`
	PublicKey           string             `json:"public_key"`
	HasPrivateKey       bool               `json:"has_private_key"`
	HasPresharedKey     bool               `json:"has_preshared_key"`
	AllowedIPs          string             `json:"allowed_ips"`
	Endpoint            string             `json:"endpoint"`
	PersistentKeepalive int                `json:"persistent_keepalive"`
	Enabled             bool               `json:"enabled"`
	Runtime             WGPeerRuntimeStats `json:"runtime"`
	CreatedAt           time.Time          `json:"created_at"`
	UpdatedAt           time.Time          `json:"updated_at"`
}

type WGPeerListResponse struct {
	Peers           []WGPeerDTO `json:"peers"`
	NextAvailableIP string      `json:"next_available_ip"`
	Total           int         `json:"total"`
	Page            int         `json:"page"`
	PageSize        int         `json:"page_size"`
}

type UpsertWGPeerRequest struct {
	Name                string `json:"name" binding:"required"`
	PublicKey           string `json:"public_key"`
	PrivateKey          string `json:"private_key"`
	PresharedKey        string `json:"preshared_key"`
	AllowedIPs          string `json:"allowed_ips"`
	Endpoint            string `json:"endpoint"`
	PersistentKeepalive int    `json:"persistent_keepalive"`
	Enabled             *bool  `json:"enabled"`
}

type WGPeerExportConfigResponse struct {
	PeerID        uint   `json:"peer_id"`
	PeerName      string `json:"peer_name"`
	ServerHost    string `json:"server_host"`
	Endpoint      string `json:"endpoint"`
	WGConf        string `json:"wg_conf"`
	XrayJSON      string `json:"xray_json"`
	HasPrivateKey bool   `json:"has_private_key"`
}

// ===== Xray, Settings, Panel & Logs =====

type XrayStatusResponse struct {
	Status string `json:"status"`
	Active bool   `json:"active"`
}

type XrayRestartResponse struct {
	Restarted bool   `json:"restarted"`
	Status    string `json:"status"`
	Active    bool   `json:"active"`
}

type XrayConfigResponse struct {
	Config      map[string]interface{} `json:"config"`
	Raw         string                 `json:"raw"`
	CurrentHash string                 `json:"current_hash"`
	AppliedHash string                 `json:"applied_hash"`
	Dirty       bool                   `json:"dirty"`
}

type XrayApplyRequest struct {
	Hot   bool `json:"hot"`
	Force bool `json:"force"`
}

type XrayApplyResponse struct {
	Applied   bool     `json:"applied"`
	Method    string   `json:"method"`
	ConfigLen int      `json:"config_len"`
	Changed   bool     `json:"changed"`
	Warnings  []string `json:"warnings,omitempty"`
	Message   string   `json:"message"`
}

type SettingsDTO struct {
	PanelTitle              string `json:"panel_title"`
	SubDomain               string `json:"sub_domain"`
	SubPath                 string `json:"sub_path"`
	SubNginxEnabled         bool   `json:"sub_nginx_enabled"`
	APIDomain               string `json:"api_domain"`
	APINginxEnabled         bool   `json:"api_nginx_enabled"`
	ServerPublicHost        string `json:"server_public_host"`
	XrayLogLevel            string `json:"xray_log_level"`
	EnableTrafficStats      bool   `json:"enable_traffic_stats"`
	EnableSniffing          bool   `json:"enable_sniffing"`
	DefaultTrafficLimit     int64  `json:"default_traffic_limit"`
	DefaultExpireDays       int    `json:"default_expire_days"`
	DirectDomainStrategy    string `json:"direct_domain_strategy"`
	CNIPFallback            string `json:"cn_ip_fallback"`
	MonthlyNetBaselineSent  string `json:"monthly_net_baseline_sent"`
	MonthlyNetBaselineRecv  string `json:"monthly_net_baseline_recv"`
	MonthlyNetBaselineMonth string `json:"monthly_net_baseline_month"`
	// FrontMode is the global front-door mode: stream (default) or http.
	FrontMode string `json:"front_mode"`
}

type UpdateSettingsRequest struct {
	PanelTitle           *string `json:"panel_title"`
	SubDomain            *string `json:"sub_domain"`
	SubPath              *string `json:"sub_path"`
	SubNginxEnabled      *bool   `json:"sub_nginx_enabled"`
	APIDomain            *string `json:"api_domain"`
	APINginxEnabled      *bool   `json:"api_nginx_enabled"`
	ServerPublicHost     *string `json:"server_public_host"`
	XrayLogLevel         *string `json:"xray_log_level"`
	EnableTrafficStats   *bool   `json:"enable_traffic_stats"`
	EnableSniffing       *bool   `json:"enable_sniffing"`
	DefaultTrafficLimit  *int64  `json:"default_traffic_limit"`
	DefaultExpireDays    *int    `json:"default_expire_days"`
	DirectDomainStrategy *string `json:"direct_domain_strategy"`
	CNIPFallback         *string `json:"cn_ip_fallback"`
	// FrontMode, when set to a different mode, runs the transactional
	// front-mode switch (precheck + file-set swap + nginx restart +
	// xray restart, rolled back on failure); invalid values are rejected.
	FrontMode *string `json:"front_mode"`
}

// SpeedtestStatus is the state of the speedtest origin (the 50MB test
// file served by nginx for the cfst client probes).
type SpeedtestStatus struct {
	Enabled    bool   `json:"enabled"`
	Domain     string `json:"domain"`
	SubPath    string `json:"sub_path"`
	FileExists bool   `json:"file_exists"`
	FileSize   int64  `json:"file_size"`
	// URL is the full test-file URL when enabled and a domain is set.
	URL string `json:"url"`
	// ConfigPath is the managed nginx config file while enabled.
	ConfigPath string `json:"config_path"`
}

// UpdateSpeedtestRequest updates the speedtest domain/subpath. When the
// origin is enabled the nginx config is rewritten and reloaded.
type UpdateSpeedtestRequest struct {
	Domain  *string `json:"domain"`
	SubPath *string `json:"sub_path"`
}

// ApplyNginxRequest optionally carries the certificate record the user
// picked in the UI dropdown. When set, the backend validates and uses
// exactly that record instead of re-matching by domain name, so the
// record shown as matched in the UI is the one written into the config.
// Empty keeps the legacy match-by-domain behaviour.
type ApplyNginxRequest struct {
	CertDomainID string `json:"cert_domain_id"`
}

type SubscriptionNginxResponse struct {
	Enabled           bool     `json:"enabled"`
	Domain            string   `json:"domain"`
	SubPath           string   `json:"sub_path"`
	ConfigPath        string   `json:"config_path"`
	MatchedCertDomain string   `json:"matched_cert_domain"`
	StreamConfigPath  string   `json:"stream_config_path"`
	StreamRoute       string   `json:"stream_route"`
	Warnings          []string `json:"warnings,omitempty"`
	Reloaded          bool     `json:"reloaded"`
	Message           string   `json:"message"`
}

// NginxStreamIncludeStatusResponse is GET /api/v1/nginx/stream-include:
// whether the main nginx.conf loads the managed stream file.
// Status is one of ready|missing|conflict|unknown; managed marks a
// panel-written marker block / include line (vs a manual equivalent).
type NginxStreamIncludeStatusResponse struct {
	Status     string   `json:"status"`
	MainConfig string   `json:"main_config"`
	StreamDir  string   `json:"stream_dir"`
	Managed    bool     `json:"managed"`
	Conflicts  []string `json:"conflicts"`
	Warnings   []string `json:"warnings"`
	Message    string   `json:"message"`
}

// NginxStreamIncludePreviewResponse is GET
// /api/v1/nginx/stream-include/preview: the change apply would make,
// without writing any file. Diff/snippet are empty when ready,
// conflicted, or unknown; insert_position explains where the snippet
// would go (or why nothing would be inserted).
type NginxStreamIncludePreviewResponse struct {
	Status         string   `json:"status"`
	MainConfig     string   `json:"main_config"`
	Diff           string   `json:"diff"`
	Snippet        string   `json:"snippet"`
	InsertPosition string   `json:"insert_position"`
	Conflicts      []string `json:"conflicts"`
	Warnings       []string `json:"warnings"`
	Message        string   `json:"message"`
}

// NginxStreamIncludeApplyResponse is POST
// /api/v1/nginx/stream-include/apply. Applied=false covers the
// idempotent already-ready case, conflict/unknown refusal, and
// nginx -t rollback; backup_path is set whenever a backup was taken.
type NginxStreamIncludeApplyResponse struct {
	Status     string   `json:"status"`
	Applied    bool     `json:"applied"`
	MainConfig string   `json:"main_config"`
	BackupPath string   `json:"backup_path"`
	Reloaded   bool     `json:"reloaded"`
	Warnings   []string `json:"warnings"`
	Message    string   `json:"message"`
}

type APINginxResponse struct {
	Enabled           bool     `json:"enabled"`
	Domain            string   `json:"domain"`
	DirectURL         string   `json:"direct_url"`
	ConfigPath        string   `json:"config_path"`
	MatchedCertDomain string   `json:"matched_cert_domain"`
	StreamConfigPath  string   `json:"stream_config_path"`
	StreamRoute       string   `json:"stream_route"`
	Warnings          []string `json:"warnings,omitempty"`
	Reloaded          bool     `json:"reloaded"`
	Message           string   `json:"message"`
}

// ===== Cloudflare Tunnel =====

type CFTunnelStatus struct {
	IsLinux             bool   `json:"is_linux"`
	Installed           bool   `json:"installed"`
	BinaryPath          string `json:"binary_path"`
	Version             string `json:"version"`
	ServiceInstalled    bool   `json:"service_installed"`
	Active              bool   `json:"active"`
	Enabled             bool   `json:"enabled"`
	Status              string `json:"status"`
	PanelListen         string `json:"panel_listen"`
	SubDomain           string `json:"sub_domain"`
	SubPath             string `json:"sub_path"`
	RecommendedService  string `json:"recommended_service"`
	RecommendedPathRule string `json:"recommended_path_rule"`
}

type CFTunnelSetupRequest struct {
	TunnelToken string `json:"tunnel_token" binding:"required"`
}

type CFTunnelInstallResponse struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path"`
	Version    string `json:"version"`
	Message    string `json:"message"`
}

type CFTunnelActionResponse struct {
	Action  string         `json:"action"`
	Success bool           `json:"success"`
	Status  CFTunnelStatus `json:"status"`
	Message string         `json:"message"`
}

type PanelRestartResponse struct {
	Restarting bool   `json:"restarting"`
	Message    string `json:"message"`
}

type LogsResponse struct {
	Service string `json:"service"`
	Lines   int    `json:"lines"`
	Content string `json:"content"`
}

type ClearLogsRequest struct {
	Service string `json:"service"`
}

// ClearLogsResponse 分项报告清理结果：文件 truncate 列表、journal 是否
// 已清理（journald 无按 unit 删除，对全部服务只清 7 天以前、保留最近
// 7 天）、warnings。
type ClearLogsResponse struct {
	Service        string   `json:"service"`
	TruncatedFiles []string `json:"truncated_files"`
	JournalCleared bool     `json:"journal_cleared"`
	Warnings       []string `json:"warnings"`
}

// ===== Subscriptions =====

type SubscriptionUserSummary struct {
	Name             string `json:"name"`
	Email            string `json:"email"`
	UUID             string `json:"uuid"`
	Upload           int64  `json:"upload"`
	Download         int64  `json:"download"`
	Total            int64  `json:"total"`
	Expire           int64  `json:"expire"`
	TrafficUsed      int64  `json:"traffic_used"`
	TrafficLimit     int64  `json:"traffic_limit"`
	RemainingDays    int    `json:"remaining_days"`
	RemainingTraffic int64  `json:"remaining_traffic"`
	IsActive         bool   `json:"is_active"`
}

type SubscriptionJSONResponse struct {
	Links []string                `json:"links"`
	Count int                     `json:"count"`
	User  SubscriptionUserSummary `json:"user"`
}

// ===== Proton VPN Wireproxy =====

type PVPNStatusResponse struct {
	Installed      bool   `json:"installed"`
	ServiceStatus  string `json:"service_status"`
	Running        bool   `json:"running"`
	Server         string `json:"server"`
	Country        string `json:"country"`
	IP             string `json:"ip"`
	Port           int    `json:"port"`
	LoggedIn       bool   `json:"logged_in"`
	AuthMode       string `json:"auth_mode"`
	CertExpiresAt  int64  `json:"cert_expires_at"`
	TotalServers   int    `json:"total_servers"`
	Tier           int    `json:"tier"`
	OutboundExists bool   `json:"outbound_exists"`
	OutboundTag    string `json:"outbound_tag"`
	APIEndpoint    string `json:"api_endpoint"`
	SessionPath    string `json:"session_path,omitempty"`
}

type PVPNCountryDTO struct {
	Code    string `json:"code"`
	Name    string `json:"name"`
	Count   int    `json:"count"`
	AvgLoad int    `json:"avg_load"`
}

type PVPNCountriesResponse struct {
	Countries []PVPNCountryDTO `json:"countries"`
}

type PVPNServerDTO struct {
	Name    string  `json:"name"`
	EntryIP string  `json:"entry_ip"`
	Country string  `json:"country"`
	Tier    int     `json:"tier"`
	Load    int     `json:"load"`
	Score   float64 `json:"score"`
	Status  int     `json:"status"`
}

type PVPNServersResponse struct {
	Servers []PVPNServerDTO `json:"servers"`
}

type PVPNConnectRequest struct {
	Country        string `json:"country"`
	Server         string `json:"server,omitempty"`
	EnsureOutbound bool   `json:"ensure_outbound"`
}

type PVPNConnectResponse struct {
	Success     bool   `json:"success"`
	Server      string `json:"server"`
	Country     string `json:"country,omitempty"`
	OutboundTag string `json:"outbound_tag,omitempty"`
	Message     string `json:"message"`
}

type PVPNActionResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

type PVPNConfigRequest struct {
	SocksPort   int    `json:"socks_port" binding:"required,min=1,max=65535"`
	APIProxyURL string `json:"api_proxy_url,omitempty"`
}

type PVPNConfigResponse struct {
	SocksPort   int    `json:"socks_port"`
	SocksHost   string `json:"socks_host"`
	DataDir     string `json:"data_dir"`
	SessionPath string `json:"session_path"`
	APIProxyURL string `json:"api_proxy_url,omitempty"`
	Message     string `json:"message,omitempty"`
}

type PVPNLoginRequest struct {
	CaptchaToken string `json:"captcha_token,omitempty"`
	APIProxyURL  string `json:"api_proxy_url,omitempty"`
}

type PVPNImportSessionRequest struct {
	AccessToken   string `json:"access_token" binding:"required"`
	RefreshToken  string `json:"refresh_token,omitempty"`
	UID           string `json:"uid,omitempty"`
	UserID        string `json:"user_id,omitempty"`
	WGPrivateKey  string `json:"wg_private_key,omitempty"`
	WGCertificate string `json:"wg_certificate,omitempty"`
	CertExpiresAt int64  `json:"cert_expires_at,omitempty"`
}

type PVPNLoginResponse struct {
	Success                 bool     `json:"success"`
	Message                 string   `json:"message"`
	CertExpiresAt           int64    `json:"cert_expires_at,omitempty"`
	AuthMode                string   `json:"auth_mode,omitempty"`
	SessionPath             string   `json:"session_path,omitempty"`
	HumanVerificationNeeded bool     `json:"human_verification_needed,omitempty"`
	CaptchaWebURL           string   `json:"captcha_web_url,omitempty"`
	CaptchaToken            string   `json:"captcha_token,omitempty"`
	CaptchaMethods          []string `json:"captcha_methods,omitempty"`
}

// FrontModeCheck is one structured precheck item for a front-mode
// switch. Status is ok | warning | error; error blocks the switch.
type FrontModeCheck struct {
	Key     string   `json:"key"`
	Status  string   `json:"status"`
	Message string   `json:"message"`
	Details []string `json:"details"`
}

// FrontModeLocationPreview is one location a domain server will
// serve in the target mode. Kind: xhttp | grpc | ws | subscription |
// api | panel | speedtest | manual.
type FrontModeLocationPreview struct {
	Prefix string `json:"prefix"`
	Kind   string `json:"kind"`
	Label  string `json:"label"`
}

// FrontModeDomainPreview is one domain's target-mode shape.
type FrontModeDomainPreview struct {
	Domain          string                     `json:"domain"`
	CertDomain      string                     `json:"cert_domain"`
	CertPath        string                     `json:"cert_path"`
	Locations       []FrontModeLocationPreview `json:"locations"`
	ManualLocations bool                       `json:"manual_locations"`
}

// FrontModeFileChanges previews the managed file-set delta.
type FrontModeFileChanges struct {
	Create []string `json:"create"`
	Update []string `json:"update"`
	Delete []string `json:"delete"`
}

// FrontModePrecheckReport is the structured migration precheck the
// frontend renders before a front-mode switch.
type FrontModePrecheckReport struct {
	CurrentMode   string                   `json:"current_mode"`
	AppliedMode   string                   `json:"applied_mode"`
	TargetMode    string                   `json:"target_mode"`
	OK            bool                     `json:"ok"`
	AlreadyInMode bool                     `json:"already_in_mode"`
	Checks        []FrontModeCheck         `json:"checks"`
	Warnings      []string                 `json:"warnings"`
	Errors        []string                 `json:"errors"`
	Domains       []FrontModeDomainPreview `json:"domains"`
	Files         FrontModeFileChanges     `json:"files"`
}

// XrayServiceUserStatus reports the xray unit's service user and
// whether it can read the inbound certificate private keys xray
// itself needs in stream mode (xray terminates TLS there). A
// hand-installed xray-core unit usually runs as nobody/DynamicUser
// and dies on 0600 root keys with permission denied; Fixable means
// the one-click root override applies.
type XrayServiceUserStatus struct {
	Known          bool     `json:"known"`
	Skipped        bool     `json:"skipped"`
	User           string   `json:"user"`
	Group          string   `json:"group"`
	DynamicUser    bool     `json:"dynamic_user"`
	IsRoot         bool     `json:"is_root"`
	Fixable        bool     `json:"fixable"`
	UnreadableKeys []string `json:"unreadable_keys"`
	Message        string   `json:"message"`
}

// XrayRootOverrideResponse reports the one-click root override:
// write /etc/systemd/system/xray.service.d/override.conf
// (User=root/Group=root), daemon-reload, restart xray, verify
// active; failure restores the previous override and restarts.
type XrayRootOverrideResponse struct {
	Applied       bool     `json:"applied"`
	AlreadyRoot   bool     `json:"already_root"`
	RolledBack    bool     `json:"rolled_back"`
	OverridePath  string   `json:"override_path"`
	BackupPath    string   `json:"backup_path"`
	XrayRestarted bool     `json:"xray_restarted"`
	Active        bool     `json:"active"`
	Warnings      []string `json:"warnings"`
	Message       string   `json:"message"`
}

// FrontModeStatusResponse reports the configured/applied front mode
// plus the precheck for switching to the other mode.
type FrontModeStatusResponse struct {
	FrontMode        string                   `json:"front_mode"`
	AppliedFrontMode string                   `json:"applied_front_mode"`
	Dirty            bool                     `json:"dirty"`
	Precheck         *FrontModePrecheckReport `json:"precheck"`
	XrayServiceUser  *XrayServiceUserStatus   `json:"xray_service_user"`
}

// FrontModeSwitchRequest asks for a transactional mode switch.
type FrontModeSwitchRequest struct {
	FrontMode string `json:"front_mode" binding:"required"`
}

// FrontModeSwitchResponse reports the switch outcome. Preview is
// the precheck report the switch ran against. Applied=false with
// RolledBack=true means a step failed and the previous file set,
// front_mode and xray config were restored.
type FrontModeSwitchResponse struct {
	Applied        bool                     `json:"applied"`
	RolledBack     bool                     `json:"rolled_back"`
	CurrentMode    string                   `json:"current_mode"`
	TargetMode     string                   `json:"target_mode"`
	FrontMode      string                   `json:"front_mode"`
	NginxRestarted bool                     `json:"nginx_restarted"`
	XrayRestarted  bool                     `json:"xray_restarted"`
	Warnings       []string                 `json:"warnings"`
	Message        string                   `json:"message"`
	Preview        *FrontModePrecheckReport `json:"preview"`
}
