package models

import (
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Protocol represents the proxy protocol type.
type Protocol string

const (
	ProtocolVLESS     Protocol = "vless"
	ProtocolTrojan    Protocol = "trojan"
	ProtocolWireGuard Protocol = "wireguard"
)

// Transport represents the transport layer type.
type Transport string

const (
	TransportWS    Transport = "ws"
	TransportGRPC  Transport = "grpc"
	TransportXHTTP Transport = "xhttp"
	TransportRAW   Transport = "raw"
)

// Security represents the TLS/security type.
type Security string

const (
	SecurityNone Security = "none"
)

// Inbound represents an Xray inbound configuration.
type Inbound struct {
	ID        string    `json:"id" gorm:"primaryKey"`
	Tag       string    `json:"tag" gorm:"uniqueIndex;not null"`
	Protocol  Protocol  `json:"protocol" gorm:"default:vless"`
	Transport Transport `json:"transport" gorm:"not null"`
	Port      int       `json:"port" gorm:"not null"`

	DomainID string  `json:"domain_id"`
	Domain   *Domain `json:"domain,omitempty" gorm:"foreignKey:DomainID"`

	Path        string `json:"path"`
	ServiceName string `json:"service_name"`
	Host        string `json:"host"`

	ActualDomain string `json:"actual_domain"`
	CustomSNI    string `json:"custom_sni"`

	// Endpoints are the preferred connect addresses fanned out into
	// subscriptions (one link per enabled endpoint). Empty means the
	// single-link fallback: connect to the SNI domain on 443.
	Endpoints []InboundEndpoint `json:"endpoints,omitempty" gorm:"foreignKey:InboundID"`

	WGSecretKey  string `json:"-"`
	WGPublicKey  string `json:"wg_public_key"`
	WGPeerPubKey string `json:"wg_peer_pub_key"`
	WGMTU        int    `json:"wg_mtu"`
	WGLocalIP    string `json:"wg_local_ip"`

	ExcludeFromSub bool `json:"exclude_from_sub" gorm:"default:false"`

	Enabled   bool      `json:"enabled" gorm:"index"`
	Remark    string    `json:"remark"`
	CreatedAt time.Time `json:"created_at" gorm:"index"`
	UpdatedAt time.Time `json:"updated_at"`
}

// BeforeCreate generates ID and default Tag for new inbound.
func (i *Inbound) BeforeCreate(tx *gorm.DB) error {
	if i.ID == "" {
		i.ID = uuid.New().String()
	}
	if i.Tag == "" {
		i.Tag = "inbound-" + i.ID[:8]
	}
	return nil
}

func (i *Inbound) IsGRPC() bool      { return i.Transport == TransportGRPC }
func (i *Inbound) IsXHTTP() bool     { return i.Transport == TransportXHTTP }
func (i *Inbound) IsWS() bool        { return i.Transport == TransportWS }
func (i *Inbound) IsTrojan() bool    { return i.Protocol == ProtocolTrojan }
func (i *Inbound) IsVLESS() bool     { return i.Protocol == ProtocolVLESS }
func (i *Inbound) IsWireGuard() bool { return i.Protocol == ProtocolWireGuard }

// InboundEndpoint is one preferred connect address for an inbound
// (multi preferred-domain fan-out). Empty SNI/Host/Path inherit the
// inbound's actual domain / Host / Path at subscription time; Path is
// never inherited-overridden for gRPC (serviceName is inbound-level).
type InboundEndpoint struct {
	ID        string `json:"id" gorm:"primaryKey"`
	InboundID string `json:"inbound_id" gorm:"index;not null"`
	Remark    string `json:"remark"`
	Address   string `json:"address" gorm:"not null"`
	Port      int    `json:"port" gorm:"default:443"`
	SNI       string `json:"sni"`
	Host      string `json:"host"`
	Path      string `json:"path"`
	// Mode is the client-side XHTTP mode for this connect target
	// (packet-up/stream-up/stream-one; empty = packet-up). Only
	// meaningful on xhttp inbounds; the server inbound itself always
	// runs mode=auto and accepts all three.
	Mode      string `json:"mode"`
	Enabled   bool   `json:"enabled" gorm:"index"`
	SortOrder int    `json:"sort_order"`
}

// TableName pins the table name regardless of GORM pluralisation.
func (InboundEndpoint) TableName() string { return "inbound_endpoints" }

// BeforeCreate generates the endpoint ID.
func (e *InboundEndpoint) BeforeCreate(tx *gorm.DB) error {
	if e.ID == "" {
		e.ID = uuid.New().String()
	}
	if e.Port == 0 {
		e.Port = 443
	}
	return nil
}

// XHTTPPathPrefix is the fixed path prefix for every xhttp inbound
// and endpoint path override, so CDN cache rules can bypass the whole
// xhttp subtree with one prefix match (e.g. Cloudflare Cache Rules:
// URI Path starts with /x/ -> Bypass cache).
const XHTTPPathPrefix = "/x/"

// NormalizeXHTTPPath forces p under XHTTPPathPrefix: "abc" and "/abc"
// become "/x/abc", "/x/abc" is kept as-is. It returns "" for unset
// values ("", "/x", "/x/") so callers can substitute a random segment
// (inbound path) or inherit (endpoint override).
func NormalizeXHTTPPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimLeft(p, "/")
	if p == "" || p == "x" || p == "x/" {
		return ""
	}
	if strings.HasPrefix(p, "x/") {
		return "/" + p
	}
	return XHTTPPathPrefix + p
}

// Client-side XHTTP modes an endpoint may select. The mode is chosen
// by the client; the server inbound always runs "auto" (accepts all
// three), so one inbound can fan out CDN endpoints on packet-up and
// direct endpoints on stream-up/stream-one. Empty means packet-up.
const (
	XHTTPModePacketUp  = "packet-up"
	XHTTPModeStreamUp  = "stream-up"
	XHTTPModeStreamOne = "stream-one"
)

// NormalizeXHTTPMode maps an endpoint mode to its stored form.
// ok=false for values outside {"", packet-up, stream-up, stream-one}.
func NormalizeXHTTPMode(mode string) (string, bool) {
	switch mode {
	case "", XHTTPModePacketUp:
		return XHTTPModePacketUp, true
	case XHTTPModeStreamUp, XHTTPModeStreamOne:
		return mode, true
	default:
		return "", false
	}
}

// EffectiveXHTTPMode is NormalizeXHTTPMode for generation paths, where
// a legacy/invalid stored value must not break config generation:
// it falls back to packet-up.
func EffectiveXHTTPMode(mode string) string {
	if m, ok := NormalizeXHTTPMode(mode); ok {
		return m
	}
	return XHTTPModePacketUp
}
