package service

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"gorm.io/gorm"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
)

// SubscriptionOutput encapsulates formatted subscription payload and metadata headers.
type SubscriptionOutput struct {
	StatusCode  int
	ContentType string
	Disposition string
	UserInfo    string
	ProfileName string
	TextBody    string
	JSONBody    *dto.SubscriptionJSONResponse
}

// SubscriptionService generates aggregated subscriptions for active users.
type SubscriptionService struct {
	db *gorm.DB
}

func NewSubscriptionService(db *gorm.DB) *SubscriptionService {
	return &SubscriptionService{db: db}
}

func (s *SubscriptionService) Generate(subPath, format string) (*SubscriptionOutput, error) {
	if format == "" {
		format = "base64"
	}

	var user models.User
	if err := s.db.Where("sub_path = ?", subPath).First(&user).Error; err != nil {
		return nil, NewNotFoundError("Subscription not found")
	}

	if !user.IsActive() {
		return nil, NewForbiddenError("Subscription expired or disabled")
	}

	var inbounds []models.Inbound
	if err := s.db.Preload("Domain").
		Preload("Endpoints", func(db *gorm.DB) *gorm.DB { return db.Order("sort_order ASC") }).
		Where("enabled = ?", true).Find(&inbounds).Error; err != nil {
		return nil, NewInternalError("Failed to generate subscription", err)
	}

	links := make([]string, 0, len(inbounds))
	for _, inbound := range inbounds {
		if inbound.ExcludeFromSub {
			continue
		}
		links = append(links, generateInboundLinks(user, inbound)...)
	}

	uploadBytes := int64(0)
	downloadBytes := user.TrafficUsed
	totalBytes := user.TrafficLimit
	expireTime := int64(0)
	if user.ExpiryDate != nil && !user.ExpiryDate.IsZero() {
		expireTime = user.ExpiryDate.Unix()
	}

	subInfo := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d",
		uploadBytes, downloadBytes, totalBytes, expireTime)
	filename := sanitizeSubFilename(user)
	joined := strings.Join(links, "\n")

	out := &SubscriptionOutput{
		StatusCode:  http.StatusOK,
		UserInfo:    subInfo,
		ProfileName: fmt.Sprintf("Xray - %s", user.Name),
	}

	switch format {
	case "base64":
		out.ContentType = "text/plain; charset=utf-8"
		out.Disposition = fmt.Sprintf("attachment; filename=%s.txt", filename)
		out.TextBody = base64.StdEncoding.EncodeToString([]byte(joined))
	case "plain", "txt", "t":
		out.ContentType = "text/plain; charset=utf-8"
		out.Disposition = fmt.Sprintf("attachment; filename=%s.txt", filename)
		out.TextBody = joined
	case "json", "j":
		out.ContentType = "application/json; charset=utf-8"
		out.JSONBody = &dto.SubscriptionJSONResponse{
			Links: links,
			Count: len(links),
			User: dto.SubscriptionUserSummary{
				Name:             user.Name,
				Email:            user.Email,
				UUID:             user.UUID,
				Upload:           uploadBytes,
				Download:         downloadBytes,
				Total:            totalBytes,
				Expire:           expireTime,
				TrafficUsed:      user.TrafficUsed,
				TrafficLimit:     user.TrafficLimit,
				RemainingDays:    user.RemainingDays(),
				RemainingTraffic: user.RemainingTraffic(),
				IsActive:         user.IsActive(),
			},
		}
	case "yaml", "y", "clash":
		out.ContentType = "text/yaml; charset=utf-8"
		out.Disposition = fmt.Sprintf("attachment; filename=%s.yaml", filename)
		out.TextBody = generateClashConfig(user, inbounds)
	default:
		return nil, NewValidationError("Unknown format. Supported: base64, txt, json, yaml")
	}

	return out, nil
}

func sanitizeSubFilename(user models.User) string {
	filename := user.Name
	if filename == "" {
		filename = user.Email
	}
	if filename == "" {
		filename = "subscription"
	}
	res := strings.Map(func(r rune) rune {
		if r == ' ' {
			return '_'
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return -1
	}, filename)
	if res == "" {
		return "subscription"
	}
	return res
}

// xmuxPreset is the fixed client-side XMUX preset shipped in xhttp
// share links (extra.xmux) and Clash reuse-settings. Values follow
// 3x-ui's fresh defaults (maxConnections=3, hMaxRequestTimes=600-900,
// hMaxReusableSecs=1800-3000); maxConcurrency stays unset because
// xray-core rejects it together with maxConnections. It is not
// configurable and never written into the server-side xray config.
var xmuxPreset = map[string]interface{}{
	"maxConnections":   3,
	"hMaxRequestTimes": "600-900",
	"hMaxReusableSecs": "1800-3000",
}

// resolvedEndpoint is one concrete connect target after fan-out.
// address/port/mode come from the endpoint; sni/host/path are always
// derived from the inbound (see expandEndpoints).
type resolvedEndpoint struct {
	address string
	port    int
	sni     string
	host    string
	path    string
	// mode is the client-side XHTTP mode for this target
	// (packet-up default); unused by other transports.
	mode string
	// suffix distinguishes fanned-out remarks; empty for the
	// single-link fallback.
	suffix string
}

// inboundSNIDomain is the TLS server name clients must present: the
// bound domain's actual (possibly generated wildcard) subdomain, or
// the manually configured custom SNI for domain-less inbounds.
func inboundSNIDomain(inbound models.Inbound) (string, bool) {
	if inbound.Domain != nil {
		if inbound.ActualDomain != "" {
			return inbound.ActualDomain, true
		}
		return inbound.Domain.Domain, true
	}
	if inbound.CustomSNI != "" {
		return inbound.CustomSNI, true
	}
	return "", false
}

// derivedHost is the Host header clients present, by transport:
// xhttp omits it (xray defaults Host to the TLS serverName, i.e. the
// SNI domain); ws must send it explicitly and it equals the SNI
// domain; grpc carries no Host. It is never configurable per
// endpoint: behind CDN + nginx stream SNI routing, a Host that
// differs from the SNI misroutes the origin fetch.
func derivedHost(transport models.Transport, sniDomain string) string {
	if transport == models.TransportWS {
		return sniDomain
	}
	return ""
}

// expandEndpoints fans an inbound out to its connect targets. With
// enabled endpoints there is one target per endpoint, varying only
// address/port/mode: sni is always the inbound's actual domain (the
// nginx stream routing key and certificate SAN), path is always the
// inbound path (the xray match key; gRPC serviceName is likewise
// inbound-level), and host follows derivedHost. Without any
// endpoint, it falls back to the single target address=SNI
// domain:443 with the same derivation.
func expandEndpoints(inbound models.Inbound) []resolvedEndpoint {
	sniDomain, ok := inboundSNIDomain(inbound)
	if !ok {
		return nil
	}

	enabled := make([]models.InboundEndpoint, 0, len(inbound.Endpoints))
	for _, e := range inbound.Endpoints {
		if e.Enabled {
			enabled = append(enabled, e)
		}
	}
	if len(enabled) == 0 {
		return []resolvedEndpoint{{
			address: sniDomain,
			port:    443,
			sni:     sniDomain,
			host:    derivedHost(inbound.Transport, sniDomain),
			path:    inbound.Path,
			mode:    models.XHTTPModePacketUp,
		}}
	}

	sort.SliceStable(enabled, func(a, b int) bool {
		return enabled[a].SortOrder < enabled[b].SortOrder
	})
	out := make([]resolvedEndpoint, 0, len(enabled))
	for i, e := range enabled {
		r := resolvedEndpoint{
			address: e.Address,
			port:    e.Port,
			sni:     sniDomain,
			host:    derivedHost(inbound.Transport, sniDomain),
			path:    inbound.Path,
			mode:    models.EffectiveXHTTPMode(e.Mode),
		}
		if r.port == 0 {
			r.port = 443
		}
		if remark := strings.TrimSpace(e.Remark); remark != "" {
			r.suffix = remark
		} else {
			r.suffix = strconv.Itoa(i + 1)
		}
		out = append(out, r)
	}
	return out
}

// transportALPN is the single ALPN value per transport, identical on
// the server (tlsSettings.alpn) and in subscription links/Clash:
// xhttp/grpc speak h2 only, ws speaks http/1.1 only.
func transportALPN(t models.Transport) string {
	if t == models.TransportWS {
		return "http/1.1"
	}
	return "h2"
}

func inboundRemark(inbound models.Inbound, sniDomain string) string {
	if inbound.Remark != "" {
		return inbound.Remark
	}
	return fmt.Sprintf("%s-%s-%s", sniDomain, inbound.Protocol, inbound.Transport)
}

func generateInboundLinks(user models.User, inbound models.Inbound) []string {
	if inbound.Protocol != models.ProtocolVLESS && inbound.Protocol != models.ProtocolTrojan {
		return nil
	}
	targets := expandEndpoints(inbound)
	links := make([]string, 0, len(targets))
	for _, target := range targets {
		links = append(links, generateShareLink(user, inbound, target))
	}
	return links
}

func generateShareLink(user models.User, inbound models.Inbound, target resolvedEndpoint) string {
	params := url.Values{}
	params.Set("type", string(inbound.Transport))
	if inbound.Protocol == models.ProtocolVLESS {
		params.Set("encryption", "none")
	}
	params.Set("security", "tls")
	params.Set("sni", target.sni)
	params.Set("fp", "chrome")
	applyTransportParams(params, inbound, target)

	remark := inboundRemark(inbound, target.sni)
	if target.suffix != "" {
		remark = remark + "-" + target.suffix
	}

	scheme := "vless"
	if inbound.Protocol == models.ProtocolTrojan {
		scheme = "trojan"
	}
	authority := net.JoinHostPort(target.address, strconv.Itoa(target.port))
	return fmt.Sprintf("%s://%s@%s?%s#%s",
		scheme, user.UUID, authority, params.Encode(), url.PathEscape(remark))
}

func applyTransportParams(params url.Values, inbound models.Inbound, target resolvedEndpoint) {
	params.Set("alpn", transportALPN(inbound.Transport))
	switch inbound.Transport {
	case models.TransportXHTTP:
		mode := models.EffectiveXHTTPMode(target.mode)
		params.Set("path", target.path)
		if target.host != "" {
			params.Set("host", target.host)
		}
		params.Set("mode", mode)
		// extra is URL-encoded JSON (params.Encode does the
		// encoding); it mirrors mode and carries the fixed xmux
		// preset, matching the xray share-link convention.
		extra, err := json.Marshal(map[string]interface{}{
			"mode": mode,
			"xmux": xmuxPreset,
		})
		if err == nil {
			params.Set("extra", string(extra))
		}
	case models.TransportGRPC:
		params.Set("serviceName", inbound.ServiceName)
		params.Set("mode", "multi")
	case models.TransportWS:
		params.Set("path", target.path)
		if target.host != "" {
			params.Set("host", target.host)
		}
	}
}

func generateClashConfig(user models.User, inbounds []models.Inbound) string {
	var sb strings.Builder

	sb.WriteString("# Clash Configuration\n")
	sb.WriteString(fmt.Sprintf("# User: %s\n", user.Name))
	sb.WriteString("# Generated by Xray Panel\n\n")
	sb.WriteString("proxies:\n")

	for _, inbound := range inbounds {
		if inbound.ExcludeFromSub || inbound.Protocol == models.ProtocolWireGuard {
			continue
		}
		for _, target := range expandEndpoints(inbound) {
			name := inboundRemark(inbound, target.sni)
			if target.suffix != "" {
				name = name + "-" + target.suffix
			}

			sb.WriteString(fmt.Sprintf("  - name: %s\n", strconv.Quote(name)))
			if inbound.Protocol == models.ProtocolTrojan {
				sb.WriteString("    type: trojan\n")
			} else {
				sb.WriteString("    type: vless\n")
			}
			sb.WriteString(fmt.Sprintf("    server: %s\n", strconv.Quote(target.address)))
			sb.WriteString(fmt.Sprintf("    port: %d\n", target.port))
			if inbound.Protocol == models.ProtocolTrojan {
				sb.WriteString(fmt.Sprintf("    password: %s\n", user.UUID))
			} else {
				sb.WriteString(fmt.Sprintf("    uuid: %s\n", user.UUID))
				sb.WriteString("    cipher: none\n")
			}

			sb.WriteString(fmt.Sprintf("    network: %s\n", inbound.Transport))
			sb.WriteString("    tls: true\n")
			sb.WriteString(fmt.Sprintf("    servername: %s\n", strconv.Quote(target.sni)))
			sb.WriteString("    client-fingerprint: chrome\n")
			sb.WriteString(fmt.Sprintf("    alpn:\n      - %s\n", transportALPN(inbound.Transport)))

			switch inbound.Transport {
			case models.TransportXHTTP:
				sb.WriteString("    xhttp-opts:\n")
				sb.WriteString(fmt.Sprintf("      path: %s\n", strconv.Quote(target.path)))
				if target.host != "" {
					sb.WriteString(fmt.Sprintf("      host: %s\n", strconv.Quote(target.host)))
				}
				sb.WriteString(fmt.Sprintf("      mode: %s\n", models.EffectiveXHTTPMode(target.mode)))
				// reuse-settings is mihomo's name for XMUX; the
				// range fields are strings there.
				sb.WriteString("      reuse-settings:\n")
				sb.WriteString("        max-connections: \"3\"\n")
				sb.WriteString("        h-max-request-times: \"600-900\"\n")
				sb.WriteString("        h-max-reusable-secs: \"1800-3000\"\n")
			case models.TransportWS:
				sb.WriteString("    ws-opts:\n")
				sb.WriteString(fmt.Sprintf("      path: %s\n", strconv.Quote(target.path)))
				if target.host != "" {
					sb.WriteString("      headers:\n")
					sb.WriteString(fmt.Sprintf("        Host: %s\n", strconv.Quote(target.host)))
				}
			case models.TransportGRPC:
				sb.WriteString("    grpc-opts:\n")
				sb.WriteString(fmt.Sprintf("      grpc-service-name: %s\n", strconv.Quote(inbound.ServiceName)))
			}
			sb.WriteString("\n")
		}
	}

	return sb.String()
}
