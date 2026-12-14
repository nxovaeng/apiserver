package xray_test

import (
	"strings"
	"testing"

	"xray-panel-server/internal/models"
	"xray-panel-server/internal/xray"
)

func frontModeInbounds() []models.Inbound {
	cdn := &models.Domain{Domain: "cdn.example.com", Type: models.DomainTypeCDN, CertPath: "/etc/ssl/cdn.crt", KeyPath: "/etc/ssl/cdn.key"}
	direct := &models.Domain{Domain: "node.example.com", Type: models.DomainTypeDirect, CertPath: "/etc/ssl/node.crt", KeyPath: "/etc/ssl/node.key"}
	return []models.Inbound{
		{ID: "1", Tag: "xhttp-cdn", Protocol: models.ProtocolVLESS, Transport: models.TransportXHTTP, Path: "/x/abc", Port: 18443, Enabled: true, Domain: cdn, ActualDomain: "cdn.example.com"},
		{ID: "2", Tag: "ws-direct", Protocol: models.ProtocolVLESS, Transport: models.TransportWS, Path: "/ws", Port: 18444, Enabled: true, Domain: direct, ActualDomain: "node.example.com"},
		{ID: "3", Tag: "grpc-direct", Protocol: models.ProtocolTrojan, Transport: models.TransportGRPC, ServiceName: "svc", Port: 18445, Enabled: true, Domain: direct, ActualDomain: "node.example.com"},
		{ID: "4", Tag: "xhttp-nodomain", Protocol: models.ProtocolVLESS, Transport: models.TransportXHTTP, Path: "/x/def", Port: 18446, Enabled: true},
	}
}

// Http front mode: domain-bound inbounds run plaintext on loopback
// (nginx terminates TLS), trustedXForwardedFor expands to the headers
// nginx writes, domain-less inbounds trust nothing.
func TestHTTPFrontModeInboundGeneration(t *testing.T) {
	gen := xray.NewGenerator().SetFrontMode(models.FrontModeHTTP).SetInbounds(frontModeInbounds())
	cfg, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// cfg.Inbounds[0] is the api inbound.
	xhttpCDN, ws, grpc, noDomain := cfg.Inbounds[1], cfg.Inbounds[2], cfg.Inbounds[3], cfg.Inbounds[4]
	for _, inb := range cfg.Inbounds[1:] {
		if inb.Listen != "127.0.0.1" {
			t.Errorf("inbound %s listen = %q, want 127.0.0.1", inb.Tag, inb.Listen)
		}
		if inb.StreamSettings.Security != "none" {
			t.Errorf("inbound %s security = %q, want none in http front mode", inb.Tag, inb.StreamSettings.Security)
		}
		if inb.StreamSettings.TLSSettings != nil {
			t.Errorf("inbound %s must not carry tlsSettings in http front mode: %+v", inb.Tag, inb.StreamSettings.TLSSettings)
		}
	}
	if got := xhttpCDN.StreamSettings.Sockopt.TrustedXForwardedFor; len(got) != 2 || got[0] != "CF-Connecting-IP" || got[1] != "X-Forwarded-For" {
		t.Errorf("cdn trustedXForwardedFor = %v, want [CF-Connecting-IP X-Forwarded-For]", got)
	}
	for _, inb := range []xray.InboundConfig{ws, grpc} {
		if got := inb.StreamSettings.Sockopt.TrustedXForwardedFor; len(got) != 1 || got[0] != "X-Forwarded-For" {
			t.Errorf("%s trustedXForwardedFor = %v, want [X-Forwarded-For]", inb.Tag, got)
		}
	}
	if noDomain.StreamSettings.Sockopt != nil {
		t.Errorf("domain-less inbound must not trust forwarded headers: %+v", noDomain.StreamSettings.Sockopt)
	}
	raw, err := gen.GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "tlsSettings") || strings.Contains(string(raw), "certificateFile") {
		t.Errorf("http front config must not contain TLS material:\n%s", raw)
	}
}

// Stream mode generation is unchanged: TLS self-termination, ALPN
// pinned per transport, only CDN domains trust CF-Connecting-IP.
func TestStreamFrontModeInboundGenerationUnchanged(t *testing.T) {
	gen := xray.NewGenerator().SetInbounds(frontModeInbounds()) // default stream
	cfg, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	xhttpCDN, ws, _, noDomain := cfg.Inbounds[1], cfg.Inbounds[2], cfg.Inbounds[3], cfg.Inbounds[4]
	if xhttpCDN.StreamSettings.Security != "tls" || xhttpCDN.StreamSettings.TLSSettings == nil {
		t.Errorf("stream xhttp must terminate TLS in xray: %+v", xhttpCDN.StreamSettings)
	}
	if got := xhttpCDN.StreamSettings.Sockopt.TrustedXForwardedFor; len(got) != 1 || got[0] != "CF-Connecting-IP" {
		t.Errorf("stream cdn trustedXForwardedFor = %v, want [CF-Connecting-IP]", got)
	}
	if ws.StreamSettings.Sockopt != nil {
		t.Errorf("stream direct domain must not emit sockopt: %+v", ws.StreamSettings.Sockopt)
	}
	if noDomain.StreamSettings.Security != "none" || noDomain.StreamSettings.Sockopt != nil {
		t.Errorf("domain-less inbound changed: %+v", noDomain.StreamSettings)
	}
}

// A domain-bound inbound without a certificate errors in both modes,
// with wording that names who needs the certificate.
func TestFrontModeMissingCertErrorWording(t *testing.T) {
	inbounds := []models.Inbound{
		{ID: "1", Tag: "nocert", Protocol: models.ProtocolVLESS, Transport: models.TransportXHTTP, Path: "/x/abc", Port: 18443, Enabled: true,
			Domain: &models.Domain{Domain: "node.example.com", Type: models.DomainTypeDirect}, ActualDomain: "node.example.com"},
	}
	_, err := xray.NewGenerator().SetFrontMode(models.FrontModeHTTP).SetInbounds(inbounds).Generate()
	if err == nil || !strings.Contains(err.Error(), "nginx") {
		t.Fatalf("http mode missing cert error must name nginx side, got: %v", err)
	}
	_, err = xray.NewGenerator().SetInbounds(inbounds).Generate()
	if err == nil || !strings.Contains(err.Error(), "stream SNI mode terminates TLS in xray") {
		t.Fatalf("stream mode missing cert error wording changed, got: %v", err)
	}
	_, err = xray.NewGenerator().SetFrontMode("bogus").SetInbounds(inbounds).Generate()
	if err == nil || !strings.Contains(err.Error(), "front_mode") {
		t.Fatalf("invalid front mode must be rejected, got: %v", err)
	}
}
