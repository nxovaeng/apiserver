package xray_test

import (
	"strings"
	"testing"

	"xray-panel-server/internal/models"
	"xray-panel-server/internal/xray"
)

func TestInboundTransportALPNModeAndCDNSockopt(t *testing.T) {
	cert := func(domainType models.DomainType) *models.Domain {
		return &models.Domain{
			Domain: "node.example.com", Type: domainType,
			CertPath: "/etc/ssl/node.crt", KeyPath: "/etc/ssl/node.key",
		}
	}
	gen := xray.NewGenerator().SetInbounds([]models.Inbound{
		{ID: "1", Tag: "xhttp-cdn", Protocol: models.ProtocolVLESS, Transport: models.TransportXHTTP,
			Path: "/x", Mode: "stream-up", Port: 18443, Enabled: true, Domain: cert(models.DomainTypeCDN)},
		{ID: "2", Tag: "ws-direct", Protocol: models.ProtocolVLESS, Transport: models.TransportWS,
			Path: "/ws", Port: 18444, Enabled: true, Domain: cert(models.DomainTypeDirect)},
		{ID: "3", Tag: "grpc-cdn", Protocol: models.ProtocolTrojan, Transport: models.TransportGRPC,
			ServiceName: "svc", Port: 18445, Enabled: true, Domain: cert(models.DomainTypeCDN)},
		{ID: "4", Tag: "xhttp-auto", Protocol: models.ProtocolVLESS, Transport: models.TransportXHTTP,
			Path: "/y", Mode: "auto", Port: 18446, Enabled: true, Domain: cert(models.DomainTypeDirect)},
	})
	cfg, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// cfg.Inbounds[0] is the api inbound.
	xhttp, ws, grpc, auto := cfg.Inbounds[1], cfg.Inbounds[2], cfg.Inbounds[3], cfg.Inbounds[4]

	if got := xhttp.StreamSettings.TLSSettings.ALPN; len(got) != 1 || got[0] != "h2" {
		t.Errorf("xhttp ALPN = %v, want [h2]", got)
	}
	if got := ws.StreamSettings.TLSSettings.ALPN; len(got) != 1 || got[0] != "http/1.1" {
		t.Errorf("ws ALPN = %v, want [http/1.1]", got)
	}
	if got := grpc.StreamSettings.TLSSettings.ALPN; len(got) != 1 || got[0] != "h2" {
		t.Errorf("grpc ALPN = %v, want [h2]", got)
	}
	if xhttp.StreamSettings.XHTTPSettings.Mode != "stream-up" {
		t.Errorf("xhttp mode = %q, want stored stream-up", xhttp.StreamSettings.XHTTPSettings.Mode)
	}
	if auto.StreamSettings.XHTTPSettings.Mode != "packet-up" {
		t.Errorf("legacy auto mode = %q, want packet-up", auto.StreamSettings.XHTTPSettings.Mode)
	}

	// cdn domains trust CF-Connecting-IP; direct domains emit no sockopt.
	for _, inb := range []struct {
		name string
		ss   *xray.StreamSettings
	}{{"xhttp-cdn", xhttp.StreamSettings}, {"grpc-cdn", grpc.StreamSettings}} {
		if inb.ss.Sockopt == nil || len(inb.ss.Sockopt.TrustedXForwardedFor) != 1 ||
			inb.ss.Sockopt.TrustedXForwardedFor[0] != "CF-Connecting-IP" {
			t.Errorf("%s sockopt = %+v, want trustedXForwardedFor [CF-Connecting-IP]", inb.name, inb.ss.Sockopt)
		}
	}
	if ws.StreamSettings.Sockopt != nil || auto.StreamSettings.Sockopt != nil {
		t.Errorf("direct domains must not emit sockopt: ws=%+v auto=%+v",
			ws.StreamSettings.Sockopt, auto.StreamSettings.Sockopt)
	}

	// Server config never carries xmux/extra.
	raw, err := gen.GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "xmux") || strings.Contains(string(raw), "\"extra\"") {
		t.Errorf("server config must not contain xmux/extra:\n%s", raw)
	}
	if !strings.Contains(string(raw), "\"trustedXForwardedFor\"") {
		t.Errorf("server config missing trustedXForwardedFor:\n%s", raw)
	}
}
