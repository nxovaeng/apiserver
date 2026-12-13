package service_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"xray-panel-server/internal/config"
	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/service"
)

func boolPtr(b bool) *bool { return &b }

func TestEndpointFanOutSubscription(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	user := models.User{
		UUID: "11111111-1111-1111-1111-111111111111", Name: "alice",
		Enabled: true, SubPath: "alice-sub",
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}

	inbSvc := service.NewInboundService(db, cfg, nil)
	created, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "edge", Protocol: "vless", Transport: "xhttp",
		CustomSNI: "node.example.com", Host: "host.example.com",
		Path: "/xh", Mode: "stream-up", Remark: "edge",
		Endpoints: []dto.UpsertInboundEndpointRequest{
			{Remark: "HK", Address: "pref1.example.com", SortOrder: 2},
			{Address: "203.0.113.10", Port: 8443, SNI: "alt.example.com",
				Host: "h2.example.com", Path: "/alt", SortOrder: 1},
			{Remark: "OFF", Address: "off.example.com", Enabled: boolPtr(false), SortOrder: 3},
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.Mode != "stream-up" || len(created.Endpoints) != 3 {
		t.Fatalf("created = mode %q endpoints %+v", created.Mode, created.Endpoints)
	}
	// Get/List return endpoints sorted by sort_order.
	got, err := inbSvc.Get(created.ID)
	if err != nil || len(got.Endpoints) != 3 || got.Endpoints[0].Address != "203.0.113.10" {
		t.Fatalf("Get endpoints = %+v err=%v", got, err)
	}
	list, err := inbSvc.List(dto.Pagination{All: true})
	if err != nil || len(list.Inbounds) != 1 || len(list.Inbounds[0].Endpoints) != 3 {
		t.Fatalf("List = %+v err=%v", list, err)
	}

	subSvc := service.NewSubscriptionService(db)
	plain, err := subSvc.Generate("alice-sub", "plain")
	if err != nil {
		t.Fatal(err)
	}
	links := strings.Split(strings.TrimSpace(plain.TextBody), "\n")
	if len(links) != 2 {
		t.Fatalf("expected 2 fanned-out links (disabled excluded), got %d:\n%s", len(links), plain.TextBody)
	}
	// sort_order 1 first: full override endpoint, numeric suffix.
	u0, err := url.Parse(links[0])
	if err != nil {
		t.Fatal(err)
	}
	if u0.Host != "203.0.113.10:8443" {
		t.Errorf("link0 host = %s", u0.Host)
	}
	q0 := u0.Query()
	for k, want := range map[string]string{
		"sni": "alt.example.com", "host": "h2.example.com", "path": "/alt",
		"mode": "stream-up", "alpn": "h2", "type": "xhttp",
	} {
		if q0.Get(k) != want {
			t.Errorf("link0 %s = %q, want %q", k, q0.Get(k), want)
		}
	}
	if u0.Fragment != "edge-1" {
		t.Errorf("link0 remark = %q, want edge-1", u0.Fragment)
	}
	// extra must be JSON carrying mode + fixed xmux preset.
	var extra struct {
		Mode string `json:"mode"`
		Xmux struct {
			MaxConnections   int    `json:"maxConnections"`
			HMaxRequestTimes string `json:"hMaxRequestTimes"`
			HMaxReusableSecs string `json:"hMaxReusableSecs"`
		} `json:"xmux"`
	}
	if err := json.Unmarshal([]byte(q0.Get("extra")), &extra); err != nil {
		t.Fatalf("extra is not JSON: %v (%q)", err, q0.Get("extra"))
	}
	if extra.Mode != "stream-up" || extra.Xmux.MaxConnections != 3 ||
		extra.Xmux.HMaxRequestTimes != "600-900" || extra.Xmux.HMaxReusableSecs != "1800-3000" {
		t.Errorf("extra = %+v", extra)
	}

	// Second endpoint inherits sni/host/path, remark suffix from remark.
	u1, _ := url.Parse(links[1])
	if u1.Host != "pref1.example.com:443" || u1.Fragment != "edge-HK" {
		t.Errorf("link1 host/fragment = %s %q", u1.Host, u1.Fragment)
	}
	q1 := u1.Query()
	if q1.Get("sni") != "node.example.com" || q1.Get("host") != "host.example.com" || q1.Get("path") != "/xh" {
		t.Errorf("link1 inherited params = %v", q1)
	}

	// base64 and json formats fan out identically.
	b64, _ := subSvc.Generate("alice-sub", "base64")
	decoded, err := base64.StdEncoding.DecodeString(b64.TextBody)
	if err != nil || string(decoded) != plain.TextBody {
		t.Errorf("base64 fan-out mismatch err=%v", err)
	}
	js, _ := subSvc.Generate("alice-sub", "json")
	if js.JSONBody == nil || js.JSONBody.Count != 2 {
		t.Errorf("json count = %+v", js.JSONBody)
	}

	// Clash: same fan-out, alpn h2 only, xhttp-opts mode + reuse-settings.
	clash, _ := subSvc.Generate("alice-sub", "clash")
	for _, want := range []string{
		`server: "203.0.113.10"`, "port: 8443", `server: "pref1.example.com"`,
		"mode: stream-up", "reuse-settings:", `max-connections: "3"`,
		`h-max-request-times: "600-900"`, `h-max-reusable-secs: "1800-3000"`,
		"alpn:\n      - h2\n",
	} {
		if !strings.Contains(clash.TextBody, want) {
			t.Errorf("clash missing %q:\n%s", want, clash.TextBody)
		}
	}
	if strings.Contains(clash.TextBody, "http/1.1") || strings.Contains(clash.TextBody, "off.example.com") {
		t.Errorf("clash must not contain http/1.1 or disabled endpoint:\n%s", clash.TextBody)
	}
}

func TestSubscriptionFallbackAndTransportALPN(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	user := models.User{UUID: "22222222-2222-2222-2222-222222222222", Name: "bob", Enabled: true, SubPath: "bob-sub"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	inbSvc := service.NewInboundService(db, cfg, nil)
	// ws without endpoints: single link, address = SNI domain, alpn http/1.1.
	if _, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "ws-in", Protocol: "trojan", Transport: "ws",
		CustomSNI: "ws.example.com", Path: "/ws", Remark: "wsnode",
	}); err != nil {
		t.Fatal(err)
	}
	// grpc with an endpoint: serviceName stays inbound-level.
	if _, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "grpc-in", Protocol: "vless", Transport: "grpc",
		CustomSNI: "grpc.example.com", ServiceName: "svc-name", Remark: "grpcnode",
		Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com"}},
	}); err != nil {
		t.Fatal(err)
	}

	subSvc := service.NewSubscriptionService(db)
	plain, err := subSvc.Generate("bob-sub", "plain")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plain.TextBody, "trojan://"+user.UUID+"@ws.example.com:443") {
		t.Errorf("ws fallback link missing:\n%s", plain.TextBody)
	}
	if !strings.Contains(plain.TextBody, "alpn=http%2F1.1") {
		t.Errorf("ws link alpn must be http/1.1:\n%s", plain.TextBody)
	}
	if !strings.Contains(plain.TextBody, "@pref.example.com:443") ||
		!strings.Contains(plain.TextBody, "serviceName=svc-name") ||
		!strings.Contains(plain.TextBody, "alpn=h2") {
		t.Errorf("grpc fan-out link wrong:\n%s", plain.TextBody)
	}

	clash, _ := subSvc.Generate("bob-sub", "clash")
	for _, want := range []string{
		"alpn:\n      - http/1.1\n", "ws-opts:", `path: "/ws"`,
		"grpc-opts:", `grpc-service-name: "svc-name"`, "alpn:\n      - h2\n",
	} {
		if !strings.Contains(clash.TextBody, want) {
			t.Errorf("clash missing %q:\n%s", want, clash.TextBody)
		}
	}
}

func TestInboundModeMatrixAndEndpointValidation(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	inbSvc := service.NewInboundService(db, cfg, nil)

	// auto/empty fold to packet-up on xhttp.
	for i, mode := range []string{"", "auto", "packet-up"} {
		created, err := inbSvc.Create(dto.UpsertInboundRequest{
			Tag: "m" + string(rune('a'+i)), Protocol: "vless", Transport: "xhttp",
			CustomSNI: "n.example.com", Mode: mode,
		})
		if err != nil || created.Mode != "packet-up" {
			t.Errorf("mode %q -> %+v err=%v, want packet-up", mode, created, err)
		}
	}

	rejects := []struct {
		name string
		req  dto.UpsertInboundRequest
	}{
		{"xhttp stream-one", dto.UpsertInboundRequest{Tag: "r1", Protocol: "vless", Transport: "xhttp", Mode: "stream-one"}},
		{"ws with mode", dto.UpsertInboundRequest{Tag: "r2", Protocol: "vless", Transport: "ws", Mode: "packet-up"}},
		{"grpc with mode", dto.UpsertInboundRequest{Tag: "r3", Protocol: "vless", Transport: "grpc", Mode: "stream-up"}},
		{"grpc endpoint path", dto.UpsertInboundRequest{Tag: "r4", Protocol: "vless", Transport: "grpc",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Path: "/x"}}}},
		{"endpoint empty address", dto.UpsertInboundRequest{Tag: "r5", Protocol: "vless", Transport: "xhttp",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: ""}}}},
		{"endpoint bad address", dto.UpsertInboundRequest{Tag: "r6", Protocol: "vless", Transport: "xhttp",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "not a host!"}}}},
		{"endpoint bad port", dto.UpsertInboundRequest{Tag: "r7", Protocol: "vless", Transport: "xhttp",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Port: 70000}}}},
		{"endpoint bad sni", dto.UpsertInboundRequest{Tag: "r8", Protocol: "vless", Transport: "xhttp",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", SNI: "nodot"}}}},
		{"endpoint bad host", dto.UpsertInboundRequest{Tag: "r9", Protocol: "vless", Transport: "ws",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Host: "-bad-.example.com"}}}},
		{"endpoint path no slash", dto.UpsertInboundRequest{Tag: "r10", Protocol: "vless", Transport: "ws",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Path: "x"}}}},
	}
	for _, tc := range rejects {
		if _, err := inbSvc.Create(tc.req); err == nil {
			t.Errorf("%s: expected rejection, got success", tc.name)
		}
	}
	// grpc endpoint path error must say why.
	_, err := inbSvc.Create(dto.UpsertInboundRequest{Tag: "rgrpc", Protocol: "vless", Transport: "grpc",
		Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Path: "/x"}}})
	if err == nil || !strings.Contains(err.Error(), "serviceName") {
		t.Errorf("grpc endpoint path error = %v, want serviceName explanation", err)
	}
}

func TestEndpointReplaceSemantics(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	inbSvc := service.NewInboundService(db, cfg, nil)
	created, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "rep", Protocol: "vless", Transport: "xhttp", CustomSNI: "n.example.com",
		Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "a.example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	base := dto.UpsertInboundRequest{Tag: "rep", Protocol: "vless", Transport: "xhttp", CustomSNI: "n.example.com"}

	// Omitted endpoints on update keeps the set.
	kept, err := inbSvc.Update(created.ID, base)
	if err != nil || len(kept.Endpoints) != 1 || kept.Endpoints[0].Address != "a.example.com" {
		t.Fatalf("omitted endpoints must keep set: %+v err=%v", kept, err)
	}
	// Present array replaces wholesale.
	base.Endpoints = []dto.UpsertInboundEndpointRequest{
		{Address: "b.example.com"}, {Address: "c.example.com", Port: 2053},
	}
	replaced, err := inbSvc.Update(created.ID, base)
	if err != nil || len(replaced.Endpoints) != 2 || replaced.Endpoints[1].Port != 2053 {
		t.Fatalf("replace failed: %+v err=%v", replaced, err)
	}
	var count int64
	db.Model(&models.InboundEndpoint{}).Where("inbound_id = ?", created.ID).Count(&count)
	if count != 2 {
		t.Fatalf("endpoint rows = %d, want 2 (old row deleted)", count)
	}
	// Empty array clears.
	base.Endpoints = []dto.UpsertInboundEndpointRequest{}
	cleared, err := inbSvc.Update(created.ID, base)
	if err != nil || len(cleared.Endpoints) != 0 {
		t.Fatalf("clear failed: %+v err=%v", cleared, err)
	}
	// Delete removes endpoint rows too.
	base.Endpoints = []dto.UpsertInboundEndpointRequest{{Address: "d.example.com"}}
	if _, err := inbSvc.Update(created.ID, base); err != nil {
		t.Fatal(err)
	}
	if _, err := inbSvc.Delete(created.ID); err != nil {
		t.Fatal(err)
	}
	db.Model(&models.InboundEndpoint{}).Where("inbound_id = ?", created.ID).Count(&count)
	if count != 0 {
		t.Fatalf("endpoint rows after delete = %d, want 0", count)
	}
}

func TestInboundPortExcludesAPIPort(t *testing.T) {
	db, cfg, _ := setupTestEnv(t)
	if cfg.Xray.APIPort != config.DefaultAPIPort || config.DefaultAPIPort != 61085 {
		t.Fatalf("default api port = %d / %d, want 61085", cfg.Xray.APIPort, config.DefaultAPIPort)
	}
	inbSvc := service.NewInboundService(db, cfg, nil)
	noUDS := false
	_, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "clash-port", Protocol: "vless", Transport: "xhttp",
		Port: config.DefaultAPIPort, UseUDS: &noUDS,
	})
	if err == nil || !strings.Contains(err.Error(), "api_port") {
		t.Fatalf("manual port == api_port must be rejected, err=%v", err)
	}

	// A configured custom api_port is the one excluded.
	cfg2 := *cfg
	cfg2.Xray.APIPort = 23456
	svc2 := service.NewInboundService(db, &cfg2, nil)
	if _, err := svc2.Create(dto.UpsertInboundRequest{
		Tag: "clash-custom", Protocol: "vless", Transport: "xhttp", Port: 23456, UseUDS: &noUDS,
	}); err == nil {
		t.Fatal("manual port == custom api_port must be rejected")
	}
	// Update onto the api port is rejected too.
	created, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "movable", Protocol: "vless", Transport: "xhttp", Port: 21001, UseUDS: &noUDS,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inbSvc.Update(created.ID, dto.UpsertInboundRequest{
		Tag: "movable", Protocol: "vless", Transport: "xhttp",
		Port: config.DefaultAPIPort, UseUDS: &noUDS,
	}); err == nil {
		t.Fatal("update onto api_port must be rejected")
	}
}
