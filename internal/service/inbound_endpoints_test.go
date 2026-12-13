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
		Path: "/xh", Remark: "edge",
		Endpoints: []dto.UpsertInboundEndpointRequest{
			{Remark: "HK", Address: "pref1.example.com", Mode: "stream-one", SortOrder: 2},
			{Address: "203.0.113.10", Port: 8443, SNI: "alt.example.com",
				Host: "h2.example.com", Path: "/alt", Mode: "stream-up", SortOrder: 1},
			{Remark: "CDN", Address: "cdn.example.com", SortOrder: 3},
			{Remark: "OFF", Address: "off.example.com", Enabled: boolPtr(false), SortOrder: 4},
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Per-endpoint modes coexist on one inbound; empty folds to packet-up.
	if len(created.Endpoints) != 4 || created.Endpoints[0].Mode != "stream-up" ||
		created.Endpoints[1].Mode != "stream-one" || created.Endpoints[2].Mode != "packet-up" {
		t.Fatalf("created endpoints = %+v", created.Endpoints)
	}
	// Get/List return endpoints sorted by sort_order.
	got, err := inbSvc.Get(created.ID)
	if err != nil || len(got.Endpoints) != 4 || got.Endpoints[0].Address != "203.0.113.10" {
		t.Fatalf("Get endpoints = %+v err=%v", got, err)
	}
	list, err := inbSvc.List(dto.Pagination{All: true})
	if err != nil || len(list.Inbounds) != 1 || len(list.Inbounds[0].Endpoints) != 4 {
		t.Fatalf("List = %+v err=%v", list, err)
	}

	subSvc := service.NewSubscriptionService(db)
	plain, err := subSvc.Generate("alice-sub", "plain")
	if err != nil {
		t.Fatal(err)
	}
	links := strings.Split(strings.TrimSpace(plain.TextBody), "\n")
	if len(links) != 3 {
		t.Fatalf("expected 3 fanned-out links (disabled excluded), got %d:\n%s", len(links), plain.TextBody)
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
		"sni": "alt.example.com", "host": "h2.example.com", "path": "/x/alt",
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

	// Second endpoint inherits sni/host/path, remark suffix from remark,
	// and carries its own stream-one mode.
	u1, _ := url.Parse(links[1])
	if u1.Host != "pref1.example.com:443" || u1.Fragment != "edge-HK" {
		t.Errorf("link1 host/fragment = %s %q", u1.Host, u1.Fragment)
	}
	q1 := u1.Query()
	if q1.Get("sni") != "node.example.com" || q1.Get("host") != "host.example.com" || q1.Get("path") != "/x/xh" {
		t.Errorf("link1 inherited params = %v", q1)
	}
	if q1.Get("mode") != "stream-one" {
		t.Errorf("link1 mode = %q, want stream-one", q1.Get("mode"))
	}
	// Third endpoint (no mode set) defaults to packet-up.
	u2, _ := url.Parse(links[2])
	if u2.Host != "cdn.example.com:443" || u2.Query().Get("mode") != "packet-up" {
		t.Errorf("link2 = %s mode %q, want cdn.example.com:443 packet-up", u2.Host, u2.Query().Get("mode"))
	}

	// base64 and json formats fan out identically.
	b64, _ := subSvc.Generate("alice-sub", "base64")
	decoded, err := base64.StdEncoding.DecodeString(b64.TextBody)
	if err != nil || string(decoded) != plain.TextBody {
		t.Errorf("base64 fan-out mismatch err=%v", err)
	}
	js, _ := subSvc.Generate("alice-sub", "json")
	if js.JSONBody == nil || js.JSONBody.Count != 3 {
		t.Errorf("json count = %+v", js.JSONBody)
	}

	// Clash: same fan-out, alpn h2 only, xhttp-opts mode + reuse-settings.
	clash, _ := subSvc.Generate("alice-sub", "clash")
	for _, want := range []string{
		`server: "203.0.113.10"`, "port: 8443", `server: "pref1.example.com"`,
		"mode: stream-up", "mode: stream-one", "mode: packet-up",
		"reuse-settings:", `max-connections: "3"`,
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

	// Endpoint mode: empty folds to packet-up; all three client modes
	// are accepted on xhttp endpoints.
	for i, mode := range []string{"", "packet-up", "stream-up", "stream-one"} {
		created, err := inbSvc.Create(dto.UpsertInboundRequest{
			Tag: "m" + string(rune('a'+i)), Protocol: "vless", Transport: "xhttp",
			CustomSNI: "n.example.com",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Mode: mode}},
		})
		want := mode
		if want == "" {
			want = "packet-up"
		}
		if err != nil || len(created.Endpoints) != 1 || created.Endpoints[0].Mode != want {
			t.Errorf("endpoint mode %q -> %+v err=%v, want %q", mode, created, err, want)
		}
	}

	rejects := []struct {
		name string
		req  dto.UpsertInboundRequest
	}{
		{"xhttp endpoint bad mode", dto.UpsertInboundRequest{Tag: "r1", Protocol: "vless", Transport: "xhttp",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Mode: "auto"}}}},
		{"ws endpoint with mode", dto.UpsertInboundRequest{Tag: "r2", Protocol: "vless", Transport: "ws",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Mode: "packet-up"}}}},
		{"grpc endpoint with mode", dto.UpsertInboundRequest{Tag: "r3", Protocol: "vless", Transport: "grpc",
			Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "pref.example.com", Mode: "stream-up"}}}},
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
	_, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "clash-port", Protocol: "vless", Transport: "xhttp",
		Port: config.DefaultAPIPort,
	})
	if err == nil || !strings.Contains(err.Error(), "api_port") {
		t.Fatalf("manual port == api_port must be rejected, err=%v", err)
	}

	// A configured custom api_port is the one excluded.
	cfg2 := *cfg
	cfg2.Xray.APIPort = 23456
	svc2 := service.NewInboundService(db, &cfg2, nil)
	if _, err := svc2.Create(dto.UpsertInboundRequest{
		Tag: "clash-custom", Protocol: "vless", Transport: "xhttp", Port: 23456,
	}); err == nil {
		t.Fatal("manual port == custom api_port must be rejected")
	}
	// Update onto the api port is rejected too.
	created, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "movable", Protocol: "vless", Transport: "xhttp", Port: 21001,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inbSvc.Update(created.ID, dto.UpsertInboundRequest{
		Tag: "movable", Protocol: "vless", Transport: "xhttp",
		Port: config.DefaultAPIPort,
	}); err == nil {
		t.Fatal("update onto api_port must be rejected")
	}

	// Manual port duplicating another inbound is rejected, naming it.
	_, err = inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "dupe", Protocol: "vless", Transport: "xhttp", Port: 21001,
	})
	if err == nil || !strings.Contains(err.Error(), "movable") {
		t.Fatalf("duplicate manual port must be rejected naming the clash, err=%v", err)
	}
	// Update keeping its own port is fine (self excluded); update onto
	// another inbound's port is rejected.
	if _, err := inbSvc.Update(created.ID, dto.UpsertInboundRequest{
		Tag: "movable", Protocol: "vless", Transport: "xhttp", Port: 21001,
	}); err != nil {
		t.Fatalf("update keeping own port must pass: %v", err)
	}
	other, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "other", Protocol: "vless", Transport: "ws", Port: 21002,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inbSvc.Update(other.ID, dto.UpsertInboundRequest{
		Tag: "other", Protocol: "vless", Transport: "ws", Port: 21001,
	}); err == nil || !strings.Contains(err.Error(), "movable") {
		t.Fatalf("update onto another inbound's port must be rejected, err=%v", err)
	}

	// WireGuard and proxy inbounds share one port namespace.
	priv, _, err := models.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "wg-dupe", Protocol: "wireguard", Port: 21001, WGSecretKey: priv,
	}); err == nil || !strings.Contains(err.Error(), "movable") {
		t.Fatalf("WG port duplicating a proxy inbound must be rejected, err=%v", err)
	}
	wg, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "wg-ok", Protocol: "wireguard", Port: 51830, WGSecretKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "proxy-dupe-wg", Protocol: "vless", Transport: "xhttp", Port: wg.Port,
	}); err == nil || !strings.Contains(err.Error(), "wg-ok") {
		t.Fatalf("proxy port duplicating a WG inbound must be rejected, err=%v", err)
	}

	// Random allocation never lands on an existing port or api_port:
	// many auto-port inbounds must all end up with distinct ports.
	seen := map[int]string{config.DefaultAPIPort: "api", 21001: "movable", 21002: "other", wg.Port: "wg-ok"}
	for i := 0; i < 40; i++ {
		auto, err := inbSvc.Create(dto.UpsertInboundRequest{
			Tag: "auto-" + strings.Repeat("x", i+1), Protocol: "vless", Transport: "xhttp",
		})
		if err != nil {
			t.Fatal(err)
		}
		if prev, clash := seen[auto.Port]; clash {
			t.Fatalf("auto port %d collides with %s", auto.Port, prev)
		}
		seen[auto.Port] = auto.Tag
	}
}

func TestXHTTPPathPrefixNormalization(t *testing.T) {
	// Unit-level: the four input shapes plus unset spellings.
	for in, want := range map[string]string{
		"abc": "/x/abc", "/abc": "/x/abc", "/x/abc": "/x/abc", "x/abc": "/x/abc",
		"": "", "/x": "", "/x/": "", "x": "",
	} {
		if got := models.NormalizeXHTTPPath(in); got != want {
			t.Errorf("NormalizeXHTTPPath(%q) = %q, want %q", in, got, want)
		}
	}

	db, cfg, _ := setupTestEnv(t)
	inbSvc := service.NewInboundService(db, cfg, nil)

	// Inbound path normalised on create and update; unset generates
	// /x/<8 hex>; endpoint override normalised, "/x" inherits.
	created, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "pfx", Protocol: "vless", Transport: "xhttp",
		CustomSNI: "n.example.com", Path: "abc",
		Endpoints: []dto.UpsertInboundEndpointRequest{
			{Address: "a.example.com", Path: "alt"},
			{Address: "b.example.com", Path: "/x"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Path != "/x/abc" {
		t.Errorf("inbound path = %q, want /x/abc", created.Path)
	}
	if created.Endpoints[0].Path != "/x/alt" || created.Endpoints[1].Path != "" {
		t.Errorf("endpoint paths = %q / %q, want /x/alt and inherit-empty",
			created.Endpoints[0].Path, created.Endpoints[1].Path)
	}
	updated, err := inbSvc.Update(created.ID, dto.UpsertInboundRequest{
		Tag: "pfx", Protocol: "vless", Transport: "xhttp",
		CustomSNI: "n.example.com", Path: "/def",
	})
	if err != nil || updated.Path != "/x/def" {
		t.Errorf("updated path = %+v err=%v, want /x/def", updated, err)
	}
	auto, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "pfx-auto", Protocol: "vless", Transport: "xhttp", CustomSNI: "n.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(auto.Path, "/x/") || len(auto.Path) != len("/x/")+8 {
		t.Errorf("auto path = %q, want /x/<8 hex>", auto.Path)
	}

	// ws path is untouched by the prefix rule.
	ws, err := inbSvc.Create(dto.UpsertInboundRequest{
		Tag: "pfx-ws", Protocol: "vless", Transport: "ws",
		CustomSNI: "n.example.com", Path: "/ws-path",
		Endpoints: []dto.UpsertInboundEndpointRequest{{Address: "a.example.com", Path: "/ws-alt"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ws.Path != "/ws-path" || ws.Endpoints[0].Path != "/ws-alt" {
		t.Errorf("ws paths changed: %q / %q", ws.Path, ws.Endpoints[0].Path)
	}
}
