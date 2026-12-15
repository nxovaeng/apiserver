package xray_test

import (
	"encoding/json"
	"testing"

	"xray-panel-server/internal/xray"
)

// xray-core deprecated freedom settings.domainStrategy in favour of
// streamSettings.sockopt.domainStrategy; the generated config must use
// the new location and pass the configured value through unchanged.
func TestDirectOutboundDomainStrategyInSockopt(t *testing.T) {
	for _, strategy := range []string{"AsIs", "UseIP", "UseIPv4", "UseIPv6", ""} {
		want := strategy
		if want == "" {
			want = "UseIPv4" // generator default
		}
		gen := xray.NewGenerator().SetDirectDomainStrategy(strategy)
		raw, err := gen.GenerateJSON()
		if err != nil {
			t.Fatalf("strategy %q: GenerateJSON: %v", strategy, err)
		}
		var cfg struct {
			Outbounds []struct {
				Tag      string                 `json:"tag"`
				Protocol string                 `json:"protocol"`
				Settings map[string]interface{} `json:"settings"`
				Stream   *struct {
					Sockopt *struct {
						DomainStrategy string `json:"domainStrategy"`
					} `json:"sockopt"`
				} `json:"streamSettings"`
			} `json:"outbounds"`
			Routing struct {
				DomainStrategy string `json:"domainStrategy"`
			} `json:"routing"`
			DNS struct {
				QueryStrategy string `json:"queryStrategy"`
			} `json:"dns"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("strategy %q: unmarshal: %v", strategy, err)
		}
		var found bool
		for _, ob := range cfg.Outbounds {
			if ob.Tag != "direct" {
				continue
			}
			found = true
			if ob.Protocol != "freedom" {
				t.Errorf("strategy %q: direct protocol = %q, want freedom", strategy, ob.Protocol)
			}
			if _, ok := ob.Settings["domainStrategy"]; ok {
				t.Errorf("strategy %q: deprecated settings.domainStrategy still emitted: %s", strategy, raw)
			}
			if ob.Stream == nil || ob.Stream.Sockopt == nil {
				t.Fatalf("strategy %q: direct outbound missing streamSettings.sockopt: %s", strategy, raw)
			}
			if got := ob.Stream.Sockopt.DomainStrategy; got != want {
				t.Errorf("strategy %q: sockopt.domainStrategy = %q, want %q", strategy, got, want)
			}
		}
		if !found {
			t.Fatalf("strategy %q: direct outbound not generated: %s", strategy, raw)
		}
		// Routing and DNS strategies are separate settings; untouched.
		if cfg.Routing.DomainStrategy != "IPIfNonMatch" {
			t.Errorf("strategy %q: routing.domainStrategy = %q, want IPIfNonMatch", strategy, cfg.Routing.DomainStrategy)
		}
		if cfg.DNS.QueryStrategy != "UseIP" {
			t.Errorf("strategy %q: dns.queryStrategy = %q, want UseIP", strategy, cfg.DNS.QueryStrategy)
		}
	}
}
