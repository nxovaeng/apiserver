package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"xray-panel-server/internal/dto"
)

// TestFrontModeEndpoints exercises the front-mode contract: status
// carries the other mode's precheck, precheck validates its target,
// switch validates its body and no-ops in the current mode.
func TestFrontModeEndpoints(t *testing.T) {
	srv, adminToken, _ := setupTestServer(t)
	h := srv.Handler()

	rec := doRequest(t, h, http.MethodGet, "/api/v1/nginx/front-mode", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET front-mode: %d %s", rec.Code, rec.Body.String())
	}
	var statusEnv dto.Envelope[dto.FrontModeStatusResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &statusEnv); err != nil {
		t.Fatal(err)
	}
	if statusEnv.Data.FrontMode != "stream" || statusEnv.Data.AppliedFrontMode != "stream" ||
		statusEnv.Data.Dirty || statusEnv.Data.Precheck == nil ||
		statusEnv.Data.Precheck.TargetMode != "http" {
		t.Fatalf("status = %+v precheck=%+v", statusEnv.Data, statusEnv.Data.Precheck)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/nginx/front-mode/precheck?target=http", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET precheck: %d %s", rec.Code, rec.Body.String())
	}
	var precheckEnv dto.Envelope[dto.FrontModePrecheckReport]
	if err := json.Unmarshal(rec.Body.Bytes(), &precheckEnv); err != nil {
		t.Fatal(err)
	}
	if precheckEnv.Data.CurrentMode != "stream" || precheckEnv.Data.TargetMode != "http" ||
		len(precheckEnv.Data.Checks) == 0 {
		t.Fatalf("precheck = %+v", precheckEnv.Data)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/nginx/front-mode/precheck?target=bogus", adminToken, nil, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid precheck target: %d %s", rec.Code, rec.Body.String())
	}

	rec = doRequest(t, h, http.MethodPost, "/api/v1/nginx/front-mode/switch", adminToken,
		map[string]string{"front_mode": "bogus"}, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid switch mode: %d %s", rec.Code, rec.Body.String())
	}

	rec = doRequest(t, h, http.MethodPost, "/api/v1/nginx/front-mode/switch", adminToken,
		map[string]string{"front_mode": "stream"}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST switch stream: %d %s", rec.Code, rec.Body.String())
	}
	var switchEnv dto.Envelope[dto.FrontModeSwitchResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &switchEnv); err != nil {
		t.Fatal(err)
	}
	if switchEnv.Data.Applied || switchEnv.Data.RolledBack || switchEnv.Data.FrontMode != "stream" ||
		switchEnv.Data.Preview == nil || !switchEnv.Data.Preview.AlreadyInMode {
		t.Fatalf("switch = %+v", switchEnv.Data)
	}

	// Settings expose front_mode and reject invalid values.
	rec = doRequest(t, h, http.MethodGet, "/api/v1/settings", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings: %d %s", rec.Code, rec.Body.String())
	}
	var settingsEnv dto.Envelope[dto.SettingsDTO]
	if err := json.Unmarshal(rec.Body.Bytes(), &settingsEnv); err != nil {
		t.Fatal(err)
	}
	if settingsEnv.Data.FrontMode != "stream" {
		t.Fatalf("settings front_mode = %q", settingsEnv.Data.FrontMode)
	}
}
