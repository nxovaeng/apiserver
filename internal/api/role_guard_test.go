package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"xray-panel-server/internal/dto"
)

// TestReadOnlyTokenEnforcement exercises the real router with a read-only
// token created through the API itself: safe reads pass, every write,
// the token management endpoints, and the secret-exposing reads are 403.
func TestReadOnlyTokenEnforcement(t *testing.T) {
	srv, adminToken, _ := setupTestServer(t)
	h := srv.Handler()

	// Create a read-only token with the admin seed token.
	rec := doRequest(t, h, http.MethodPost, "/api/v1/tokens", adminToken,
		dto.CreateTokenRequest{Name: "readonly", Role: "read-only"}, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/tokens: %d %s", rec.Code, rec.Body.String())
	}
	var createEnv dto.Envelope[dto.CreateTokenResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &createEnv); err != nil {
		t.Fatal(err)
	}
	roToken := createEnv.Data.PlaintextToken
	if roToken == "" {
		t.Fatal("expected a plaintext read-only token in the response")
	}
	if createEnv.Data.Token.Role != "read-only" {
		t.Fatalf("created token role = %q, want read-only", createEnv.Data.Token.Role)
	}

	forbidden := func(method, path string, body interface{}) {
		t.Helper()
		rec := doRequest(t, h, method, path, roToken, body, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with read-only token: got %d, want 403 (%s)", method, path, rec.Code, rec.Body.String())
		}
		var errResp dto.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || errResp.Error.Code != dto.ErrForbidden {
			t.Fatalf("%s %s: expected FORBIDDEN error code, got %s", method, path, rec.Body.String())
		}
	}
	allowed := func(method, path string) {
		t.Helper()
		rec := doRequest(t, h, method, path, roToken, nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s with read-only token: got %d, want 200 (%s)", method, path, rec.Code, rec.Body.String())
		}
	}

	// Safe reads stay open.
	allowed(http.MethodGet, "/api/v1/auth/verify")
	allowed(http.MethodGet, "/api/v1/dashboard")
	allowed(http.MethodGet, "/api/v1/users")
	allowed(http.MethodGet, "/api/v1/settings")
	allowed(http.MethodGet, "/api/v1/logs")

	// Verify reports the read-only role.
	rec = doRequest(t, h, http.MethodGet, "/api/v1/auth/verify", roToken, nil, "")
	var verifyEnv dto.Envelope[dto.AuthVerifyResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &verifyEnv); err != nil {
		t.Fatal(err)
	}
	if verifyEnv.Data.TokenRole != "read-only" {
		t.Fatalf("verify token_role = %q, want read-only", verifyEnv.Data.TokenRole)
	}

	// Every write is denied.
	forbidden(http.MethodPost, "/api/v1/users", dto.CreateUserRequest{Name: "x"})
	forbidden(http.MethodPut, "/api/v1/settings", dto.UpdateSettingsRequest{})
	forbidden(http.MethodPost, "/api/v1/xray/apply", nil)
	forbidden(http.MethodPost, "/api/v1/xray/restart", nil)
	forbidden(http.MethodPost, "/api/v1/panel/restart", nil)
	forbidden(http.MethodDelete, "/api/v1/users/some-id", nil)

	// Token management is denied entirely, reads included.
	forbidden(http.MethodGet, "/api/v1/tokens", nil)
	forbidden(http.MethodPost, "/api/v1/tokens", dto.CreateTokenRequest{Name: "x"})
	forbidden(http.MethodDelete, "/api/v1/tokens/some-id", nil)

	// Secret-exposing reads are admin-only.
	forbidden(http.MethodGet, "/api/v1/xray/config", nil)
	forbidden(http.MethodGet, "/api/v1/inbounds/some-id/wg-client", nil)
	forbidden(http.MethodGet, "/api/v1/wireguard/peers/1/config", nil)

	// The admin token is unaffected by the guard.
	rec = doRequest(t, h, http.MethodGet, "/api/v1/tokens", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/tokens with admin token: got %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	rec = doRequest(t, h, http.MethodGet, "/api/v1/xray/config", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/xray/config with admin token: got %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}
