package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"xray-panel-server/internal/dto"
)

// TestAuditLogEndToEnd verifies the middleware records authenticated writes
// (and denied writes) and that GET /api/v1/audit-logs exposes them to
// admin tokens only.
func TestAuditLogEndToEnd(t *testing.T) {
	srv, adminToken, _ := setupTestServer(t)
	h := srv.Handler()

	// A write creates an audit entry.
	rec := doRequest(t, h, http.MethodPost, "/api/v1/users", adminToken,
		dto.CreateUserRequest{Name: "AuditUser"}, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/users: %d %s", rec.Code, rec.Body.String())
	}
	var userEnv dto.Envelope[dto.UserDTO]
	if err := json.Unmarshal(rec.Body.Bytes(), &userEnv); err != nil {
		t.Fatal(err)
	}

	// A read does not create an entry.
	rec = doRequest(t, h, http.MethodGet, "/api/v1/users", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/users: %d %s", rec.Code, rec.Body.String())
	}

	// A denied write (read-only token) is recorded with its 403 status.
	rec = doRequest(t, h, http.MethodPost, "/api/v1/tokens", adminToken,
		dto.CreateTokenRequest{Name: "ro-audit", Role: "read-only"}, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/tokens: %d %s", rec.Code, rec.Body.String())
	}
	var createEnv dto.Envelope[dto.CreateTokenResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &createEnv); err != nil {
		t.Fatal(err)
	}
	roToken := createEnv.Data.PlaintextToken
	rec = doRequest(t, h, http.MethodDelete, "/api/v1/users/"+userEnv.Data.ID, roToken, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE with read-only token: got %d, want 403", rec.Code)
	}

	// Admin lists the audit log: exactly the two writes above plus the
	// token creation itself; the GET /users must not appear.
	rec = doRequest(t, h, http.MethodGet, "/api/v1/audit-logs?limit=100", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit-logs: %d %s", rec.Code, rec.Body.String())
	}
	var auditEnv dto.Envelope[dto.AuditLogListResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &auditEnv); err != nil {
		t.Fatal(err)
	}
	byPath := map[string]dto.AuditLogDTO{}
	for _, e := range auditEnv.Data.Logs {
		byPath[e.Method+" "+e.Path] = e
	}
	post, ok := byPath["POST /api/v1/users"]
	if !ok || !post.Success || post.StatusCode != http.StatusCreated {
		t.Fatalf("missing successful POST /api/v1/users entry: %+v", byPath)
	}
	if post.TokenName != "default" || post.TokenPrefix == "" {
		t.Fatalf("audit entry missing token identity: %+v", post)
	}
	del, ok := byPath["DELETE /api/v1/users/"+userEnv.Data.ID]
	if !ok || del.Success || del.StatusCode != http.StatusForbidden {
		t.Fatalf("missing denied DELETE entry: %+v", byPath)
	}
	if del.TokenName != "ro-audit" {
		t.Fatalf("denied entry token = %q, want ro-audit", del.TokenName)
	}
	if _, ok := byPath["GET /api/v1/users"]; ok {
		t.Fatal("reads must not be recorded in the audit log")
	}

	// Read-only tokens cannot read the audit log.
	rec = doRequest(t, h, http.MethodGet, "/api/v1/audit-logs", roToken, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /api/v1/audit-logs with read-only token: got %d, want 403", rec.Code)
	}
}
