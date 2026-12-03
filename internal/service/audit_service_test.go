package service

import (
	"encoding/json"
	"strings"
	"testing"

	"xray-panel-server/internal/models"
)

func TestAuditRecordAndList(t *testing.T) {
	db, _, _ := setupTokenTestEnv(t)
	svc := NewAuditService(db)

	// Nil DB must never panic: Record is best-effort.
	NewAuditService(nil).Record(AuditEntry{Method: "POST", Path: "/x"})

	svc.Record(AuditEntry{
		TokenID: "tok-1", TokenName: "admin", TokenPrefix: "xrp_abc...",
		Method: "POST", Path: "/api/v1/users",
		Params:     map[string]string{"path:id": "u-1"},
		StatusCode: 201, ClientIP: "127.0.0.1",
	})
	svc.Record(AuditEntry{
		TokenID: "tok-2", TokenName: "readonly", TokenPrefix: "xrp_def...",
		Method: "DELETE", Path: "/api/v1/users/u-1",
		Params:     map[string]string{"path:id": "u-1"},
		StatusCode: 403, ClientIP: "127.0.0.1",
	})

	res, err := svc.List(AuditListFilter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if res.Total != 2 || len(res.Logs) != 2 {
		t.Fatalf("List total = %d len = %d, want 2/2", res.Total, len(res.Logs))
	}
	// Newest first: the DELETE (403) was recorded last.
	if newest := res.Logs[0]; newest.Method != "DELETE" || newest.StatusCode != 403 || newest.Success {
		t.Fatalf("newest entry = %+v, want failed DELETE/403", newest)
	}
	if oldest := res.Logs[1]; oldest.Method != "POST" || oldest.StatusCode != 201 || !oldest.Success {
		t.Fatalf("oldest entry = %+v, want successful POST/201", oldest)
	}
	if res.Logs[1].Params != `{"path:id":"u-1"}` {
		t.Fatalf("params = %q, want path param stored", res.Logs[1].Params)
	}

	// Method filter.
	res, err = svc.List(AuditListFilter{Method: "post"})
	if err != nil || res.Total != 1 {
		t.Fatalf("method filter: total=%d err=%v, want 1", res.Total, err)
	}
	// Token search filter.
	res, err = svc.List(AuditListFilter{Q: "readonly"})
	if err != nil || res.Total != 1 || res.Logs[0].TokenName != "readonly" {
		t.Fatalf("q filter: total=%d err=%v, want 1 readonly entry", res.Total, err)
	}
	// Limit clamp: 0 means default, >500 clamps to 500 (checked via no error).
	if _, err := svc.List(AuditListFilter{Limit: 10000}); err != nil {
		t.Fatalf("limit clamp: %v", err)
	}
}

func TestAuditParamsRedaction(t *testing.T) {
	db, _, _ := setupTokenTestEnv(t)
	svc := NewAuditService(db)

	svc.Record(AuditEntry{
		TokenID: "tok-1", TokenName: "admin", TokenPrefix: "xrp_abc...",
		Method: "POST", Path: "/api/v1/tokens",
		Params: map[string]string{
			"query:token":    "xrp_leaked-secret",
			"query:password": "hunter2",
			"query:name":     "macbook",
			"path:id":        "abc",
		},
		StatusCode: 201,
	})

	var row models.AuditLog
	if err := db.First(&row).Error; err != nil {
		t.Fatalf("fetch audit row: %v", err)
	}
	if strings.Contains(row.Params, "xrp_leaked-secret") || strings.Contains(row.Params, "hunter2") {
		t.Fatalf("sensitive values leaked into audit params: %s", row.Params)
	}
	var params map[string]string
	if err := json.Unmarshal([]byte(row.Params), &params); err != nil {
		t.Fatalf("params JSON: %v", err)
	}
	if params["query:token"] != "[REDACTED]" || params["query:password"] != "[REDACTED]" {
		t.Fatalf("sensitive params not redacted: %v", params)
	}
	if params["query:name"] != "macbook" || params["path:id"] != "abc" {
		t.Fatalf("non-sensitive params lost: %v", params)
	}
}
