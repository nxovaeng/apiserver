package api_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/dto"
)

// TestNginxStreamIncludeEndpoints exercises the stream-include
// contract end to end: status/preview are reads (not audited), apply
// is a write (audited, admin-only), and the JSON field names match the
// desktop contract exactly.
func TestNginxStreamIncludeEndpoints(t *testing.T) {
	srv, adminToken, tmpDir := setupTestServer(t)
	h := srv.Handler()

	mainConfig := filepath.Join(tmpDir, "nginx", "nginx.conf")
	if err := os.MkdirAll(filepath.Dir(mainConfig), 0755); err != nil {
		t.Fatal(err)
	}
	original := "events {}\nhttp { server { listen 80; } }\n"
	if err := os.WriteFile(mainConfig, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}

	// Status: missing, contract fields present, empty arrays not null.
	rec := doRequest(t, h, http.MethodGet, "/api/v1/nginx/stream-include", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET stream-include: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"conflicts":[]`) || !strings.Contains(rec.Body.String(), `"warnings":[]`) {
		t.Fatalf("conflicts/warnings must be [] not null: %s", rec.Body.String())
	}
	var statusEnv dto.Envelope[dto.NginxStreamIncludeStatusResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &statusEnv); err != nil {
		t.Fatal(err)
	}
	if statusEnv.Data.Status != "missing" || statusEnv.Data.MainConfig != mainConfig || statusEnv.Data.Managed {
		t.Fatalf("status = %+v", statusEnv.Data)
	}
	if statusEnv.Data.StreamDir != filepath.Join(tmpDir, "nginx", "stream.d") {
		t.Fatalf("stream_dir = %q", statusEnv.Data.StreamDir)
	}

	// Preview: snippet + diff, file untouched.
	rec = doRequest(t, h, http.MethodGet, "/api/v1/nginx/stream-include/preview", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET preview: %d %s", rec.Code, rec.Body.String())
	}
	var previewEnv dto.Envelope[dto.NginxStreamIncludePreviewResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &previewEnv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(previewEnv.Data.Snippet, "# BEGIN xray-panel managed stream") ||
		!strings.Contains(previewEnv.Data.Diff, "+stream {") ||
		previewEnv.Data.InsertPosition == "" {
		t.Fatalf("preview = %+v", previewEnv.Data)
	}
	if raw, _ := os.ReadFile(mainConfig); string(raw) != original {
		t.Fatalf("preview modified main config")
	}

	// Apply: writes managed block, backup taken, reload mocked true.
	rec = doRequest(t, h, http.MethodPost, "/api/v1/nginx/stream-include/apply", adminToken, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST apply: %d %s", rec.Code, rec.Body.String())
	}
	var applyEnv dto.Envelope[dto.NginxStreamIncludeApplyResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &applyEnv); err != nil {
		t.Fatal(err)
	}
	if !applyEnv.Data.Applied || !applyEnv.Data.Reloaded || applyEnv.Data.Status != "ready" || applyEnv.Data.BackupPath == "" {
		t.Fatalf("apply = %+v", applyEnv.Data)
	}
	if raw, _ := os.ReadFile(applyEnv.Data.BackupPath); string(raw) != original {
		t.Fatalf("backup content = %q", raw)
	}
	applied, _ := os.ReadFile(mainConfig)
	if !strings.Contains(string(applied), "# BEGIN xray-panel managed stream") {
		t.Fatalf("main config after apply:\n%s", applied)
	}

	// Idempotent second apply.
	rec = doRequest(t, h, http.MethodPost, "/api/v1/nginx/stream-include/apply", adminToken, nil, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &applyEnv); err != nil {
		t.Fatal(err)
	}
	if applyEnv.Data.Applied || applyEnv.Data.Status != "ready" {
		t.Fatalf("second apply = %+v, want no-op ready", applyEnv.Data)
	}

	// Audit: both POST applies recorded, the GETs are not.
	rec = doRequest(t, h, http.MethodGet, "/api/v1/audit-logs?limit=100", adminToken, nil, "")
	var auditEnv dto.Envelope[dto.AuditLogListResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &auditEnv); err != nil {
		t.Fatal(err)
	}
	applyAudits := 0
	for _, e := range auditEnv.Data.Logs {
		if e.Method == http.MethodPost && e.Path == "/api/v1/nginx/stream-include/apply" {
			applyAudits++
			if !e.Success {
				t.Fatalf("apply audit entry not successful: %+v", e)
			}
		}
		if e.Method == http.MethodGet && strings.HasPrefix(e.Path, "/api/v1/nginx/stream-include") {
			t.Fatalf("read must not be audited: %+v", e)
		}
	}
	if applyAudits != 2 {
		t.Fatalf("apply audit entries = %d, want 2", applyAudits)
	}
}
